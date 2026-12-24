use super::Panel;
use super::activity::{ActivityKind, Change, config_changes};
use super::secrets::{redact, restore};
use crate::cluster::{FileKind, SyncedFiles};
use crate::config::DitchConfig;
use crate::config_check::validate_config;
impl Panel {
    pub(super) async fn backup_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["backup", "config"]) => {
                let redacted = query_param(req.uri(), "redact").as_deref() != Some("false");
                match self.export_config(redacted) {
                    Ok(bytes) => download(bytes, "application/json", "ditchddos-config.json"),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::GET, ["backup", "archive"]) => {
                let flag = |name| query_param(req.uri(), name).as_deref() != Some("false");
                let (redacted, sets, templates) = (flag("redact"), flag("sets"), flag("templates"));
                match self.export_archive(redacted, sets, templates).await {
                    Ok(bytes) => download(bytes, "application/gzip", "ditchddos-backup.tar.gz"),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::GET, ["backup", "points"]) => reply(Ok::<_, Refusal>(self.restore_points())),
            (&Method::POST, ["backup", "points"]) => reply(
                self.create_restore_point(super::restore_points::Origin::Manual)
                    .await
                    .map(|_| self.restore_points()),
            ),
            (&Method::PUT, ["backup", "schedule"]) => match json_body(req).await {
                Ok(schedule) => reply(self.save_backup_schedule(schedule).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["backup", "points", name]) => match self.read_restore_point(name).await
            {
                Ok(bytes) => download(bytes, "application/gzip", "ditchddos-restore-point.tar.gz"),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::DELETE, ["backup", "points", name]) => {
                reply(self.delete_restore_point(name).await)
            }
            (&Method::POST, ["backup", "points", name, action @ ("preview" | "apply")]) => {
                let keep_node = query_param(req.uri(), "keep_node").as_deref() != Some("false");
                match self.read_restore_point(name).await {
                    Ok(body) if *action == "preview" => {
                        reply(self.preview_import(body.into(), keep_node).await)
                    }
                    Ok(body) => reply(self.apply_import(body.into(), keep_node).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::POST, ["backup", action @ ("preview" | "apply")]) => {
                let keep_node = query_param(req.uri(), "keep_node").as_deref() != Some("false");
                let body = match read_body(req.into_body(), super::backup::MAX_IMPORT_BYTES).await {
                    Ok(body) => body,
                    Err(refused) => return reply(Err::<(), _>(refused)),
                };
                if *action == "preview" {
                    reply(self.preview_import(body, keep_node).await)
                } else {
                    reply(self.apply_import(body, keep_node).await)
                }
            }
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }
}

use super::api::{download, json_body, query_param};
use super::tokens::TokenGrant;
#[cfg(test)]
use crate::feeds::field_text;
#[cfg(test)]
use crate::feeds::tar_entries;
use crate::feeds::tar_entry_ranges;
use crate::server::admin::Refusal;
use crate::server::admin::{ApiResponse, read_body, reply};
use bytes::Bytes;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use http::{Method, Request};
use hyper::body::Incoming;
use serde::Serialize;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::SocketAddr;

pub(super) const MAX_IMPORT_BYTES: usize = 128 * 1024 * 1024;
const BLOCK: usize = 512;
const CONFIG_ENTRY: &str = "config.json";
const ARCHIVE_KINDS: [(FileKind, &str); 8] = [
    (FileKind::Geoip, "ipsets/geoip"),
    (FileKind::Malicious, "ipsets/malicious"),
    (FileKind::Uptime, "ipsets/uptime"),
    (FileKind::Proxies, "ipsets/proxies"),
    (FileKind::Asn, "ipsets/asn"),
    (FileKind::Bots, "ipsets/bots"),
    (FileKind::Template, "templates/errors"),
    (FileKind::Agents, "agents"),
];

/// A ustar header. Names over 100 bytes go to the 155-byte prefix at a `/`.
fn tar_header(name: &str, size: usize) -> Option<[u8; BLOCK]> {
    let (prefix, name) = if name.len() <= 100 {
        ("", name)
    } else {
        let split = name[..name.len().min(156)].rfind('/')?;
        (&name[..split], &name[split + 1..])
    };
    if name.len() > 100 || prefix.len() > 155 {
        return None;
    }
    let mut header = [0u8; BLOCK];
    header[..name.len()].copy_from_slice(name.as_bytes());
    let octal = |field: &mut [u8], value: usize| {
        let text = format!("{value:0width$o}", width = field.len() - 1);
        field[..text.len()].copy_from_slice(text.as_bytes());
    };
    octal(&mut header[100..108], 0o600);
    octal(&mut header[108..116], 0);
    octal(&mut header[116..124], 0);
    octal(&mut header[124..136], size);
    octal(&mut header[136..148], 0);
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    header[148..156].copy_from_slice(b"        ");
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    let text = format!("{sum:06o}\0 ");
    header[148..156].copy_from_slice(text.as_bytes());
    Some(header)
}

/// `Ok(false)` for a name a tar header cannot hold, which is left out.
fn tar_append(out: &mut impl Write, name: &str, bytes: &[u8]) -> std::io::Result<bool> {
    let Some(header) = tar_header(name, bytes.len()) else {
        return Ok(false);
    };
    out.write_all(&header)?;
    out.write_all(bytes)?;
    let padding = bytes.len().next_multiple_of(BLOCK) - bytes.len();
    out.write_all(&[0; BLOCK][..padding])?;
    Ok(true)
}

fn redacted_json(config: &DitchConfig, redacted: bool) -> Result<Vec<u8>, Refusal> {
    let mut value = serde_json::to_value(config).map_err(Refusal::internal)?;
    if redacted {
        redact(&mut value);
    }
    let mut bytes = serde_json::to_vec_pretty(&value).map_err(Refusal::internal)?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[derive(Debug, Serialize)]
pub(super) struct ImportedFile {
    kind: FileKind,
    name: String,
    status: &'static str,
}

#[derive(Debug, Serialize)]
pub(super) struct ImportPreview {
    changes: Vec<Change>,
    files: Vec<ImportedFile>,
    redacted_secrets_kept: bool,
}

/// Slices of the one unpacked archive.
type ArchivedFiles = Vec<(FileKind, String, Bytes)>;

struct Import {
    /// As the backup holds it, before [`settle`].
    parsed: DitchConfig,
    config: DitchConfig,
    files: ArchivedFiles,
}

/// Unpacks once and hands out slices of that one buffer.
pub(super) fn unpack_import(body: &[u8]) -> Result<(Bytes, ArchivedFiles), Refusal> {
    let mut archive = Vec::new();
    GzDecoder::new(body)
        .take(MAX_IMPORT_BYTES as u64 + 1)
        .read_to_end(&mut archive)
        .map_err(|err| Refusal::unprocessable(format!("not a gzip archive: {err}")))?;
    if archive.len() > MAX_IMPORT_BYTES {
        return Err(Refusal::unprocessable(format!(
            "the archive unpacks to more than {MAX_IMPORT_BYTES} bytes"
        )));
    }
    let ranges = tar_entry_ranges(&archive).map_err(Refusal::unprocessable)?;
    let archive = Bytes::from(archive);
    let mut config = None;
    let mut files = Vec::new();
    for (name, range) in ranges {
        let bytes = archive.slice(range);
        if name == CONFIG_ENTRY {
            config = Some(bytes);
            continue;
        }
        let found = ARCHIVE_KINDS.iter().find_map(|(kind, dir)| {
            name.strip_prefix(dir)?
                .strip_prefix('/')
                .map(|rest| (*kind, rest))
        });
        match found {
            Some((kind, rest)) if kind.accepts_name(rest) => {
                files.push((kind, rest.to_owned(), bytes));
            }
            _ => {
                return Err(Refusal::unprocessable(format!(
                    "the archive holds `{name}`, which a backup never contains"
                )));
            }
        }
    }
    let config = config.ok_or_else(|| Refusal::unprocessable("the archive has no config.json"))?;
    Ok((config, files))
}

impl Panel {
    pub(super) fn export_config(&self, redacted: bool) -> Result<Vec<u8>, Refusal> {
        redacted_json(&self.context.engine.load(), redacted)
    }

    pub(super) async fn export_archive(
        &self,
        redacted: bool,
        sets: bool,
        templates: bool,
    ) -> Result<Vec<u8>, Refusal> {
        let config = redacted_json(&self.context.engine.load(), redacted)?;
        let files = SyncedFiles::new(self.context.layout.clone());
        // Compressed as it is written, so only the result and one file at a time are held.
        tokio::task::spawn_blocking(move || {
            let mut archive = GzEncoder::new(Vec::new(), Compression::default());
            tar_append(&mut archive, CONFIG_ENTRY, &config).map_err(Refusal::internal)?;
            for (kind, dir) in ARCHIVE_KINDS {
                let wanted = if kind == FileKind::Template {
                    templates
                } else {
                    sets
                };
                if !wanted {
                    continue;
                }
                for name in files.names(kind).map_err(Refusal::internal)? {
                    let bytes = match files.read(kind, &name) {
                        Ok(bytes) => bytes,
                        Err(err) => {
                            tracing::warn!(%err, "Leaving an unreadable file out of the backup");
                            continue;
                        }
                    };
                    tar_append(&mut archive, &format!("{dir}/{name}"), &bytes)
                        .map_err(Refusal::internal)?;
                }
            }
            archive
                .write_all(&[0; 2 * BLOCK])
                .map_err(Refusal::internal)?;
            archive.finish().map_err(Refusal::internal)
        })
        .await
        .map_err(Refusal::internal)?
    }

    /// Takes a `config.json` or an archive made by [`Self::export_archive`], and checks it as a
    /// save would, before anything is written.
    async fn parse_import(&self, body: Bytes, keep_node: bool) -> Result<Import, Refusal> {
        let (config_bytes, files) = if body.starts_with(&[0x1f, 0x8b]) {
            tokio::task::spawn_blocking(move || unpack_import(&body))
                .await
                .map_err(Refusal::internal)??
        } else {
            (body, Vec::new())
        };

        let (parsed, unknown): (DitchConfig, _) =
            crate::config::parse_reporting_unknown(&config_bytes)
                .map_err(|err| Refusal::unprocessable(format!("config.json: {err}")))?;
        super::api::refuse_unknown_keys(&unknown)?;
        let current = self.context.engine.snapshot();
        let config = settle(parsed.clone(), &current, keep_node);
        validate_config(&config).map_err(Refusal::unprocessable)?;
        Ok(Import {
            parsed,
            config,
            files,
        })
    }

    pub(super) async fn preview_import(
        &self,
        body: Bytes,
        keep_node: bool,
    ) -> Result<ImportPreview, Refusal> {
        let redacted_secrets_kept = body.windows(10).any(|window| window == b"<redacted>");
        let import = self.parse_import(body, keep_node).await?;
        let current = self.context.engine.snapshot();
        let synced = SyncedFiles::new(self.context.layout.clone());
        let files = tokio::task::spawn_blocking(move || {
            let existing: HashMap<(FileKind, String), Vec<u8>> = import
                .files
                .iter()
                .filter_map(|(kind, name, _)| {
                    Some(((*kind, name.clone()), synced.read(*kind, name).ok()?))
                })
                .collect();
            import
                .files
                .iter()
                .map(|(kind, name, bytes)| ImportedFile {
                    kind: *kind,
                    name: name.clone(),
                    status: match existing.get(&(*kind, name.clone())) {
                        None => "new",
                        Some(old) if old[..] == bytes[..] => "same",
                        Some(_) => "changed",
                    },
                })
                .collect::<Vec<_>>()
        })
        .await
        .map_err(Refusal::internal)?;
        Ok(ImportPreview {
            redacted_secrets_kept,
            changes: config_changes(&current, &import.config),
            files,
        })
    }

    pub(super) async fn apply_import(
        &self,
        body: Bytes,
        keep_node: bool,
    ) -> Result<serde_json::Value, Refusal> {
        let import = self.parse_import(body, keep_node).await?;
        let written = import.files.len();
        if written > 0 {
            let files = import.files;
            self.on_files(move |synced| {
                for (kind, name, bytes) in &files {
                    synced.write(*kind, name, bytes)?;
                }
                Ok(())
            })
            .await?;
            self.context
                .ip_sets
                .reload()
                .await
                .map_err(Refusal::unprocessable)?;
            if let Some(local) = &self.context.local {
                local
                    .refresh
                    .error_pages
                    .reload(self.context.engine.snapshot())
                    .await;
            }
        }
        let parsed = import.parsed;
        self.edit_config_noted(Some("Imported a backup".to_owned()), move |current| {
            // Settled again: a token revoked or a password changed while the files were written
            // must not come back.
            *current = settle(parsed, current, keep_node);
            Ok(())
        })
        .await?;
        self.context.manager.request_sync();
        if written > 0 {
            self.activity.record(
                ActivityKind::Import,
                format!("Imported {written} files from a backup"),
                Vec::new(),
            );
        }
        Ok(serde_json::json!({ "files": written }))
    }
}

/// What an import would save: the secrets a redacted backup leaves out, this node's own settings
/// with `keep_node`, and the sign-in credentials all come from `current`.
fn settle(mut parsed: DitchConfig, current: &DitchConfig, keep_node: bool) -> DitchConfig {
    restore(&mut parsed, current);
    if keep_node {
        parsed = parsed.for_node(current);
    }
    keep_account(&mut parsed, current);
    parsed
}

/// The sign-in credentials change only through the account routes, which ask for the password and
/// the second factor; an import only needs a session.
fn keep_account(config: &mut DitchConfig, current: &DitchConfig) {
    let (panel, current) = (&mut config.panel, &current.panel);
    panel.admin_username.clone_from(&current.admin_username);
    panel.password_hash.clone_from(&current.password_hash);
    panel.totp_secret.clone_from(&current.totp_secret);
    panel
        .totp_recovery_codes
        .clone_from(&current.totp_recovery_codes);
    panel.passkeys.clone_from(&current.passkeys);
    panel.api_tokens.clone_from(&current.api_tokens);
    panel.users.clone_from(&current.users);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_revoked_during_an_import_stays_revoked() {
        let token = |id: &str| {
            serde_json::from_value(serde_json::json!({
                "id": id, "name": id, "digest": "00", "permissions": {}, "created": 1,
            }))
            .expect("token")
        };
        let mut before = DitchConfig::default();
        before.panel.api_tokens = vec![token("one"), token("two")];
        before.panel.password_hash = Some("old".to_owned());
        let mut now = before.clone();
        now.panel.api_tokens.truncate(1);
        now.panel.password_hash = Some("new".to_owned());

        let saved = settle(before, &now, true);

        assert_eq!(saved.panel.api_tokens, now.panel.api_tokens);
        assert_eq!(saved.panel.password_hash.as_deref(), Some("new"));
    }

    #[test]
    fn an_archive_reads_back_what_was_written() {
        let long = format!("templates/errors/{}/403.html", "d".repeat(110));
        let mut archive = Vec::new();
        assert!(tar_append(&mut archive, CONFIG_ENTRY, b"{}").expect("write"));
        assert!(tar_append(&mut archive, &long, b"<p>no</p>").expect("write"));
        assert!(
            tar_append(&mut archive, "ipsets/geoip/PL.cidr", &vec![b'1'; 1500]).expect("write")
        );
        archive.extend_from_slice(&[0; 2 * BLOCK]);

        let entries = tar_entries(&archive).expect("entries");

        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0], (CONFIG_ENTRY.to_string(), b"{}".to_vec()));
        assert_eq!(entries[1].0, long);
        assert_eq!(entries[2].1.len(), 1500);
    }

    #[test]
    fn headers_carry_a_valid_checksum() {
        let header = tar_header("config.json", 2).expect("header");
        let stored = u32::from_str_radix(field_text(&header[148..154]), 8).expect("octal");
        let mut blank = header;
        blank[148..156].copy_from_slice(b"        ");
        assert_eq!(
            stored,
            blank.iter().map(|byte| u32::from(*byte)).sum::<u32>()
        );
    }

    #[test]
    fn a_truncated_archive_is_refused() {
        let mut archive = Vec::new();
        tar_append(&mut archive, "config.json", &vec![b'x'; 2000]).expect("write");
        archive.truncate(1000);

        assert!(tar_entries(&archive).is_err());
    }
}
