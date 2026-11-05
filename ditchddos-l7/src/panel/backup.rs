use super::Panel;
use super::activity::{ActivityKind, Change, config_changes};
use super::secrets::{redact, restore};
use crate::cluster::{FileKind, SyncedFiles};
use crate::config::DitchConfig;
use crate::config_check::validate_config;
use crate::server::admin::Refusal;
use async_compression::tokio::bufread::GzipDecoder;
use async_compression::tokio::write::GzipEncoder;
use serde::Serialize;
use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) const MAX_IMPORT_BYTES: usize = 128 * 1024 * 1024;
const BLOCK: usize = 512;
const CONFIG_ENTRY: &str = "config.json";
const ARCHIVE_KINDS: [(FileKind, &str); 5] = [
    (FileKind::Geoip, "ipsets/geoip"),
    (FileKind::Malicious, "ipsets/malicious"),
    (FileKind::Uptime, "ipsets/uptime"),
    (FileKind::Proxies, "ipsets/proxies"),
    (FileKind::Template, "templates/errors"),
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

fn tar_append(archive: &mut Vec<u8>, name: &str, bytes: &[u8]) -> bool {
    let Some(header) = tar_header(name, bytes.len()) else {
        return false;
    };
    archive.extend_from_slice(&header);
    archive.extend_from_slice(bytes);
    archive.resize(archive.len().next_multiple_of(BLOCK), 0);
    true
}

fn field_text(field: &[u8]) -> &str {
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).unwrap_or("").trim()
}

/// Regular files only; anything else in the archive is skipped.
fn tar_entries(archive: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut entries = Vec::new();
    let mut offset = 0;
    while offset + BLOCK <= archive.len() {
        let header = &archive[offset..offset + BLOCK];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let size = usize::from_str_radix(field_text(&header[124..136]), 8)
            .map_err(|_| "the archive has a damaged header".to_string())?;
        let name = field_text(&header[..100]);
        let prefix = field_text(&header[345..500]);
        let name = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let start = offset + BLOCK;
        let end = start
            .checked_add(size)
            .filter(|end| *end <= archive.len())
            .ok_or_else(|| "the archive is cut short".to_string())?;
        if matches!(header[156], b'0' | 0) {
            entries.push((
                name.trim_start_matches("./").to_owned(),
                archive[start..end].to_vec(),
            ));
        }
        offset = start + size.next_multiple_of(BLOCK);
    }
    Ok(entries)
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

struct Import {
    config: DitchConfig,
    files: Vec<(FileKind, String, Vec<u8>)>,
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
        let archive = tokio::task::spawn_blocking(move || {
            let mut archive = Vec::new();
            tar_append(&mut archive, CONFIG_ENTRY, &config);
            let manifest = files.manifest().map_err(Refusal::internal)?;
            for (kind, dir) in ARCHIVE_KINDS {
                let wanted = if kind == FileKind::Template {
                    templates
                } else {
                    sets
                };
                if !wanted {
                    continue;
                }
                for file in manifest.iter().filter(|file| file.kind == kind) {
                    let bytes = files.read(kind, &file.name).map_err(Refusal::internal)?;
                    tar_append(&mut archive, &format!("{dir}/{}", file.name), &bytes);
                }
            }
            archive.extend_from_slice(&[0; 2 * BLOCK]);
            Ok::<_, Refusal>(archive)
        })
        .await
        .map_err(Refusal::internal)??;

        let mut encoder = GzipEncoder::new(Vec::new());
        encoder
            .write_all(&archive)
            .await
            .map_err(Refusal::internal)?;
        encoder.shutdown().await.map_err(Refusal::internal)?;
        Ok(encoder.into_inner())
    }

    /// Takes a `config.json` or an archive made by [`Self::export_archive`], and checks it as a
    /// save would, before anything is written.
    async fn parse_import(&self, body: &[u8], keep_node: bool) -> Result<Import, Refusal> {
        let (config_bytes, files) = if body.starts_with(&[0x1f, 0x8b]) {
            let mut archive = Vec::new();
            GzipDecoder::new(body)
                .take(MAX_IMPORT_BYTES as u64)
                .read_to_end(&mut archive)
                .await
                .map_err(|err| Refusal::unprocessable(format!("not a gzip archive: {err}")))?;
            let mut config = None;
            let mut files = Vec::new();
            for (name, bytes) in tar_entries(&archive).map_err(Refusal::unprocessable)? {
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
            let config =
                config.ok_or_else(|| Refusal::unprocessable("the archive has no config.json"))?;
            (config, files)
        } else {
            (body.to_vec(), Vec::new())
        };

        let mut config: DitchConfig = serde_json::from_slice(&config_bytes)
            .map_err(|err| Refusal::unprocessable(format!("config.json: {err}")))?;
        let current = self.context.engine.snapshot();
        restore(&mut config, &current);
        if keep_node {
            config = config.for_node(&current);
        }
        validate_config(&config).map_err(Refusal::unprocessable)?;
        Ok(Import { config, files })
    }

    pub(super) async fn preview_import(
        &self,
        body: &[u8],
        keep_node: bool,
    ) -> Result<ImportPreview, Refusal> {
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
                        Some(old) if old == bytes => "same",
                        Some(_) => "changed",
                    },
                })
                .collect::<Vec<_>>()
        })
        .await
        .map_err(Refusal::internal)?;
        Ok(ImportPreview {
            redacted_secrets_kept: body.windows(10).any(|window| window == b"<redacted>"),
            changes: config_changes(&current, &import.config),
            files,
        })
    }

    pub(super) async fn apply_import(
        &self,
        body: &[u8],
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
        let config = import.config;
        self.edit_config_noted(Some("Imported a backup".to_owned()), move |current| {
            *current = config;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_archive_reads_back_what_was_written() {
        let long = format!("templates/errors/{}/403.html", "d".repeat(110));
        let mut archive = Vec::new();
        assert!(tar_append(&mut archive, CONFIG_ENTRY, b"{}"));
        assert!(tar_append(&mut archive, &long, b"<p>no</p>"));
        assert!(tar_append(
            &mut archive,
            "ipsets/geoip/PL.cidr",
            &vec![b'1'; 1500]
        ));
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
        tar_append(&mut archive, "config.json", &vec![b'x'; 2000]);
        archive.truncate(1000);

        assert!(tar_entries(&archive).is_err());
    }
}
