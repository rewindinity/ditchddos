use super::Panel;
use super::api::{json_body, listed, query_param, set_name, set_xdp};
use super::tokens::TokenGrant;
use crate::cluster::FileKind;
use crate::config::DitchConfig;
use crate::ipset::IpSetCategory;
use crate::server::admin::{ApiResponse, Refusal, read_body, reply};
use http::{Method, Request, StatusCode};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;

#[derive(Debug, Serialize)]
struct IpSetView {
    category: FileKind,
    name: String,
    file: String,
    ipv4_prefixes: usize,
    ipv6_prefixes: usize,
    invalid_lines: usize,
    xdp: Option<bool>,
    /// An ASN set loaded as L3 `pass`.
    #[serde(skip_serializing_if = "Option::is_none")]
    xdp_pass: Option<bool>,
    /// Whether the preset that blocks this kind of set at L3 is on.
    preset_enabled: Option<bool>,
    /// The feed that writes this file, which refuses uploads and deletes while it does.
    feed: Option<String>,
    /// `false` while L7 leaves the set to XDP.
    in_l7: bool,
    /// What the last change of a feed-written set did.
    feed_state: Option<FeedFigures>,
}

#[derive(Debug, Serialize)]
struct FeedFigures {
    entries: u64,
    removed: crate::feeds::Removed,
    last_change: Option<u64>,
    last_change_entries: i64,
    last_success: Option<u64>,
    xdp_only: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct XdpSync {
    #[serde(default)]
    enabled: bool,
    /// The L3 `pass` list instead of the drop preset.
    #[serde(default)]
    pass: bool,
    /// `pass`, `drop` or `continue`, which takes the place of `enabled` and `pass`.
    #[serde(default)]
    action: Option<String>,
}

fn category_kind(category: IpSetCategory) -> FileKind {
    match category {
        IpSetCategory::GeoIp => FileKind::Geoip,
        IpSetCategory::Malicious => FileKind::Malicious,
        IpSetCategory::Uptime => FileKind::Uptime,
        IpSetCategory::Proxies => FileKind::Proxies,
        IpSetCategory::Asn => FileKind::Asn,
        IpSetCategory::Bots => FileKind::Bots,
    }
}

/// An allow list, so that a kind added later, such as one holding keys, stays out of reach of the
/// datasets permission.
fn parse_ipset_kind(raw: &str) -> Result<FileKind, Refusal> {
    match FileKind::parse(raw) {
        Some(
            kind @ (FileKind::Geoip
            | FileKind::Malicious
            | FileKind::Uptime
            | FileKind::Proxies
            | FileKind::Asn
            | FileKind::Bots),
        ) => Ok(kind),
        _ => Err(Refusal::not_found("unknown IP set category")),
    }
}

fn xdp_pass_list(config: &mut DitchConfig, kind: FileKind) -> Option<&mut Vec<String>> {
    match kind {
        FileKind::Geoip => Some(&mut config.xdp.xdp_geoblock_pass_sets),
        FileKind::Malicious => Some(&mut config.xdp.xdp_malicious_pass_sets),
        FileKind::Asn => Some(&mut config.xdp.xdp_asn_pass_sets),
        _ => None,
    }
}

fn xdp_list(config: &mut DitchConfig, kind: FileKind) -> Option<&mut Vec<String>> {
    match kind {
        FileKind::Geoip => Some(&mut config.xdp.xdp_geoblock_sets),
        FileKind::Malicious => Some(&mut config.xdp.xdp_malicious_sets),
        FileKind::Asn => Some(&mut config.xdp.xdp_asn_sets),
        FileKind::Uptime
        | FileKind::Proxies
        | FileKind::Bots
        | FileKind::Template
        | FileKind::Bans
        | FileKind::UnderAttack
        | FileKind::Certificate
        | FileKind::AcmeCertificate
        | FileKind::Agents => None,
    }
}

/// ASN files are stored as `AS<n>.cidr`; `as64500.cidr` or `64500.cidr` names the same set.
fn canonical_set_file<'a>(category: &str, file: &'a str) -> std::borrow::Cow<'a, str> {
    match crate::ipset::asn_set_name(file).filter(|_| category == "asn") {
        Some(set) if file.to_ascii_lowercase().ends_with(".cidr") => {
            std::borrow::Cow::Owned(format!("{set}.cidr"))
        }
        _ => std::borrow::Cow::Borrowed(file),
    }
}

impl Panel {
    pub(super) async fn ipsets_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["ipsets"]) => reply(Ok(self.ip_sets())),
            (&Method::PUT, ["ipsets", category, file]) => {
                reply(self.upload_ip_set(category, file, req).await)
            }
            (&Method::DELETE, ["ipsets", category, file]) => {
                let file = canonical_set_file(category, file);
                reply(self.delete_ip_set(category, &file).await)
            }
            (&Method::PUT, ["ipsets", category, file, "xdp"]) => {
                let file = canonical_set_file(category, file);
                reply(self.set_ip_set_xdp(category, &file, req).await)
            }
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    fn ip_sets(&self) -> Vec<IpSetView> {
        let config = self.context.engine.load();
        let snapshot = self.context.ip_sets.load();
        let mut figures = HashMap::new();
        if let Some(feeds) = &self.context.feeds {
            for feed in feeds.report().feeds {
                figures.insert(feed.file.to_ascii_lowercase(), (feed.state, feed.xdp_only));
            }
            for country in feeds.countries_report().countries {
                figures.insert(
                    format!("geoip/{}.cidr", country.iso.to_ascii_lowercase()),
                    (country.state, false),
                );
            }
        }
        snapshot
            .sets()
            .iter()
            .map(|set| {
                let category = category_kind(set.category);
                let mut xdp_pass = None;
                let (xdp, preset_enabled) = match category {
                    FileKind::Geoip => {
                        xdp_pass = Some(listed(&config.xdp.xdp_geoblock_pass_sets, &set.name));
                        (
                            Some(config.xdp.xdp_geoblock_sets.contains(&set.name)),
                            Some(config.xdp.preset_geoblock),
                        )
                    }
                    FileKind::Malicious => {
                        xdp_pass = Some(listed(&config.xdp.xdp_malicious_pass_sets, &set.name));
                        (
                            Some(config.xdp.xdp_malicious_sets.contains(&set.name)),
                            Some(config.xdp.preset_malicious),
                        )
                    }
                    FileKind::Asn => {
                        xdp_pass = Some(listed(&config.xdp.xdp_asn_pass_sets, &set.name));
                        (
                            Some(listed(&config.xdp.xdp_asn_sets, &set.name)),
                            Some(config.xdp.preset_asn),
                        )
                    }
                    FileKind::Uptime
                    | FileKind::Proxies
                    | FileKind::Bots
                    | FileKind::Template
                    | FileKind::Bans
                    | FileKind::UnderAttack
                    | FileKind::Certificate
                    | FileKind::AcmeCertificate
                    | FileKind::Agents => (None, None),
                };
                let file = set
                    .path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let feed = crate::feeds::owner_of(&config.feeds, category, &file);
                let feed_state = feed
                    .as_ref()
                    .and(figures.get(&format!("{}/{file}", category.as_str()).to_ascii_lowercase()))
                    .filter(|(state, _)| state.digest.is_some() || state.last_change.is_some())
                    .map(|(state, xdp_only)| FeedFigures {
                        entries: state.entries,
                        removed: state.removed,
                        last_change: state.last_change,
                        last_change_entries: state.last_change_entries,
                        last_success: state.last_success,
                        xdp_only: *xdp_only,
                    });
                let (ipv4_prefixes, ipv6_prefixes) = match (&feed_state, set.in_l7) {
                    (Some(_), false) => figures
                        .get(&format!("{}/{file}", category.as_str()).to_ascii_lowercase())
                        .map_or((0, 0), |(state, _)| {
                            (
                                usize::try_from(state.prefixes_v4).unwrap_or(usize::MAX),
                                usize::try_from(state.prefixes_v6).unwrap_or(usize::MAX),
                            )
                        }),
                    _ => (set.ipv4_prefixes, set.ipv6_prefixes),
                };
                IpSetView {
                    category,
                    name: set.name.clone(),
                    feed,
                    file,
                    ipv4_prefixes,
                    ipv6_prefixes,
                    invalid_lines: set.invalid_lines,
                    xdp,
                    xdp_pass,
                    preset_enabled,
                    in_l7: set.in_l7,
                    feed_state,
                }
            })
            .collect()
    }

    pub(super) async fn on_files<T: Send + 'static>(
        &self,
        task: impl FnOnce(crate::cluster::SyncedFiles) -> Result<T, crate::cluster::SyncedFileError>
        + Send
        + 'static,
    ) -> Result<T, Refusal> {
        let files = self.files.clone();
        match tokio::task::spawn_blocking(move || task(files)).await {
            Ok(outcome) => Ok(outcome?),
            Err(err) => Err(Refusal::internal(err)),
        }
    }

    pub(super) async fn reload_ip_sets(&self) -> Result<(), Refusal> {
        self.context
            .ip_sets
            .reload()
            .await
            .map_err(Refusal::unprocessable)?;
        self.context.manager.request_sync();
        Ok(())
    }

    async fn upload_ip_set(
        &self,
        category: &str,
        file: &str,
        req: Request<Incoming>,
    ) -> Result<Vec<IpSetView>, Refusal> {
        let kind = parse_ipset_kind(category)?;
        // A list in another format is rewritten as `.cidr`, so that every node reads one grammar.
        let format = query_param(req.uri(), "format")
            .filter(|format| !format.is_empty() && format != "auto")
            .or_else(|| {
                file.rsplit_once('.')
                    .map(|(_, extension)| extension.to_ascii_lowercase())
                    .filter(|extension| {
                        matches!(extension.as_str(), "txt" | "csv" | "tsv" | "json" | "list")
                    })
            });
        if let Some(format) = &format
            && !matches!(
                format.as_str(),
                "cidr" | "txt" | "csv" | "tsv" | "json" | "list"
            )
        {
            return Err(Refusal::unprocessable("format is cidr, txt, csv or json"));
        }
        let normalize_as = format.filter(|format| format != "cidr");
        let renamed;
        let file = match (file.rsplit_once('.'), &normalize_as) {
            (Some((stem, _)), Some(_)) => {
                renamed = format!("{stem}.cidr");
                renamed.as_str()
            }
            (None, Some(_)) => {
                renamed = format!("{file}.cidr");
                renamed.as_str()
            }
            _ => file,
        };
        let canonical;
        let file = match crate::ipset::asn_set_name(file).filter(|_| kind == FileKind::Asn) {
            Some(set) => {
                canonical = format!("{set}.cidr");
                canonical.as_str()
            }
            None => file,
        };
        self.refuse_feed_file(kind, file)?;
        if !kind.accepts_name(file) {
            return Err(Refusal::unprocessable(
                "use a name like PL.cidr: letters, digits, dots, dashes and underscores",
            ));
        }

        // Set names match without case, so `pl.cidr` beside `PL.cidr` would stop every later
        // reload.
        let wanted = set_name(kind, file).to_ascii_lowercase();
        let existing = self.ip_sets().into_iter().find(|set| {
            set.category == kind
                && set_name(kind, &set.file).to_ascii_lowercase() == wanted
                && set.file != file
        });
        if let Some(existing) = existing {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                format!("{} already exists under that name", existing.file),
            ));
        }

        let wants_xdp = query_param(req.uri(), "xdp").as_deref() == Some("true");
        let mut bytes = read_body(req.into_body(), kind.max_bytes()).await?;
        if let Some(format) = normalize_as {
            let json = format == "json";
            let normalized = tokio::task::spawn_blocking(move || {
                crate::feeds::normalize_ip_upload(&bytes, json)
            })
            .await
            .map_err(Refusal::internal)?;
            if normalized.entries == 0 {
                return Err(Refusal::unprocessable(match normalized.first_invalid {
                    Some(sample) => format!(
                        "no address or network in the list; {} lines did not parse, the first being {sample:?}",
                        normalized.invalid_lines
                    ),
                    None => "no address or network in the list".to_string(),
                }));
            }
            let header = format!(
                "# Uploaded as {format}: {} entries, {} unreadable lines, {} too broad.\n",
                normalized.entries, normalized.invalid_lines, normalized.too_broad
            );
            bytes = bytes::Bytes::from(header + &normalized.text);
        }
        let name = file.to_owned();
        let previous = self
            .on_files(move |files| {
                let previous = files.read(kind, &name).ok();
                files.write(kind, &name, &bytes).map(|()| previous)
            })
            .await?;
        if let Err(refusal) = self.reload_ip_sets().await {
            // A file the node cannot load would fail every later reload and the next start too.
            let name = file.to_owned();
            let _ = self
                .on_files(move |files| match previous {
                    Some(previous) => files.write(kind, &name, &previous),
                    None => files.remove(kind, &name).map(drop),
                })
                .await;
            return Err(refusal);
        }

        if wants_xdp {
            let set = set_name(kind, file);
            self.edit_config(move |config| {
                if let Some(list) = xdp_list(config, kind) {
                    set_xdp(list, &set, true);
                }
                Ok(())
            })
            .await?;
        }
        Ok(self.ip_sets())
    }

    fn refuse_feed_file(&self, kind: FileKind, file: &str) -> Result<(), Refusal> {
        match crate::feeds::owner_of(&self.context.engine.load().feeds, kind, file) {
            Some(job) if job == crate::feeds::COUNTRIES_JOB => Err(Refusal::new(
                StatusCode::CONFLICT,
                format!(
                    "{file} is filled from RIPEstat; set its provider to upload under feeds.countries first"
                ),
            )),
            Some(job) if job == crate::feeds::ASNS_JOB => Err(Refusal::new(
                StatusCode::CONFLICT,
                format!("{file} is filled from RIPEstat; remove it from feeds.asns first"),
            )),
            Some(feed) => Err(Refusal::new(
                StatusCode::CONFLICT,
                format!("{file} is written by the feed {feed}; remove the feed first"),
            )),
            None => Ok(()),
        }
    }

    async fn delete_ip_set(&self, category: &str, file: &str) -> Result<Vec<IpSetView>, Refusal> {
        let kind = parse_ipset_kind(category)?;
        self.refuse_feed_file(kind, file)?;
        let name = file.to_owned();
        let removed = self
            .on_files(move |files| files.remove(kind, &name))
            .await?;
        if !removed {
            return Err(Refusal::not_found(format!("no set named {file}")));
        }
        self.reload_ip_sets().await?;

        let set = set_name(kind, file);
        self.edit_config(move |config| {
            if let Some(list) = xdp_list(config, kind) {
                set_xdp(list, &set, false);
            }
            if let Some(list) = xdp_pass_list(config, kind) {
                set_xdp(list, &set, false);
            }
            Ok(())
        })
        .await?;
        Ok(self.ip_sets())
    }

    async fn set_ip_set_xdp(
        &self,
        category: &str,
        file: &str,
        req: Request<Incoming>,
    ) -> Result<Vec<IpSetView>, Refusal> {
        let kind = parse_ipset_kind(category)?;
        let sync: XdpSync = json_body(req).await?;
        let action = match sync.action.as_deref() {
            Some(action @ ("pass" | "drop" | "continue")) => action.to_owned(),
            Some(_) => {
                return Err(Refusal::unprocessable("action is pass, drop or continue"));
            }
            None if sync.pass && sync.enabled => "pass".to_owned(),
            None if sync.pass => "continue".to_owned(),
            None if sync.enabled => "drop".to_owned(),
            None => "continue".to_owned(),
        };
        let set = set_name(kind, file);
        self.edit_config(move |config| {
            if xdp_list(config, kind).is_none() {
                return Err(Refusal::unprocessable("this kind of set never goes to XDP"));
            }
            // A set has one action, so choosing one clears the other list.
            if let Some(list) = xdp_list(config, kind) {
                set_xdp(list, &set, action == "drop");
            }
            if let Some(list) = xdp_pass_list(config, kind) {
                set_xdp(list, &set, action == "pass");
            }
            Ok(())
        })
        .await?;
        Ok(self.ip_sets())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_address_lists_are_ip_set_categories() {
        let accepted: Vec<&str> = FileKind::ALL
            .into_iter()
            .map(FileKind::as_str)
            .filter(|kind| parse_ipset_kind(kind).is_ok())
            .collect();
        assert_eq!(
            accepted,
            ["geoip", "malicious", "uptime", "proxies", "asn", "bots"]
        );
    }
}
