use super::Panel;
use super::api::json_body;
use super::api::{query_param, set_xdp};
use super::tokens::TokenGrant;
use crate::challenge::unix_now;
use crate::cluster::FileKind;
use crate::config::{ThreatsConfig, validate_threats};
use crate::server::admin::Refusal;
use crate::server::admin::{ApiResponse, reply};
use crate::threats::ThreatRecord;
use http::{Method, Request};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::net::IpAddr;
use std::net::SocketAddr;

/// Holds the addresses promoted to a permanent block.
pub(super) const LOCAL_BLOCKLIST: &str = "local-blocklist";
const DEFAULT_LIMIT: usize = 1000;
const MAX_LIMIT: usize = 200_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selection {
    #[serde(default)]
    ips: Vec<String>,
    /// Every address at or over this many violations, when `ips` is empty.
    #[serde(default)]
    min_violations: Option<u64>,
    #[serde(default)]
    all: bool,
    #[serde(default)]
    xdp: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ThreatSettingsUpdate {
    report_enabled: bool,
    report_threshold: u32,
    report_cooldown_secs: u64,
    /// `None` keeps the stored key and an empty string removes it.
    #[serde(default)]
    abuseipdb_api_key: Option<String>,
    #[serde(default)]
    sniffcat_api_key: Option<String>,
}

#[derive(Serialize)]
pub(super) struct ThreatSettingsView {
    report_enabled: bool,
    report_threshold: u32,
    report_cooldown_secs: u64,
    abuseipdb_key_set: bool,
    sniffcat_key_set: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AdaptiveSettings {
    adaptive: crate::config::AdaptiveConfig,
    repeat_bans: crate::config::RepeatBansConfig,
    /// Left as it is when absent, as clients from before it existed do not send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pentest_guard: Option<crate::config::PentestGuardConfig>,
}

pub(super) fn settings_view(config: &ThreatsConfig) -> ThreatSettingsView {
    ThreatSettingsView {
        report_enabled: config.report_enabled,
        report_threshold: config.report_threshold,
        report_cooldown_secs: config.report_cooldown_secs,
        abuseipdb_key_set: config.abuseipdb_api_key.is_some(),
        sniffcat_key_set: config.sniffcat_api_key.is_some(),
    }
}

fn parse_ips(raw: &[String]) -> Result<Vec<IpAddr>, Refusal> {
    raw.iter()
        .map(|ip| {
            ip.trim()
                .parse::<IpAddr>()
                .map_err(|_| Refusal::unprocessable(format!("`{ip}` is not an IP address")))
        })
        .collect()
}

fn keep_key(slot: &mut Option<String>, update: Option<String>) {
    match update.map(|key| key.trim().to_owned()) {
        Some(key) if key.is_empty() => *slot = None,
        Some(key) => *slot = Some(key),
        None => {}
    }
}

impl Panel {
    pub(super) async fn update_scan_protection(
        &self,
        update: crate::config::ScanProtectionConfig,
    ) -> Result<crate::config::ScanProtectionConfig, Refusal> {
        update
            .validate("scan_protection")
            .map_err(Refusal::unprocessable)?;
        self.edit_config(move |config| {
            config.scan_protection = update;
            Ok(())
        })
        .await?;
        Ok(update)
    }

    pub(super) async fn update_adaptive(
        &self,
        update: AdaptiveSettings,
    ) -> Result<AdaptiveSettings, Refusal> {
        update
            .adaptive
            .validate("adaptive")
            .and_then(|()| update.repeat_bans.validate("repeat_bans"))
            .and_then(|()| {
                update
                    .pentest_guard
                    .map_or(Ok(()), |guard| guard.validate("pentest_guard"))
            })
            .map_err(Refusal::unprocessable)?;
        self.edit_config(move |config| {
            config.adaptive = update.adaptive;
            config.repeat_bans = update.repeat_bans;
            if let Some(guard) = update.pentest_guard {
                config.pentest_guard = guard;
            }
            Ok(())
        })
        .await?;
        Ok(update)
    }

    pub(super) fn threats(&self, uri: &http::Uri) -> serde_json::Value {
        let limit = query_param(uri, "limit")
            .and_then(|raw| raw.parse::<usize>().ok())
            .map_or(DEFAULT_LIMIT, |limit| limit.clamp(1, MAX_LIMIT));
        let summary = self.context.threats.top(limit);
        json!({
            "records": summary.records,
            "total": summary.total,
            "promoted": summary.promoted,
            "violations": summary.violations,
            "blocklist": LOCAL_BLOCKLIST,
        })
    }

    fn select_threats(&self, selection: &Selection) -> Result<Vec<ThreatRecord>, Refusal> {
        if !selection.ips.is_empty() {
            let ips = parse_ips(&selection.ips)?;
            return Ok(ips
                .into_iter()
                .filter_map(|ip| self.context.threats.get(ip))
                .collect());
        }
        let min = selection.min_violations.unwrap_or(0);
        match (selection.all, selection.min_violations) {
            (false, None) => Err(Refusal::unprocessable(
                "name the addresses, or a minimum number of violations",
            )),
            _ => Ok(self
                .context
                .threats
                .all()
                .into_iter()
                .filter(|record| record.violations >= min)
                .collect()),
        }
    }

    /// Adds the addresses to one list that survives restarts and goes to every node.
    pub(super) async fn promote_threats(
        &self,
        selection: Selection,
    ) -> Result<serde_json::Value, Refusal> {
        let chosen: Vec<IpAddr> = self
            .select_threats(&selection)?
            .into_iter()
            .map(|record| record.ip)
            .collect();
        if chosen.is_empty() {
            return Err(Refusal::unprocessable("no recorded address matches"));
        }
        // A forged flood can get a trusted proxy or an admin host recorded; the block list must
        // not take them, as fetched feeds do not.
        let config = self.context.engine.snapshot();
        let maps = self
            .context
            .local
            .as_ref()
            .and_then(|local| local.maps.clone());
        let (chosen, protected): (Vec<IpAddr>, Vec<IpAddr>) =
            tokio::task::spawn_blocking(move || {
                let guard = crate::bans::ProtectedNetworks::gather(
                    &config,
                    maps.as_deref(),
                    &crate::bans::local_addresses(),
                    None,
                );
                chosen.into_iter().partition(|ip| {
                    guard
                        .conflict(crate::bans::BanTarget::Address(*ip))
                        .is_none()
                })
            })
            .await
            .map_err(Refusal::internal)?;
        if chosen.is_empty() {
            return Err(Refusal::unprocessable(
                "every matching address is protected: a trusted proxy, admin network or this node",
            ));
        }

        // Held from read to reload, so that two promotions keep each other's addresses.
        let _serialized = self.blocklist_edits.lock().await;
        let name = format!("{LOCAL_BLOCKLIST}.cidr");
        let read_name = name.clone();
        let existing = self
            .on_files(move |files| Ok(files.read(FileKind::Malicious, &read_name).ok()))
            .await?;
        let mut text = existing
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default();
        let present: HashSet<String> = text
            .lines()
            .map(|line| line.trim().to_ascii_lowercase())
            .collect();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        let mut added = 0;
        for ip in &chosen {
            let line = ip.to_string();
            if !present.contains(&line.to_ascii_lowercase()) {
                text.push_str(&line);
                text.push('\n');
                added += 1;
            }
        }
        if added > 0 {
            self.on_files(move |files| files.write(FileKind::Malicious, &name, text.as_bytes()))
                .await?;
            self.reload_ip_sets().await?;
        }
        self.context.threats.mark_promoted(&chosen);
        if selection.xdp {
            self.edit_config(|config| {
                set_xdp(&mut config.xdp.xdp_malicious_sets, LOCAL_BLOCKLIST, true);
                Ok(())
            })
            .await?;
        }
        Ok(json!({
            "added": added,
            "already_listed": chosen.len() - added,
            "protected": protected,
            "set": LOCAL_BLOCKLIST,
        }))
    }

    pub(super) fn forget_threats(
        &self,
        selection: &Selection,
    ) -> Result<serde_json::Value, Refusal> {
        let removed =
            if selection.all && selection.ips.is_empty() && selection.min_violations.is_none() {
                self.context.threats.clear()
            } else {
                let ips: Vec<IpAddr> = self
                    .select_threats(selection)?
                    .into_iter()
                    .map(|record| record.ip)
                    .collect();
                self.context.threats.remove(&ips)
            };
        Ok(json!({ "removed": removed, "at": unix_now() }))
    }

    pub(super) async fn update_threat_settings(
        &self,
        update: ThreatSettingsUpdate,
    ) -> Result<serde_json::Value, Refusal> {
        self.edit_config(move |config| {
            let threats = &mut config.threats;
            threats.report_enabled = update.report_enabled;
            threats.report_threshold = update.report_threshold;
            threats.report_cooldown_secs = update.report_cooldown_secs;
            keep_key(&mut threats.abuseipdb_api_key, update.abuseipdb_api_key);
            keep_key(&mut threats.sniffcat_api_key, update.sniffcat_api_key);
            validate_threats(threats).map_err(Refusal::unprocessable)?;
            if threats.report_enabled
                && threats.abuseipdb_api_key.is_none()
                && threats.sniffcat_api_key.is_none()
            {
                return Err(Refusal::unprocessable(
                    "add an AbuseIPDB or SniffCat API key before turning reporting on",
                ));
            }
            Ok(())
        })
        .await?;
        Ok(
            serde_json::to_value(settings_view(&self.context.engine.load().threats))
                .unwrap_or_default(),
        )
    }
}

impl Panel {
    pub(super) async fn threats_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        _peer: SocketAddr,
        _grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["threats"]) => reply(Ok::<_, Refusal>(self.threats(req.uri()))),
            (&Method::POST, ["threats", "promote"]) => match json_body(req).await {
                Ok(selection) => reply(self.promote_threats(selection).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["threats", "forget"]) => match json_body(req).await {
                Ok(selection) => reply(self.forget_threats(&selection)),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }
}
