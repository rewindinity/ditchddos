use super::access::{check_allowed_networks, network_allows};
use super::activity::ActivityKind;
use super::api::{config_body, default_true, json_body, non_empty};
use super::auth::random_hex;
use super::tokens::TokenGrant;
use super::{Panel, check_panel_config};
use crate::cluster::{NodeStatus, check_cluster_config};
use crate::config::TelemetryMode;
use crate::config::{
    CertPairConfig, ClusterTlsConfig, DitchConfig, Ipv6Config, ListenerConfig, LoggingConfig,
    PanelTlsConfig,
};
use crate::metrics::check_metrics_config;
use crate::server::admin::Refusal;
use crate::server::admin::{ApiResponse, reply};
use http::{Method, Request, StatusCode};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::IpAddr;
use std::net::SocketAddr;

#[derive(Debug, Serialize)]
struct ClusterView {
    api_key_set: bool,
    api_bind: String,
    worker_nodes: Vec<String>,
    sync_interval_secs: u64,
    tls: Option<ClusterTlsConfig>,
    statuses: Vec<NodeStatus>,
    peer_scopes: std::collections::BTreeMap<String, Vec<crate::config::SyncScope>>,
    accept: Option<Vec<crate::config::SyncScope>>,
    local_paths: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PanelSettings {
    panel_bind: String,
    host: Option<String>,
    tls: Option<PanelTlsConfig>,
    session_ttl_secs: u64,
    #[serde(default)]
    allowed_networks: Vec<String>,
    /// Left as is when absent, so older clients keep working.
    #[serde(default)]
    http3: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AcmeSettings {
    contact_email: Option<String>,
    staging: bool,
    auto_renew: bool,
    renew_before_days: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct DomainGzip {
    domain: String,
    gzip_min_bytes: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CacheSettings {
    global_cache_max_bytes: u64,
    /// Set on every domain when present.
    #[serde(default)]
    gzip_min_bytes: Option<usize>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ObservabilitySettings {
    metrics_enabled: bool,
    metrics_bind: String,
    metrics_tls: Option<CertPairConfig>,
    /// Write-only: `None` keeps it, an empty string removes it.
    #[serde(default, skip_serializing)]
    metrics_bearer_token: Option<String>,
    #[serde(default)]
    metrics_token_set: bool,
    logging: LoggingConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClusterSettings {
    worker_nodes: Vec<String>,
    api_bind: String,
    sync_interval_secs: u64,
    tls: Option<ClusterTlsConfig>,
    #[serde(default)]
    peer_scopes: std::collections::BTreeMap<String, Vec<crate::config::SyncScope>>,
    #[serde(default)]
    accept: Option<Vec<crate::config::SyncScope>>,
    #[serde(default)]
    local_paths: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NodeIdentity {
    node_id: String,
}

pub(crate) const MAX_NODE_ID_CHARS: usize = 64;

/// Names a node in telemetry rows, its `ditch_configs` row, metrics and alerts, so it stays short
/// and free of anything a URL, a label or a log line would need to escape.
pub(crate) fn check_node_id(node_id: &str) -> Result<(), String> {
    let valid = !node_id.is_empty()
        && node_id.len() <= MAX_NODE_ID_CHARS
        && node_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if valid {
        Ok(())
    } else {
        Err(format!(
            "a node name is 1 to {MAX_NODE_ID_CHARS} letters, digits, `-`, `_` or `.`"
        ))
    }
}

/// Settings this process reads only when it starts. The panel lists those that changed since.
fn restart_fields(boot: &DitchConfig, now: &DitchConfig) -> Vec<&'static str> {
    let mut fields = Vec::new();
    let mut check = |name, changed: bool| {
        if changed {
            fields.push(name);
        }
    };
    check("node_id", boot.node_id != now.node_id);
    check(
        "listeners.http_bind",
        boot.listeners.http_bind != now.listeners.http_bind,
    );
    check(
        "listeners.https_bind",
        boot.listeners.https_bind != now.listeners.https_bind,
    );
    check(
        "listeners.panel_bind",
        boot.listeners.panel_bind != now.listeners.panel_bind,
    );
    check("ipv6.prefer", boot.ipv6.prefer != now.ipv6.prefer);
    check(
        "listeners.post_quantum",
        boot.listeners.post_quantum != now.listeners.post_quantum,
    );
    check(
        "panel.tls",
        boot.panel.tls.is_some() != now.panel.tls.is_some(),
    );
    check("panel.http3", boot.panel.http3 != now.panel.http3);
    check(
        "cluster.api_bind",
        boot.cluster.api_bind != now.cluster.api_bind,
    );
    check("cluster.tls", boot.cluster.tls != now.cluster.tls);
    check(
        "metrics",
        boot.metrics.enabled != now.metrics.enabled
            || boot.metrics.bind != now.metrics.bind
            || boot.metrics.tls != now.metrics.tls,
    );
    check("logging", boot.logging != now.logging);
    fields
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

impl Panel {
    pub(super) fn node_settings(&self) -> serde_json::Value {
        let config = self.context.engine.load();
        let listeners = &config.listeners;
        let handshakes = crate::metrics::metrics().tls_handshakes();
        json!({
            "node_id": config.node_id,
            "mode": self.context.mode,
            "cluster": ClusterView {
                api_key_set: config.cluster.api_key.is_some(),
                api_bind: config.cluster.api_bind.clone(),
                worker_nodes: config.cluster.worker_nodes.clone(),
                sync_interval_secs: config.cluster.sync_interval_secs,
                tls: config.cluster.tls.clone(),
                statuses: self.context.manager.statuses(),
                peer_scopes: config.cluster.peer_scopes.clone(),
                accept: config.cluster.accept.clone(),
                local_paths: config.cluster.local_paths.clone(),
            },
            "listeners": listeners,
            "max_connections_effective": crate::server::effective_max_connections(listeners),
            "tls_handshakes": {
                "post_quantum_active": crate::tls::post_quantum_active(),
                "post_quantum": handshakes.0,
                "total": handshakes.1,
            },
            "ipv6": config.ipv6,
            "panel": PanelSettings {
                panel_bind: listeners.panel_bind.clone(),
                host: config.panel.host.clone(),
                tls: config.panel.tls.clone(),
                session_ttl_secs: config.panel.session_ttl_secs,
                allowed_networks: config.panel.allowed_networks.clone(),
                http3: Some(config.panel.http3),
            },
            "acme": AcmeSettings {
                contact_email: listeners.acme_contact_email.clone(),
                staging: listeners.acme_staging,
                auto_renew: config.acme.auto_renew,
                renew_before_days: config.acme.renew_before_days,
            },
            "cache": {
                "global_cache_max_bytes": config.global_cache_max_bytes,
                "domains": config.domains.iter().map(|domain| DomainGzip {
                    domain: domain.domain.clone(),
                    gzip_min_bytes: domain.optimization.gzip_min_bytes,
                }).collect::<Vec<_>>(),
            },
            "observability": ObservabilitySettings {
                metrics_enabled: config.metrics.enabled,
                metrics_bind: config.metrics.bind.clone(),
                metrics_tls: config.metrics.tls.clone(),
                metrics_bearer_token: None,
                metrics_token_set: config.metrics.bearer_token.is_some(),
                logging: config.logging,
            },
            "restart_required": restart_fields(&self.boot, &config),
        })
    }

    /// The checks startup runs that read local files, short of binding ports.
    pub(super) fn check_node(&self, config: &DitchConfig) -> Result<(), Refusal> {
        let base = self.context.layout.base_dir();
        check_panel_config(config, base, self.context.mode).map_err(Refusal::unprocessable)?;
        check_cluster_config(config, base, self.context.mode).map_err(Refusal::unprocessable)?;
        check_metrics_config(config, base).map_err(Refusal::unprocessable)
    }

    async fn edit_node(
        &self,
        change: impl FnOnce(&mut DitchConfig) -> Result<(), Refusal>,
    ) -> Result<serde_json::Value, Refusal> {
        self.edit_config(|config| {
            change(config)?;
            self.check_node(config)
        })
        .await?;
        Ok(self.node_settings())
    }

    pub(super) async fn update_listeners(
        &self,
        listeners: ListenerConfig,
    ) -> Result<serde_json::Value, Refusal> {
        self.edit_node(move |config| {
            let kept = &config.listeners;
            config.listeners = ListenerConfig {
                panel_bind: kept.panel_bind.clone(),
                acme_contact_email: kept.acme_contact_email.clone(),
                acme_staging: kept.acme_staging,
                ..listeners
            };
            Ok(())
        })
        .await
    }

    /// What the Prometheus guide needs: every metric family and how this node serves them.
    pub(super) fn metrics_guide(&self) -> serde_json::Value {
        let config = self.context.engine.load();
        let metrics = &config.metrics;
        json!({
            "families": crate::metrics::catalog::CATALOG,
            "node_id": config.node_id,
            "enabled": metrics.enabled,
            "bind": metrics.bind,
            "tls": metrics.tls.is_some(),
            "token_set": metrics.bearer_token.is_some(),
            "workers": config.cluster.worker_nodes,
        })
    }

    /// Telemetry already stored keeps the old name, and a node configured from PostgreSQL gets a
    /// `ditch_configs` row under the new one.
    pub(super) async fn update_identity(
        &self,
        identity: NodeIdentity,
    ) -> Result<serde_json::Value, Refusal> {
        let node_id = identity.node_id.trim().to_owned();
        check_node_id(&node_id).map_err(Refusal::unprocessable)?;
        if self
            .context
            .manager
            .statuses()
            .iter()
            .any(|status| status.node_id.as_deref() == Some(node_id.as_str()))
        {
            return Err(Refusal::new(
                http::StatusCode::CONFLICT,
                format!("a worker of this panel is already named {node_id}"),
            ));
        }
        let previous = self.context.engine.load().node_id.clone();
        if previous == node_id {
            return Ok(self.node_settings());
        }
        let note = format!("Renamed this node from {previous} to {node_id}");
        self.edit_config_noted(Some(note), move |config| {
            config.node_id = node_id;
            Ok(())
        })
        .await?;
        Ok(self.node_settings())
    }

    /// `client_prefix` reaches every worker; `prefer` stays on this node.
    pub(super) async fn update_ipv6(&self, ipv6: Ipv6Config) -> Result<serde_json::Value, Refusal> {
        ipv6.validate().map_err(Refusal::unprocessable)?;
        self.edit_node(move |config| {
            config.ipv6 = ipv6;
            Ok(())
        })
        .await
    }

    /// Refuses an allow list that would shut out the address saving it.
    pub(super) async fn update_panel_settings(
        &self,
        panel: PanelSettings,
        editor: IpAddr,
    ) -> Result<serde_json::Value, Refusal> {
        if panel.session_ttl_secs < 60 {
            return Err(Refusal::unprocessable(
                "a session lasts at least 60 seconds",
            ));
        }
        let allowed: Vec<String> = panel
            .allowed_networks
            .iter()
            .map(|entry| entry.trim().to_owned())
            .filter(|entry| !entry.is_empty())
            .collect();
        check_allowed_networks(&allowed).map_err(Refusal::unprocessable)?;
        if !network_allows(&allowed, editor) {
            return Err(Refusal::unprocessable(format!(
                "the list leaves out {}, the address this change comes from; add it first",
                editor.to_canonical()
            )));
        }
        self.edit_node(move |config| {
            config.listeners.panel_bind = panel.panel_bind.trim().to_owned();
            config.panel.host = trimmed(panel.host);
            config.panel.tls = panel.tls;
            config.panel.session_ttl_secs = panel.session_ttl_secs;
            config.panel.allowed_networks = allowed;
            if let Some(http3) = panel.http3 {
                config.panel.http3 = http3;
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn update_acme(
        &self,
        acme: AcmeSettings,
    ) -> Result<serde_json::Value, Refusal> {
        let email = trimmed(acme.contact_email);
        if let Some(email) = &email
            && (!email.contains('@') || email.contains(char::is_whitespace))
        {
            return Err(Refusal::unprocessable(format!(
                "`{email}` is not an email address"
            )));
        }
        self.edit_node(move |config| {
            config.listeners.acme_contact_email = email;
            config.listeners.acme_staging = acme.staging;
            config.acme.auto_renew = acme.auto_renew;
            config.acme.renew_before_days = acme.renew_before_days;
            Ok(())
        })
        .await
    }

    pub(super) async fn update_cache(
        &self,
        cache: CacheSettings,
    ) -> Result<serde_json::Value, Refusal> {
        self.edit_node(move |config| {
            config.global_cache_max_bytes = cache.global_cache_max_bytes;
            if let Some(threshold) = cache.gzip_min_bytes {
                for domain in &mut config.domains {
                    domain.optimization.gzip_min_bytes = threshold;
                }
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn update_observability(
        &self,
        settings: ObservabilitySettings,
    ) -> Result<serde_json::Value, Refusal> {
        self.edit_node(move |config| {
            config.metrics.enabled = settings.metrics_enabled;
            config.metrics.bind = settings.metrics_bind.trim().to_owned();
            config.metrics.tls = settings.metrics_tls;
            match settings.metrics_bearer_token {
                Some(token) if token.trim().is_empty() => config.metrics.bearer_token = None,
                Some(token) => config.metrics.bearer_token = Some(token.trim().to_owned()),
                None => {}
            }
            config.logging = settings.logging;
            Ok(())
        })
        .await
    }

    pub(super) async fn update_cluster(
        &self,
        cluster: ClusterSettings,
    ) -> Result<serde_json::Value, Refusal> {
        let mut workers: Vec<String> = Vec::new();
        for url in cluster.worker_nodes {
            let url = url.trim().trim_end_matches('/').to_owned();
            if url.is_empty() || workers.contains(&url) {
                continue;
            }
            crate::cluster::check_node_url(&url).map_err(Refusal::unprocessable)?;
            workers.push(url);
        }
        let applied = self
            .edit_node(move |config| {
                config.cluster.worker_nodes = workers;
                config.cluster.api_bind = cluster.api_bind.trim().to_owned();
                config.cluster.sync_interval_secs = cluster.sync_interval_secs.max(1);
                config.cluster.tls = cluster.tls;
                config.cluster.peer_scopes = cluster
                    .peer_scopes
                    .into_iter()
                    .filter(|(url, _)| config.cluster.worker_nodes.contains(url))
                    .collect();
                config.cluster.prune_peers();
                config.cluster.accept = cluster.accept;
                config.cluster.local_paths = cluster
                    .local_paths
                    .into_iter()
                    .map(|path| path.trim().to_owned())
                    .filter(|path| !path.is_empty())
                    .collect();
                Ok(())
            })
            .await?;
        self.context.manager.request_sync();
        Ok(applied)
    }

    /// Without a key there are no workers to tell, so one is simply generated.
    /// A new key for every node, each its own, and a new one for this node's cluster API.
    pub(super) async fn rotate_api_key(&self) -> Result<serde_json::Value, Refusal> {
        let config = self.context.engine.snapshot();
        let nodes = config.cluster.worker_nodes.clone();
        // A node that takes pushes keeps the key its source gave it.
        let own_too = config.cluster.accept.is_none();
        self.rotate_node_keys(&nodes, own_too).await
    }

    pub(super) async fn rotate_node_keys(
        &self,
        nodes: &[String],
        own_too: bool,
    ) -> Result<serde_json::Value, Refusal> {
        let fresh = || random_hex(32).ok_or_else(|| Refusal::internal("no randomness available"));
        let mut keys = std::collections::BTreeMap::new();
        for url in nodes {
            keys.insert(url.clone(), fresh()?);
        }
        let own = if own_too { Some(fresh()?) } else { None };
        let _serialized = self.config_edits.lock().await;
        if keys.is_empty() {
            let Some(own) = own else {
                return Ok(json!({ "switched": true, "nodes": [] }));
            };
            let edit = self.context.engine.edit().await;
            let mut next = (*edit.current()).clone();
            next.cluster.api_key = Some(own);
            edit.save(next).await.map_err(Refusal::internal)?;
            drop(edit);
            self.activity.record(
                ActivityKind::ApiKey,
                "Generated a cluster API key",
                Vec::new(),
            );
            return Ok(json!({ "switched": true, "nodes": [] }));
        }

        let (replies, switched) = self.context.manager.rotate_api_keys(keys, own).await;
        drop(_serialized);
        let nodes: Vec<serde_json::Value> = replies
            .into_iter()
            .map(|reply| json!({ "node": reply.url, "error": reply.result.err() }))
            .collect();
        self.activity.record(
            ActivityKind::ApiKey,
            if switched {
                "Rotated the cluster API key"
            } else {
                "A cluster API key rotation was rolled back"
            },
            Vec::new(),
        );
        Ok(json!({ "switched": switched, "nodes": nodes }))
    }
}

const MAX_RETENTION_HOURS: u32 = 10 * 365 * 24;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PagesSettings {
    language: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetrySettings {
    mode: TelemetryMode,
    overall_retention_hours: u32,
    full_retention_hours: u32,
    /// Absent from clients older than v0.0.5, which then keep the value as it is.
    #[serde(default)]
    history_retention_days: Option<u32>,
    /// Write-only: it can hold a password, so reads report `database_configured` instead.
    #[serde(default, skip_serializing)]
    postgres_url: Option<String>,
    #[serde(default)]
    database_configured: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct XdpPresets {
    preset_ditchddos: bool,
    preset_ratelimit: bool,
    preset_geoblock: bool,
    preset_malicious: bool,
    preset_anti_amp: bool,
    preset_tls_anomaly: bool,
    preset_quic_anomaly: bool,
    preset_synflood: bool,
    preset_icmp: bool,
    preset_fragment: bool,
    preset_l4_anomaly: bool,
    preset_byte_rate: bool,
    #[serde(default = "default_true")]
    preset_asn: bool,
    /// Left as is when absent, so older clients keep working.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    internal_interfaces: Option<Vec<String>>,
}

const NODE_SECTIONS: [&str; 8] = [
    "listeners",
    "panel",
    "acme",
    "cache",
    "observability",
    "cluster",
    "ipv6",
    "identity",
];

impl Panel {
    pub(super) async fn settings_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        peer: SocketAddr,
        grant: Option<&TokenGrant>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["settings"]) => reply(Ok(self.settings())),
            (&Method::PUT, ["settings", "telemetry"]) => {
                reply(self.update_telemetry(req, grant).await)
            }
            (&Method::PUT, ["settings", "xdp"]) => reply(self.update_presets(req).await),
            (&Method::PUT, ["settings", "ja4"]) => match json_body(req).await {
                Ok(update) => reply(self.update_ja4(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["settings", "node"]) => reply(Ok::<_, Refusal>(self.node_settings())),
            (&Method::PUT, ["settings", section]) if NODE_SECTIONS.contains(section) => {
                self.update_node_section(section, req, peer).await
            }
            (&Method::POST, ["settings", "cluster", "rotate-key"]) => {
                reply(self.rotate_api_key().await)
            }
            (&Method::PUT, ["settings", "scan"]) => {
                match json_body::<crate::config::ScanProtectionConfig>(req).await {
                    Ok(update) => reply(self.update_scan_protection(update).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::PUT, ["settings", "adaptive"]) => match json_body(req).await {
                Ok(update) => reply(self.update_adaptive(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["settings", "pages"]) => match json_body::<PagesSettings>(req).await {
                Ok(update) => reply(self.update_pages(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["settings", "threats"]) => match json_body(req).await {
                Ok(update) => reply(self.update_threat_settings(update).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    async fn update_node_section(
        &self,
        section: &str,
        req: Request<Incoming>,
        peer: SocketAddr,
    ) -> ApiResponse {
        macro_rules! apply {
            ($method:ident) => {
                match config_body(req).await {
                    Ok(body) => reply(self.$method(body).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            };
        }
        match section {
            "listeners" => apply!(update_listeners),
            "panel" => match config_body(req).await {
                Ok(body) => reply(self.update_panel_settings(body, peer.ip()).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            "acme" => apply!(update_acme),
            "cache" => apply!(update_cache),
            "observability" => apply!(update_observability),
            "ipv6" => apply!(update_ipv6),
            "identity" => apply!(update_identity),
            _ => apply!(update_cluster),
        }
    }

    async fn update_pages(&self, update: PagesSettings) -> Result<PagesSettings, Refusal> {
        crate::i18n::check_page_language(&update.language, "language")
            .map_err(Refusal::unprocessable)?;
        let language = update.language.clone();
        self.edit_config(move |config| {
            config.page_language = language;
            Ok(())
        })
        .await?;
        Ok(update)
    }

    pub(super) fn settings(&self) -> serde_json::Value {
        let config = self.context.engine.load();
        let xdp = &config.xdp;
        json!({
            "telemetry": TelemetrySettings {
                mode: config.telemetry.mode,
                overall_retention_hours: config.telemetry.overall_retention_hours,
                full_retention_hours: config.telemetry.full_retention_hours,
                history_retention_days: Some(config.telemetry.history_retention_days),
                postgres_url: None,
                database_configured: config.telemetry_postgres_url().is_some(),
            },
            "xdp": XdpPresets {
                preset_ditchddos: xdp.preset_ditchddos,
                preset_ratelimit: xdp.preset_ratelimit,
                preset_geoblock: xdp.preset_geoblock,
                preset_malicious: xdp.preset_malicious,
                preset_anti_amp: xdp.preset_anti_amp,
                preset_tls_anomaly: xdp.preset_tls_anomaly,
                preset_quic_anomaly: xdp.preset_quic_anomaly,
                preset_synflood: xdp.preset_synflood,
                preset_icmp: xdp.preset_icmp,
                preset_fragment: xdp.preset_fragment,
                preset_l4_anomaly: xdp.preset_l4_anomaly,
                preset_byte_rate: xdp.preset_byte_rate,
                preset_asn: xdp.preset_asn,
                internal_interfaces: Some(xdp.internal_interfaces.clone()),
            },
            "trusted_proxies": !config.listeners.trusted_proxies.is_empty(),
            "ja4_tool_fingerprints": config.ja4_tool_fingerprints,
            "threats": super::threats::settings_view(&config.threats),
            "scan_protection": config.scan_protection,
            "adaptive": config.adaptive,
            "repeat_bans": config.repeat_bans,
            "pentest_guard": config.pentest_guard,
            "pages": PagesSettings { language: config.page_language.clone() },
        })
    }

    async fn update_telemetry(
        &self,
        req: Request<Incoming>,
        grant: Option<&TokenGrant>,
    ) -> Result<serde_json::Value, Refusal> {
        let update: TelemetrySettings = json_body(req).await?;
        // The database receives every domain's request log and the panel's activity log, so
        // choosing it is a system setting, not a statistics one.
        let moves_database = update.postgres_url.as_deref().is_some_and(|url| {
            !url.trim().is_empty()
                && self.context.engine.load().telemetry.postgres_url.as_deref() != Some(url)
        });
        if moves_database
            && grant.is_some_and(|grant| {
                !grant.token.allows(
                    crate::config::ApiArea::System,
                    crate::config::ApiAccess::Write,
                )
            })
        {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "changing the telemetry database needs the system area with write access",
            ));
        }
        if update.overall_retention_hours > MAX_RETENTION_HOURS
            || update.full_retention_hours > MAX_RETENTION_HOURS
            || update
                .history_retention_days
                .is_some_and(|days| days.saturating_mul(24) > MAX_RETENTION_HOURS)
        {
            return Err(Refusal::unprocessable("keep retention under ten years"));
        }

        self.edit_config(move |config| {
            config.telemetry.mode = update.mode;
            config.telemetry.overall_retention_hours = update.overall_retention_hours;
            config.telemetry.full_retention_hours = update.full_retention_hours;
            if let Some(days) = update.history_retention_days {
                config.telemetry.history_retention_days = days;
            }
            if let Some(url) = non_empty(update.postgres_url) {
                config.telemetry.postgres_url = Some(url);
            }
            if update.mode != TelemetryMode::Off && config.telemetry_postgres_url().is_none() {
                return Err(Refusal::unprocessable(
                    "add a database address before turning statistics on",
                ));
            }
            Ok(())
        })
        .await?;
        Ok(self.settings())
    }

    async fn update_presets(&self, req: Request<Incoming>) -> Result<serde_json::Value, Refusal> {
        let update: XdpPresets = json_body(req).await?;
        self.edit_config(move |config| {
            let xdp = &mut config.xdp;
            xdp.preset_ditchddos = update.preset_ditchddos;
            xdp.preset_ratelimit = update.preset_ratelimit;
            xdp.preset_geoblock = update.preset_geoblock;
            xdp.preset_malicious = update.preset_malicious;
            xdp.preset_anti_amp = update.preset_anti_amp;
            xdp.preset_tls_anomaly = update.preset_tls_anomaly;
            xdp.preset_quic_anomaly = update.preset_quic_anomaly;
            xdp.preset_synflood = update.preset_synflood;
            xdp.preset_icmp = update.preset_icmp;
            xdp.preset_fragment = update.preset_fragment;
            xdp.preset_l4_anomaly = update.preset_l4_anomaly;
            xdp.preset_byte_rate = update.preset_byte_rate;
            xdp.preset_asn = update.preset_asn;
            if let Some(internal) = update.internal_interfaces {
                xdp.internal_interfaces = crate::config::clean_interface_patterns(internal)
                    .map_err(Refusal::unprocessable)?;
            }
            Ok(())
        })
        .await?;
        Ok(self.settings())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_name_is_short_and_needs_no_escaping() {
        for good in [
            "default",
            "edge-pl-1",
            "node_2.waw",
            &"a".repeat(MAX_NODE_ID_CHARS),
        ] {
            assert!(check_node_id(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "edge pl",
            "edge/1",
            "zażółć",
            "a\nb",
            &"a".repeat(MAX_NODE_ID_CHARS + 1),
        ] {
            assert!(check_node_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_new_node_name_and_panel_http3_ask_for_a_restart() {
        let boot = DitchConfig::default();
        let mut now = boot.clone();
        now.node_id = "edge-1".into();
        now.panel.http3 = true;
        assert_eq!(restart_fields(&boot, &now), ["node_id", "panel.http3"]);
    }

    #[test]
    fn only_settings_read_at_start_ask_for_a_restart() {
        let boot = DitchConfig::default();
        let mut now = boot.clone();
        now.global_cache_max_bytes = 1;
        now.listeners.max_connections_per_ip = 3;
        assert!(restart_fields(&boot, &now).is_empty());

        now.listeners.https_bind = "0.0.0.0:8443".to_string();
        now.logging.format = crate::config::LogFormat::Json;
        assert_eq!(
            restart_fields(&boot, &now),
            ["listeners.https_bind", "logging"]
        );
    }
}
