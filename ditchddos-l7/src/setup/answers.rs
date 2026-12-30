use super::cluster_ca;
use crate::cli::OperatingMode;
use crate::config::{
    CertPairConfig, ClusterTlsConfig, DiscordWebhookConfig, DitchConfig, DomainConfig, DomainMode,
    MAX_RENEW_BEFORE_DAYS, MIN_CLUSTER_API_KEY_BYTES, NotificationEvent, PanelTlsConfig,
    RoleConfig, RoleMode, TelemetryMode, TlsCertConfig, normalize_domain,
};
use crate::config_check::{check_config, validate_config};
use crate::layout::DirectoryLayout;
use crate::panel::auth::{MIN_PASSWORD_CHARS, hash_password, random_hex};
use crate::panel::totp;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_PANEL_BIND: &str = "0.0.0.0:8998";
const DEFAULT_WEBHOOK_NAME: &str = "ops";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PanelTlsChoice {
    Acme,
    SelfSigned,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PanelAnswers {
    /// A domain name or an IP address; empty names the certificate after the bind address.
    pub host: String,
    pub bind: String,
    pub tls: PanelTlsChoice,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub acme_email: Option<String>,
    pub acme_staging: bool,
    /// Who may connect to the panel; the wizards offer the administrator's own network.
    pub allowed_networks: Vec<String>,
}

impl Default for PanelAnswers {
    fn default() -> Self {
        Self {
            host: String::new(),
            bind: DEFAULT_PANEL_BIND.to_string(),
            tls: PanelTlsChoice::SelfSigned,
            cert_path: None,
            key_path: None,
            acme_email: None,
            acme_staging: false,
            allowed_networks: Vec::new(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminAnswers {
    pub username: String,
    /// `None` keeps the current password, or generates one where none is set yet.
    #[serde(skip_serializing)]
    pub password: Option<String>,
    pub generate_password: bool,
    /// Set together with a first code from it, which proves the authenticator took it.
    #[serde(skip_serializing)]
    pub totp_secret: Option<String>,
    #[serde(skip_serializing)]
    pub totp_code: Option<String>,
    /// Reports what is stored; ignored when applied.
    pub password_set: bool,
    pub totp_enabled: bool,
}

impl Default for AdminAnswers {
    fn default() -> Self {
        Self {
            username: crate::config::DEFAULT_ADMIN_USERNAME.to_string(),
            password: None,
            generate_password: false,
            totp_secret: None,
            totp_code: None,
            password_set: false,
            totp_enabled: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RenewalAnswers {
    pub auto_renew: bool,
    pub renew_before_days: u32,
}

impl Default for RenewalAnswers {
    fn default() -> Self {
        Self {
            auto_renew: true,
            renew_before_days: 7,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StatisticsAnswers {
    pub mode: TelemetryMode,
    /// `None` keeps the stored URL, which may hold a password and is never shown.
    #[serde(skip_serializing)]
    pub postgres_url: Option<String>,
    pub postgres_configured: bool,
    pub overall_retention_hours: u32,
    pub full_retention_hours: u32,
}

impl Default for StatisticsAnswers {
    fn default() -> Self {
        Self {
            mode: TelemetryMode::Off,
            postgres_url: None,
            postgres_configured: false,
            overall_retention_hours: 24,
            full_retention_hours: 24,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClusterAnswers {
    /// For a panel: the workers' cluster API URLs.
    pub worker_nodes: Vec<String>,
    /// `None` keeps the stored key; a panel with workers gets a generated one if it has none.
    #[serde(skip_serializing)]
    pub api_key: Option<String>,
    pub api_key_set: bool,
    /// For a worker.
    pub api_bind: String,
    pub generate_ca: bool,
    /// Explicit files, such as those a worker copied from the panel.
    pub tls: Option<ClusterTlsConfig>,
}

impl Default for ClusterAnswers {
    fn default() -> Self {
        Self {
            worker_nodes: Vec::new(),
            api_key: None,
            api_key_set: false,
            api_bind: crate::config::ClusterConfig::default().api_bind,
            generate_ca: false,
            tls: None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationAnswers {
    /// `None` keeps the stored webhook; an empty string removes it.
    #[serde(skip_serializing)]
    pub webhook_url: Option<String>,
    pub webhook_set: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DomainCertificate {
    #[default]
    Acme,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct DomainAnswers {
    pub domain: String,
    /// Either a backend URL or a directory of static files.
    pub backend_url: Option<String>,
    pub static_root: Option<PathBuf>,
    pub certificate: DomainCertificate,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    /// Answers verified uptime monitors directly instead of passing their checks to the backend.
    pub uptime_monitor: bool,
    /// Uptime presets whose published lists name the monitors, added as feeds.
    pub monitor_feeds: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SetupAnswers {
    pub role: RoleMode,
    pub xdp: bool,
    pub panel: PanelAnswers,
    pub admin: AdminAnswers,
    pub renewal: RenewalAnswers,
    pub statistics: StatisticsAnswers,
    pub cluster: ClusterAnswers,
    pub notifications: NotificationAnswers,
    pub domain: Option<DomainAnswers>,
}

impl Default for SetupAnswers {
    fn default() -> Self {
        Self::from_config(&DitchConfig::default(), None)
    }
}

/// The answers carry passwords and keys.
impl std::fmt::Debug for SetupAnswers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetupAnswers")
            .field("role", &self.role)
            .field("xdp", &self.xdp)
            .field("panel", &self.panel)
            .finish_non_exhaustive()
    }
}

/// Something the person must see once, such as a generated password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShownOnce {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct Applied {
    pub config: DitchConfig,
    pub shown_once: Vec<ShownOnce>,
    pub notes: Vec<String>,
}

impl SetupAnswers {
    /// What `config` already holds, as defaults; secrets show only whether they are set.
    #[must_use]
    pub fn from_config(config: &DitchConfig, mode: Option<OperatingMode>) -> Self {
        let role = config
            .role
            .map(|role| role.mode)
            .or(mode.map(RoleMode::from));
        let panel_tls = match &config.panel.tls {
            Some(PanelTlsConfig::Acme { .. }) => PanelTlsChoice::Acme,
            Some(PanelTlsConfig::Custom(_)) => PanelTlsChoice::Custom,
            Some(PanelTlsConfig::SelfSigned) | None => PanelTlsChoice::SelfSigned,
        };
        let (cert_path, key_path) = match &config.panel.tls {
            Some(PanelTlsConfig::Custom(pair)) => {
                (Some(pair.cert_path.clone()), Some(pair.key_path.clone()))
            }
            _ => (None, None),
        };
        let host = match &config.panel.tls {
            Some(PanelTlsConfig::Acme { domain }) => domain.clone(),
            _ => config.panel.host.clone().unwrap_or_default(),
        };
        let fresh_bind = config.listeners.panel_bind.clone();
        Self {
            role: role.unwrap_or(RoleMode::All),
            xdp: config.role.is_none_or(|role| role.xdp),
            panel: PanelAnswers {
                host,
                bind: fresh_bind,
                tls: panel_tls,
                cert_path,
                key_path,
                acme_email: config.listeners.acme_contact_email.clone(),
                acme_staging: config.listeners.acme_staging,
                allowed_networks: config.panel.allowed_networks.clone(),
            },
            admin: AdminAnswers {
                username: config.panel.admin_username.clone(),
                password_set: config.panel.password_hash.is_some(),
                totp_enabled: config.panel.totp_secret.is_some(),
                ..AdminAnswers::default()
            },
            renewal: RenewalAnswers {
                auto_renew: config.acme.auto_renew,
                renew_before_days: config.acme.renew_before_days,
            },
            statistics: StatisticsAnswers {
                mode: config.telemetry.mode,
                postgres_url: None,
                postgres_configured: config.telemetry_postgres_url().is_some(),
                overall_retention_hours: config.telemetry.overall_retention_hours,
                full_retention_hours: config.telemetry.full_retention_hours,
            },
            cluster: ClusterAnswers {
                worker_nodes: config.cluster.worker_nodes.clone(),
                api_key: None,
                api_key_set: config.cluster.api_key.is_some(),
                api_bind: config.cluster.api_bind.clone(),
                generate_ca: false,
                tls: config.cluster.tls.clone(),
            },
            notifications: NotificationAnswers {
                webhook_url: None,
                webhook_set: config
                    .notifications
                    .discord
                    .iter()
                    .any(|hook| hook.name == DEFAULT_WEBHOOK_NAME),
            },
            domain: None,
        }
    }

    #[must_use]
    pub fn mode(&self) -> OperatingMode {
        OperatingMode::from(self.role)
    }

    /// The configuration these answers make of `base`, checked the way this node checks it at
    /// startup. Files it needs, such as a cluster CA, are written before the check.
    pub fn apply(&self, base: &DitchConfig, layout: &DirectoryLayout) -> Result<Applied, String> {
        let mut config = base.clone();
        let mut shown_once = Vec::new();
        let mut notes = Vec::new();
        let mode = self.mode();

        if !base.setup_completed {
            config.adaptive.mode = crate::config::AdaptiveMode::Enforce;
            config.repeat_bans.enabled = true;
            config.pentest_guard.mode = crate::config::AdaptiveMode::Enforce;
            config.traffic_sample.enabled = true;
        }
        config.setup_completed = true;
        config.role = Some(RoleConfig {
            mode: self.role,
            xdp: self.xdp,
        });
        if mode.runs_panel() {
            self.apply_panel(&mut config, &mut notes)?;
            self.apply_admin(&mut config, &mut shown_once, &mut notes)?;
            self.apply_notifications(&mut config)?;
        }
        self.apply_renewal(&mut config)?;
        self.apply_statistics(&mut config)?;
        self.apply_cluster(&mut config, layout, &mut shown_once, &mut notes)?;
        if let Some(domain) = &self.domain
            && mode.runs_panel()
        {
            apply_domain(&mut config, domain, layout)?;
        }
        if !config.has_strong_server_secret() {
            config.server_secret_key =
                crate::config::generate_server_secret().map_err(|err| err.to_string())?;
        }

        validate_config(&config)?;
        check_config(&config, layout, mode)?;
        Ok(Applied {
            config,
            shown_once,
            notes,
        })
    }

    fn apply_panel(&self, config: &mut DitchConfig, notes: &mut Vec<String>) -> Result<(), String> {
        let panel = &self.panel;
        let bind: SocketAddr = panel
            .bind
            .trim()
            .parse()
            .map_err(|err| format!("panel bind address `{}`: {err}", panel.bind))?;
        config.listeners.panel_bind = bind.to_string();
        let host = panel.host.trim().to_ascii_lowercase();
        config.panel.host = (!host.is_empty()).then(|| host.clone());
        config.panel.tls = Some(match panel.tls {
            PanelTlsChoice::Acme => {
                if host.is_empty() || host.parse::<IpAddr>().is_ok() {
                    return Err(
                        "Let's Encrypt needs the panel's domain name; an IP address takes a \
                         self-signed certificate"
                            .to_string(),
                    );
                }
                PanelTlsConfig::Acme { domain: host }
            }
            PanelTlsChoice::SelfSigned => PanelTlsConfig::SelfSigned,
            PanelTlsChoice::Custom => match (&panel.cert_path, &panel.key_path) {
                (Some(cert_path), Some(key_path)) => PanelTlsConfig::Custom(CertPairConfig {
                    cert_path: cert_path.clone(),
                    key_path: key_path.clone(),
                }),
                _ => return Err("a custom panel certificate needs both files".to_string()),
            },
        });
        config.listeners.acme_contact_email = panel
            .acme_email
            .as_deref()
            .map(str::trim)
            .filter(|email| !email.is_empty())
            .map(str::to_owned);
        if let Some(email) = &config.listeners.acme_contact_email
            && !email.contains('@')
        {
            return Err(format!("`{email}` is not an email address"));
        }
        config.listeners.acme_staging = panel.acme_staging;

        let allowed: Vec<String> = panel
            .allowed_networks
            .iter()
            .map(|entry| entry.trim().to_owned())
            .filter(|entry| !entry.is_empty())
            .collect();
        crate::panel::check_allowed_networks(&allowed)?;
        if allowed.is_empty() && !bind.ip().is_loopback() {
            notes.push(
                "The panel takes connections from any address. `panel.allowed_networks`, under \
                 Settings > Panel, narrows that down."
                    .to_string(),
            );
        }
        config.panel.allowed_networks = allowed;
        Ok(())
    }

    fn apply_admin(
        &self,
        config: &mut DitchConfig,
        shown_once: &mut Vec<ShownOnce>,
        notes: &mut Vec<String>,
    ) -> Result<(), String> {
        let admin = &self.admin;
        let username = admin.username.trim();
        config.panel.admin_username = username.to_owned();

        let password = match &admin.password {
            Some(password) if !password.is_empty() => Some(password.clone()),
            _ if admin.generate_password || config.panel.password_hash.is_none() => {
                let generated = random_hex(16).ok_or("no randomness available")?;
                shown_once.push(ShownOnce {
                    label: format!("Panel password for `{username}`"),
                    value: generated.clone(),
                });
                Some(generated)
            }
            _ => None,
        };
        if let Some(password) = password {
            if password.chars().count() < MIN_PASSWORD_CHARS {
                return Err(format!(
                    "the panel password needs at least {MIN_PASSWORD_CHARS} characters"
                ));
            }
            if config.panel.password_hash.is_some() {
                notes.push("Every panel session signs in again with the new password.".to_string());
            }
            config.panel.password_hash =
                Some(hash_password(&password).ok_or("no randomness available")?);
        }

        if let Some(secret) = &admin.totp_secret {
            let code = admin.totp_code.as_deref().unwrap_or_default();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            if totp::verify(secret, code, now, None).is_none() {
                return Err(
                    "the authenticator code does not match; check the device's clock".to_string(),
                );
            }
            let codes = totp::recovery_codes().ok_or("no randomness available")?;
            config.panel.totp_secret = Some(secret.clone());
            config.panel.totp_recovery_codes = codes
                .iter()
                .map(|code| totp::recovery_digest(code))
                .collect();
            shown_once.push(ShownOnce {
                label: "Recovery codes, each usable once in place of the authenticator".to_string(),
                value: codes.join(" "),
            });
        }
        Ok(())
    }

    fn apply_renewal(&self, config: &mut DitchConfig) -> Result<(), String> {
        let days = self.renewal.renew_before_days;
        if !(1..=MAX_RENEW_BEFORE_DAYS).contains(&days) {
            return Err(format!(
                "the renewal window must be 1 to {MAX_RENEW_BEFORE_DAYS} days"
            ));
        }
        config.acme.auto_renew = self.renewal.auto_renew;
        config.acme.renew_before_days = days;
        Ok(())
    }

    fn apply_statistics(&self, config: &mut DitchConfig) -> Result<(), String> {
        let statistics = &self.statistics;
        match statistics.postgres_url.as_deref().map(str::trim) {
            Some("") => config.telemetry.postgres_url = None,
            Some(url) => config.telemetry.postgres_url = Some(url.to_owned()),
            None => {}
        }
        if statistics.mode != TelemetryMode::Off && config.telemetry_postgres_url().is_none() {
            return Err("statistics need a PostgreSQL URL".to_string());
        }
        config.telemetry.mode = statistics.mode;
        config.telemetry.overall_retention_hours = statistics.overall_retention_hours;
        config.telemetry.full_retention_hours = statistics.full_retention_hours;
        Ok(())
    }

    fn apply_cluster(
        &self,
        config: &mut DitchConfig,
        layout: &DirectoryLayout,
        shown_once: &mut Vec<ShownOnce>,
        notes: &mut Vec<String>,
    ) -> Result<(), String> {
        let cluster = &self.cluster;
        let mode = self.mode();
        if let Some(key) = cluster.api_key.as_deref().map(str::trim) {
            config.cluster.api_key = (!key.is_empty()).then(|| key.to_owned());
        }
        if mode.runs_panel() {
            config.cluster.worker_nodes = cluster
                .worker_nodes
                .iter()
                .map(|url| url.trim().trim_end_matches('/').to_owned())
                .filter(|url| !url.is_empty())
                .collect();
            if !config.cluster.worker_nodes.is_empty() && config.cluster.api_key.is_none() {
                let key = random_hex(32).ok_or("no randomness available")?;
                shown_once.push(ShownOnce {
                    label: "Cluster API key, to paste into every worker's setup".to_string(),
                    value: key.clone(),
                });
                config.cluster.api_key = Some(key);
            }
        }
        if mode == OperatingMode::WafOnly {
            cluster
                .api_bind
                .trim()
                .parse::<SocketAddr>()
                .map_err(|err| format!("cluster API bind `{}`: {err}", cluster.api_bind))?;
            config.cluster.api_bind = cluster.api_bind.trim().to_owned();
            if config.cluster.api_key.is_none() {
                notes.push(
                    "Without the panel's API key the cluster API stays closed and the panel \
                     cannot manage this node."
                        .to_string(),
                );
            }
        }
        if let Some(key) = &config.cluster.api_key
            && key.len() < MIN_CLUSTER_API_KEY_BYTES
        {
            return Err(format!(
                "the cluster API key needs at least {MIN_CLUSTER_API_KEY_BYTES} characters"
            ));
        }

        if cluster.generate_ca {
            if !mode.runs_panel() {
                return Err(
                    "generate the cluster CA on the panel node and copy `ca.pem` and this \
                     worker's pair here"
                        .to_string(),
                );
            }
            let hosts = config
                .cluster
                .worker_nodes
                .iter()
                .filter_map(|url| url.parse::<http::Uri>().ok())
                .filter_map(|uri| {
                    uri.host()
                        .map(|host| host.trim_matches(['[', ']']).to_owned())
                })
                .collect::<Vec<_>>();
            let files = cluster_ca::generate(layout.base_dir(), &hosts)?;
            config.cluster.tls = Some(files.this_node);
            notes.push(format!(
                "Cluster certificates are in `{}`: copy `ca.pem` and a worker's own \
                 `worker-<host>.pem` and `.key` to that worker.",
                layout.base_dir().join(cluster_ca::CLUSTER_DIR).display()
            ));
        } else if cluster.tls.is_some() {
            config.cluster.tls.clone_from(&cluster.tls);
        } else if mode == OperatingMode::WafOnly
            && config.cluster.tls.is_none()
            && let Some(copied) = cluster_ca::copied_worker_files(layout.base_dir())
        {
            notes.push(
                "The API uses the cluster certificates copied from the panel and accepts only the \
                 panel's client certificate."
                    .to_string(),
            );
            config.cluster.tls = Some(copied);
        }
        if mode.runs_panel()
            && config
                .cluster
                .worker_nodes
                .iter()
                .any(|url| url.starts_with("https://"))
            && config.cluster.tls.is_none()
        {
            notes.push(
                "Workers are reached over HTTPS and verified against the system's roots, since no \
                 cluster CA is configured."
                    .to_string(),
            );
        }
        Ok(())
    }

    fn apply_notifications(&self, config: &mut DitchConfig) -> Result<(), String> {
        let Some(url) = self.notifications.webhook_url.as_deref().map(str::trim) else {
            return Ok(());
        };
        let hooks = &mut config.notifications.discord;
        hooks.retain(|hook| hook.name != DEFAULT_WEBHOOK_NAME);
        if !url.is_empty() {
            hooks.push(DiscordWebhookConfig {
                name: DEFAULT_WEBHOOK_NAME.to_string(),
                webhook_url: url.to_owned(),
                events: NotificationEvent::ALL.to_vec(),
                domains: Vec::new(),
                mentions: Vec::new(),
                language: None,
            });
        }
        Ok(())
    }
}

pub(crate) fn apply_domain(
    config: &mut DitchConfig,
    answers: &DomainAnswers,
    layout: &DirectoryLayout,
) -> Result<(), String> {
    let name = normalize_domain(answers.domain.trim()).into_owned();
    if name.is_empty() {
        return Ok(());
    }
    let mode = match (&answers.backend_url, &answers.static_root) {
        (Some(url), None) if !url.trim().is_empty() => {
            let mode = DomainMode::proxy(url.trim());
            if let DomainMode::Proxy(proxy) = &mode {
                crate::proxy::validate_upstream(proxy)?;
            }
            mode
        }
        (None, Some(root)) if root.is_absolute() => DomainMode::Static {
            root_dir: root.clone(),
        },
        (None, Some(_)) => return Err("the files directory must be an absolute path".to_string()),
        _ => {
            return Err(format!(
                "`{name}` needs either a backend URL or a directory"
            ));
        }
    };
    let tls = match answers.certificate {
        DomainCertificate::Acme => TlsCertConfig::default(),
        DomainCertificate::Custom => match (&answers.cert_path, &answers.key_path) {
            (Some(cert_path), Some(key_path)) => {
                let (cert_path, key_path) = keep_certificate(layout, &name, cert_path, key_path)?;
                TlsCertConfig::Custom {
                    cert_path,
                    key_path,
                    sync_to_workers: false,
                }
            }
            _ => return Err(format!("`{name}` needs both certificate files")),
        },
    };
    let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": name,
        "mode": { "type": "static", "root_dir": "/" },
    }))
    .map_err(|err| err.to_string())?;
    domain.mode = mode;
    domain.tls = tls;
    domain.uptime_monitor.enabled = answers.uptime_monitor;
    if answers.uptime_monitor {
        add_monitor_feeds(config, &answers.monitor_feeds)?;
    }
    config
        .domains
        .retain(|existing| normalize_domain(&existing.domain) != name);
    config.domains.push(domain);
    Ok(())
}

/// Copies the pair into `certs/custom/`, as an upload in the panel stores it: a file elsewhere
/// would never reach the cluster nodes, and could be removed with the directory it came from.
fn keep_certificate(
    layout: &DirectoryLayout,
    domain: &str,
    cert: &Path,
    key: &Path,
) -> Result<(PathBuf, PathBuf), String> {
    let read = |path: &Path| {
        std::fs::read(path).map_err(|err| format!("cannot read `{}`: {err}", path.display()))
    };
    let (cert_pem, key_pem) = (read(cert)?, read(key)?);
    crate::tls::load_certified_key_from_pem_bytes(&cert_pem, &key_pem, domain)
        .map_err(|err| format!("the certificate of `{domain}`: {err}"))?;
    let stem = crate::panel::certificate_file_stem(domain);
    let names = (
        PathBuf::from(format!("{stem}.pem")),
        PathBuf::from(format!("{stem}.key")),
    );
    let dir = layout.certs_custom_dir();
    for (name, pem) in [(&names.0, &cert_pem), (&names.1, &key_pem)] {
        crate::cluster::files::atomic_write_private(&dir.join(name), pem)
            .map_err(|err| format!("cannot write `{}`: {err}", dir.join(name).display()))?;
    }
    Ok(names)
}

/// The setup only offers lists of monitor addresses; a preset already configured stays as it is.
fn add_monitor_feeds(config: &mut DitchConfig, presets: &[String]) -> Result<(), String> {
    for wanted in presets {
        let preset = crate::feeds::preset(wanted)
            .filter(|preset| preset.category == crate::config::FeedCategory::Uptime)
            .ok_or_else(|| format!("`{wanted}` is not a list of uptime monitors"))?;
        let present = config.feeds.sources.iter().any(|source| {
            source.name.eq_ignore_ascii_case(preset.name)
                || source.preset.as_deref() == Some(preset.name)
        });
        if !present {
            config
                .feeds
                .sources
                .push(crate::config::FeedSourceConfig::from_preset(
                    preset.name,
                    preset.name,
                ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panel::auth::verify_password;
    use tempfile::TempDir;

    fn layout() -> (TempDir, DirectoryLayout) {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("dirs");
        (tmp, layout)
    }

    fn panel_answers() -> SetupAnswers {
        SetupAnswers {
            role: RoleMode::PanelOnly,
            xdp: false,
            admin: AdminAnswers {
                username: "ops".to_string(),
                password: Some("a long enough passphrase".to_string()),
                ..AdminAnswers::default()
            },
            ..SetupAnswers::default()
        }
    }

    #[test]
    fn a_fresh_panel_gets_everything_it_needs_to_start() {
        let (_tmp, layout) = layout();
        let mut answers = panel_answers();
        answers.panel.host = "Panel.Example.com".to_string();
        answers.panel.tls = PanelTlsChoice::Acme;
        answers.panel.acme_email = Some("ops@example.com".to_string());
        answers.cluster.worker_nodes = vec!["http://127.0.0.1:9443/".to_string()];

        let base = DitchConfig {
            setup_completed: false,
            ..DitchConfig::default()
        };
        let applied = answers.apply(&base, &layout).expect("apply");
        let config = &applied.config;

        assert!(config.setup_completed);
        assert_eq!(config.adaptive.mode, crate::config::AdaptiveMode::Enforce);
        assert!(config.repeat_bans.enabled);
        assert_eq!(
            config.pentest_guard.mode,
            crate::config::AdaptiveMode::Enforce
        );
        assert!(config.traffic_sample.enabled);
        let again = answers
            .apply(&DitchConfig::default(), &layout)
            .expect("a setup run on a server that is already set up");
        assert!(again.config.adaptive.is_default() && again.config.repeat_bans.is_default());
        assert!(!again.config.traffic_sample.enabled);
        assert_eq!(
            config.role,
            Some(RoleConfig {
                mode: RoleMode::PanelOnly,
                xdp: false
            })
        );
        assert_eq!(
            config.panel.tls,
            Some(PanelTlsConfig::Acme {
                domain: "panel.example.com".to_string()
            })
        );
        assert!(verify_password(
            config.panel.password_hash.as_deref().expect("hash"),
            "a long enough passphrase"
        ));
        assert_eq!(config.cluster.worker_nodes, ["http://127.0.0.1:9443"]);
        let key = config.cluster.api_key.as_deref().expect("generated key");
        assert_eq!(applied.shown_once.len(), 1);
        assert_eq!(applied.shown_once[0].value, key);
        assert!(config.has_strong_server_secret());
    }

    #[test]
    fn the_panel_allow_list_is_checked_and_kept() {
        let (_tmp, layout) = layout();
        let mut answers = panel_answers();
        answers.panel.allowed_networks = vec![" 203.0.113.7 ".to_string(), String::new()];
        let applied = answers
            .apply(&DitchConfig::default(), &layout)
            .expect("apply");
        assert_eq!(applied.config.panel.allowed_networks, ["203.0.113.7"]);
        assert!(
            !applied
                .notes
                .iter()
                .any(|note| note.contains("allowed_networks"))
        );

        answers.panel.allowed_networks = vec!["203.0.113.0/33".to_string()];
        assert!(answers.apply(&DitchConfig::default(), &layout).is_err());

        answers.panel.allowed_networks.clear();
        let open = answers
            .apply(&DitchConfig::default(), &layout)
            .expect("open");
        assert!(
            open.notes
                .iter()
                .any(|note| note.contains("allowed_networks"))
        );
    }

    #[test]
    fn a_worker_with_the_panels_certificates_turns_on_mtls() {
        let (_panel_dir, panel) = layout();
        cluster_ca::generate(panel.base_dir(), &["10.0.0.2".to_string()]).expect("generate");
        let (_worker_dir, worker) = layout();
        let dir = worker.base_dir().join(cluster_ca::CLUSTER_DIR);
        std::fs::create_dir_all(&dir).expect("dir");
        for name in ["ca.pem", "worker-10.0.0.2.pem", "worker-10.0.0.2.key"] {
            std::fs::copy(
                panel.base_dir().join(cluster_ca::CLUSTER_DIR).join(name),
                dir.join(name),
            )
            .expect("copy");
        }
        let answers = SetupAnswers {
            role: RoleMode::WafOnly,
            cluster: ClusterAnswers {
                api_key: Some("k".repeat(40)),
                api_bind: "0.0.0.0:9443".to_string(),
                ..ClusterAnswers::default()
            },
            ..SetupAnswers::default()
        };

        let applied = answers
            .apply(&DitchConfig::default(), &worker)
            .expect("apply");

        let tls = applied.config.cluster.tls.clone().expect("tls");
        assert_eq!(
            tls.ca_path,
            Some(PathBuf::from(cluster_ca::CLUSTER_DIR).join("ca.pem"))
        );
        crate::cluster::check_cluster_config(
            &applied.config,
            worker.base_dir(),
            OperatingMode::WafOnly,
        )
        .expect("the worker loads them");
    }

    #[test]
    fn an_edit_keeps_secrets_it_was_not_given() {
        let (_tmp, layout) = layout();
        let first = panel_answers()
            .apply(&DitchConfig::default(), &layout)
            .expect("first");
        let mut stored = first.config;
        stored.cluster.api_key = Some("k".repeat(40));
        stored.telemetry.postgres_url = Some("postgres://ditch:secret@127.0.0.1/ditch".into());
        stored.notifications.discord.push(DiscordWebhookConfig {
            name: DEFAULT_WEBHOOK_NAME.to_string(),
            webhook_url: "https://discord.com/api/webhooks/1/t".to_string(),
            events: NotificationEvent::ALL.to_vec(),
            domains: Vec::new(),
            mentions: Vec::new(),
            language: None,
        });

        let edit = SetupAnswers::from_config(&stored, None);
        assert!(edit.admin.password_set && edit.cluster.api_key_set);
        assert!(edit.statistics.postgres_configured && edit.notifications.webhook_set);
        let shown = serde_json::to_string(&edit).expect("json");
        assert!(
            !shown.contains("secret") && !shown.contains("kkkk") && !shown.contains("webhooks/1")
        );

        let applied = edit.apply(&stored, &layout).expect("apply");
        assert_eq!(
            applied.config.panel.password_hash,
            stored.panel.password_hash
        );
        assert_eq!(applied.config.cluster.api_key, stored.cluster.api_key);
        assert_eq!(
            applied.config.telemetry.postgres_url,
            stored.telemetry.postgres_url
        );
        assert_eq!(
            applied.config.notifications.discord,
            stored.notifications.discord
        );
        assert_eq!(applied.config.server_secret_key, stored.server_secret_key);
        assert!(applied.shown_once.is_empty());
    }

    #[test]
    fn a_password_is_generated_once_when_none_is_given() {
        let (_tmp, layout) = layout();
        let mut answers = panel_answers();
        answers.admin.password = None;

        let applied = answers
            .apply(&DitchConfig::default(), &layout)
            .expect("apply");
        let generated = &applied.shown_once[0].value;
        assert!(verify_password(
            applied.config.panel.password_hash.as_deref().expect("hash"),
            generated
        ));
    }

    #[test]
    fn totp_is_turned_on_only_with_a_matching_code() {
        let (_tmp, layout) = layout();
        let mut answers = panel_answers();
        answers.admin.totp_secret = Some("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP".to_string());
        answers.admin.totp_code = Some("000000".to_string());
        let err = answers
            .apply(&DitchConfig::default(), &layout)
            .expect_err("wrong code");
        assert!(err.contains("authenticator"), "{err}");
    }

    #[test]
    fn mistakes_are_refused_with_a_reason() {
        let (_tmp, layout) = layout();
        type Case = (fn(&mut SetupAnswers), &'static str);
        let cases: [Case; 7] = [
            (|a| a.admin.password = Some("short".into()), "12 characters"),
            (
                |a| {
                    a.panel.host = "192.0.2.1".into();
                    a.panel.tls = PanelTlsChoice::Acme;
                },
                "IP address",
            ),
            (|a| a.panel.bind = "8998".into(), "bind address"),
            (|a| a.statistics.mode = TelemetryMode::Full, "PostgreSQL"),
            (|a| a.renewal.renew_before_days = 0, "renewal window"),
            (|a| a.cluster.api_key = Some("short".into()), "API key"),
            (
                |a| {
                    a.domain = Some(DomainAnswers {
                        domain: "shop.example.com".into(),
                        ..DomainAnswers::default()
                    });
                },
                "backend URL",
            ),
        ];
        for (change, needle) in cases {
            let mut answers = panel_answers();
            change(&mut answers);
            let err = answers
                .apply(&DitchConfig::default(), &layout)
                .expect_err(needle);
            assert!(err.contains(needle), "{needle}: {err}");
        }
    }

    #[test]
    fn a_domain_certificate_is_copied_where_the_cluster_syncs_it_from() {
        let (tmp, layout) = layout();
        let pair =
            rcgen::generate_simple_self_signed(vec!["shop.example.com".to_string()]).expect("pair");
        let outside = tmp.path().join("handed-over");
        std::fs::create_dir_all(&outside).expect("dir");
        std::fs::write(outside.join("c.pem"), pair.cert.pem()).expect("cert");
        std::fs::write(outside.join("k.pem"), pair.signing_key.serialize_pem()).expect("key");
        let mut answers = panel_answers();
        answers.domain = Some(DomainAnswers {
            domain: "Shop.example.com".into(),
            backend_url: Some("http://127.0.0.1:8080".into()),
            certificate: DomainCertificate::Custom,
            cert_path: Some(outside.join("c.pem")),
            key_path: Some(outside.join("k.pem")),
            ..DomainAnswers::default()
        });
        let applied = answers
            .apply(&DitchConfig::default(), &layout)
            .expect("apply");
        std::fs::remove_dir_all(&outside).expect("the originals may go");
        let TlsCertConfig::Custom {
            cert_path,
            key_path,
            ..
        } = &applied.config.domains[0].tls
        else {
            panic!("custom certificate");
        };
        assert_eq!(cert_path, Path::new("shop.example.com.pem"));
        assert_eq!(key_path, Path::new("shop.example.com.key"));
        assert!(layout.certs_custom_dir().join(cert_path).is_file());
        assert!(layout.certs_custom_dir().join(key_path).is_file());
    }

    #[test]
    fn monitor_feeds_come_with_uptime_optimization_only() {
        let (_tmp, layout) = layout();
        let mut answers = panel_answers();
        answers.domain = Some(DomainAnswers {
            domain: "shop.example.com".into(),
            backend_url: Some("http://127.0.0.1:8080".into()),
            uptime_monitor: true,
            monitor_feeds: vec!["hetrixtools".into(), "uptimerobot".into()],
            ..DomainAnswers::default()
        });
        let mut existing = DitchConfig::default();
        existing
            .feeds
            .sources
            .push(crate::config::FeedSourceConfig::from_preset(
                "hetrixtools",
                "hetrixtools",
            ));
        let applied = answers.apply(&existing, &layout).expect("apply");
        let names: Vec<&str> = applied
            .config
            .feeds
            .sources
            .iter()
            .map(|source| source.name.as_str())
            .collect();
        assert_eq!(names, ["hetrixtools", "uptimerobot"]);
        assert!(applied.config.domains[0].uptime_monitor.enabled);

        let mut off = answers.clone();
        if let Some(domain) = &mut off.domain {
            domain.uptime_monitor = false;
        }
        let applied = off.apply(&DitchConfig::default(), &layout).expect("apply");
        assert!(applied.config.feeds.sources.is_empty());
        assert!(!applied.config.domains[0].uptime_monitor.enabled);

        if let Some(domain) = &mut answers.domain {
            domain.monitor_feeds = vec!["bitwire_inbound".into()];
        }
        let err = answers
            .apply(&DitchConfig::default(), &layout)
            .expect_err("not a monitor list");
        assert!(err.contains("uptime monitors"), "{err}");
    }

    #[test]
    fn a_worker_keeps_no_panel_settings_and_the_first_domain_is_added() {
        let (_tmp, layout) = layout();
        let worker = SetupAnswers {
            role: RoleMode::WafOnly,
            cluster: ClusterAnswers {
                api_key: Some("k".repeat(40)),
                api_bind: "127.0.0.1:9443".into(),
                ..ClusterAnswers::default()
            },
            ..SetupAnswers::default()
        };
        let applied = worker
            .apply(&DitchConfig::default(), &layout)
            .expect("worker");
        assert!(applied.config.panel.password_hash.is_none());
        assert_eq!(applied.config.cluster.api_bind, "127.0.0.1:9443");

        let mut panel = panel_answers();
        panel.domain = Some(DomainAnswers {
            domain: "Shop.Example.com".into(),
            backend_url: Some("http://127.0.0.1:8080".into()),
            ..DomainAnswers::default()
        });
        let applied = panel
            .apply(&DitchConfig::default(), &layout)
            .expect("panel");
        assert_eq!(applied.config.domains.len(), 1);
        assert_eq!(applied.config.domains[0].domain, "shop.example.com");
    }

    #[test]
    fn a_generated_cluster_ca_is_wired_into_the_panel() {
        let (tmp, layout) = layout();
        let mut answers = panel_answers();
        answers.cluster.worker_nodes = vec!["https://10.0.0.2:9443".into()];
        answers.cluster.generate_ca = true;

        let applied = answers
            .apply(&DitchConfig::default(), &layout)
            .expect("apply");
        let tls = applied.config.cluster.tls.clone().expect("tls");
        assert!(tmp.path().join(tls.cert_path.expect("cert")).is_file());
        assert!(
            tmp.path()
                .join(cluster_ca::CLUSTER_DIR)
                .join("worker-10.0.0.2.key")
                .is_file()
        );
    }
}
