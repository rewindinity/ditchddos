use clap::{ArgGroup, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_BASE_DIR: &str = "/etc/ditchddos";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperatingMode {
    All,
    WafOnly,
    PanelOnly,
}

impl OperatingMode {
    #[must_use]
    pub const fn runs_waf(self) -> bool {
        matches!(self, Self::All | Self::WafOnly)
    }

    #[must_use]
    pub const fn runs_panel(self) -> bool {
        matches!(self, Self::All | Self::PanelOnly)
    }
}

const NODE_OPTIONS: &str = "Options for running the node";

const EXAMPLES: &str = "\
Everyday use (with sudo on an installed server):
  ditchddos status                                         is everything all right?
  ditchddos doctor                                         check everything and say how to fix it
  ditchddos menu                                           pick what to do from a list
  ditchddos domain add shop.example.com 192.168.1.20:8080  protect a site
  ditchddos ban 203.0.113.7 --for 1h                       keep someone out
  ditchddos under-attack on --for 1h                       check every visitor for an hour
  ditchddos panel                                          the address of the web panel

Without a command, ditchddos runs the node itself; the service does that for you.";

#[derive(Debug, Clone, Parser)]
#[command(
    name = "ditchddos",
    version,
    about = "DitchDDoS: protects your websites and this server from attacks",
    after_help = EXAMPLES,
    group(
        ArgGroup::new("mode")
            .args(["all", "waf_only", "panel_only"])
            .multiple(false)
    )
)]
pub struct CliArgs {
    /// Launches the L7 WAF/Proxy engine, XDP integration, and the Management Panel server (default).
    #[arg(long = "all", help_heading = NODE_OPTIONS, global = true, conflicts_with_all = ["waf_only", "panel_only"])]
    pub all: bool,

    /// Launches exclusively the L7 WAF/Proxy engine and XDP integration (worker node).
    #[arg(long = "waf-only", help_heading = NODE_OPTIONS, global = true, conflicts_with = "panel_only")]
    pub waf_only: bool,

    /// Launches exclusively the Management Panel and cluster API (disables XDP requirement).
    #[arg(long = "panel-only", help_heading = NODE_OPTIONS, global = true)]
    pub panel_only: bool,

    /// Runs exclusively at the L7 layer without loading eBPF or requiring `/sys/fs/bpf`.
    #[arg(long = "no-xdp", help_heading = NODE_OPTIONS, global = true)]
    pub no_xdp: bool,

    /// Base directory for DitchDDoS configuration, ipsets, certs, templates and state.
    #[arg(
        long = "base-dir",
        env = "DITCHDDOS_BASE_DIR",
        default_value = DEFAULT_BASE_DIR,
        global = true
    )]
    pub base_dir: PathBuf,

    /// Optional explicit path to `config.json` (defaults to `<base-dir>/config.json`).
    #[arg(long = "config", env = "DITCHDDOS_CONFIG", global = true)]
    pub config: Option<PathBuf>,

    /// Where the browser setup listens when the first start finds no configuration and no
    /// terminal.
    #[arg(long = "setup-bind", help_heading = NODE_OPTIONS, default_value = "0.0.0.0:8998", global = true)]
    pub setup_bind: std::net::SocketAddr,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Shows whether everything works, and what to do when it does not.
    Status,
    /// Checks the configuration, backends, certificates, DNS and network filter one by one.
    ///
    /// Every problem comes with a way to fix it. Exits non-zero when something is broken.
    Doctor,
    /// Offers the everyday tasks as a list to choose from.
    Menu,
    /// Lists, adds or removes protected domains.
    Domain {
        #[command(subcommand)]
        action: DomainCommand,
    },
    /// Keeps an address or network out of the whole server.
    Ban {
        /// Such as `203.0.113.7` or `203.0.113.0/24`.
        address: String,
        /// How long, such as `15m`, `1h` or `7d`; without it, until unbanned.
        #[arg(long = "for", value_parser = parse_duration)]
        for_secs: Option<u64>,
        /// Why, for the list of bans.
        #[arg(long, default_value = "")]
        note: String,
        /// Bans it even when it covers this server, a trusted proxy or a cluster node.
        #[arg(long)]
        force: bool,
    },
    /// Lets a banned address or network back in.
    Unban { address: String },
    /// Lists who is banned now.
    Bans {
        /// How many automatic bans to list.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Shows the address of the web panel and how to get back in.
    Panel,
    /// Applies changes made to `config.json` and the lists by hand, without a restart.
    Reload,
    /// Checks `config.json` without applying it.
    ///
    /// Runs every check a node applies to its configuration, for the role chosen with `--all`,
    /// `--waf-only` or `--panel-only`, and exits non-zero with the first error. Nothing is written.
    /// Keys that nothing reads are listed and fail the check too.
    CheckConfig {
        /// Only warn about unknown keys, as the node itself does at start-up.
        #[arg(long)]
        allow_unknown: bool,
    },
    /// Renews a certificate now.
    Cert {
        #[command(subcommand)]
        action: CertCommand,
    },
    /// Updates the IP set feeds now.
    Feeds {
        #[command(subcommand)]
        action: FeedsCommand,
    },
    /// Turns Under Attack mode on or off: every new visitor passes a short check first.
    ///
    /// Without a domain, `on`, `off` and `auto` switch every domain at once; `status` only reports.
    UnderAttack {
        #[arg(value_enum)]
        action: UnderAttackAction,
        domain: Option<String>,
        /// How long `on` or `off` lasts, such as `15m`, `1h` or `6h`; without it, until changed.
        #[arg(long = "for", value_parser = parse_duration)]
        for_secs: Option<u64>,
    },
    /// Walks through the setup in the console.
    ///
    /// With `--non-interactive` it takes the answers from flags. Either way it writes
    /// `config.json` and exits. An existing configuration is edited, keeping secrets
    /// that are not replaced.
    Setup(Box<SetupArgs>),
    /// Resets the panel password or two-factor sign-in.
    Admin {
        #[command(subcommand)]
        action: AdminCommand,
    },
    /// Shares addresses with another node, so that one takes over when the other fails.
    Ha {
        #[command(subcommand)]
        action: HaCommand,
    },
    /// Joins or leaves a cluster of nodes.
    Cluster {
        #[command(subcommand)]
        action: ClusterCommand,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum DomainCommand {
    /// Lists the protected domains, where they lead and their certificates.
    List,
    /// Protects a domain and applies it at once, with the settings a new domain gets in the panel.
    Add {
        /// The name visitors use, such as `shop.example.com`.
        domain: String,
        /// Where the site runs, such as `192.168.1.20:8080`, `https://10.0.0.5` or `/var/www/html`.
        target: String,
        /// Orders no Let's Encrypt certificate, for a name that is not reachable from the internet.
        #[arg(long)]
        no_certificate: bool,
    },
    /// Stops serving a domain. Its settings are lost; its certificate files stay.
    Remove {
        domain: String,
        /// Does not ask.
        #[arg(long, short)]
        yes: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum HaCommand {
    /// Shows which shared addresses this node holds and which networks it announces.
    Status,
    /// Prints the configuration of keepalived for this node, from `ha.vrrp` in `config.json`.
    Keepalived,
    /// Exits with 0 while this node may take traffic. keepalived runs it every second.
    Check,
    /// Takes this node out of service, for maintenance: its addresses move to another node. It
    /// stays out after a restart, until `ha resume`.
    Drain,
    /// Puts this node back in service.
    Resume,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum ClusterCommand {
    /// Which edge pushes here, when it last did, and what waits for a review.
    Status,
    /// Takes over from a source that is gone: synced settings become editable here, ACME runs
    /// here again, and later pushes are held for review in the panel.
    Promote,
    /// Gives the node back to its source.
    Demote,
    /// Joins the cluster of the node whose panel issued the token (Administration → Clusters):
    /// writes the cluster certificates and key, and takes pushes from it after a restart. Reads
    /// the token from standard input when it is not given, which keeps it out of the process list.
    Join { token: Option<String> },
    /// Stops taking pushes: removes the cluster API settings and the join certificates. The
    /// domains the source sent stay as this node's own, unless `--remove-domains`.
    Leave {
        #[arg(long)]
        remove_domains: bool,
    },
}

fn role_mode(raw: &str) -> Result<crate::config::RoleMode, String> {
    serde_json::from_value(serde_json::Value::String(raw.to_string()))
        .map_err(|_| "all, waf-only or panel-only".to_string())
}

fn panel_tls(raw: &str) -> Result<crate::setup::PanelTlsChoice, String> {
    match raw {
        "acme" | "letsencrypt" => Ok(crate::setup::PanelTlsChoice::Acme),
        "self-signed" => Ok(crate::setup::PanelTlsChoice::SelfSigned),
        "custom" => Ok(crate::setup::PanelTlsChoice::Custom),
        _ => Err("acme, self-signed or custom".to_string()),
    }
}

fn telemetry_mode(raw: &str) -> Result<crate::config::TelemetryMode, String> {
    serde_json::from_value(serde_json::Value::String(raw.to_string()))
        .map_err(|_| "off, overall or full".to_string())
}

/// Secrets come from files, so that they stay out of the process list and shell history.
#[derive(Debug, Clone, PartialEq, Eq, Default, clap::Args)]
pub struct SetupArgs {
    /// Takes every answer from these flags; what they leave out keeps its current value.
    #[arg(long)]
    pub non_interactive: bool,
    #[arg(long, value_parser = role_mode)]
    pub role: Option<crate::config::RoleMode>,
    /// The panel's domain name or IP address.
    #[arg(long)]
    pub panel_host: Option<String>,
    #[arg(long)]
    pub panel_bind: Option<String>,
    /// An address or CIDR that may connect to the panel; repeat for several. None lets anyone.
    #[arg(long = "panel-allow", value_name = "CIDR")]
    pub panel_allow: Vec<String>,
    /// `acme`, `self-signed` or `custom`.
    #[arg(long, value_parser = panel_tls)]
    pub panel_tls: Option<crate::setup::PanelTlsChoice>,
    #[arg(long)]
    pub panel_cert: Option<PathBuf>,
    #[arg(long)]
    pub panel_key: Option<PathBuf>,
    #[arg(long)]
    pub acme_email: Option<String>,
    #[arg(long)]
    pub acme_staging: bool,
    #[arg(long)]
    pub admin_user: Option<String>,
    #[arg(long, conflicts_with = "generate_admin_password")]
    pub admin_password_file: Option<PathBuf>,
    /// Prints the generated password once.
    #[arg(long)]
    pub generate_admin_password: bool,
    #[arg(long)]
    pub auto_renew: Option<bool>,
    #[arg(long)]
    pub renew_before_days: Option<u32>,
    /// `off`, `overall` or `full`.
    #[arg(long, value_parser = telemetry_mode)]
    pub statistics: Option<crate::config::TelemetryMode>,
    #[arg(long)]
    pub postgres_url_file: Option<PathBuf>,
    #[arg(long)]
    pub retention_hours: Option<u32>,
    /// A worker's cluster API URL; repeat for several.
    #[arg(long)]
    pub worker: Vec<String>,
    #[arg(long)]
    pub cluster_api_key_file: Option<PathBuf>,
    #[arg(long)]
    pub cluster_api_bind: Option<String>,
    #[arg(long)]
    pub generate_cluster_ca: bool,
    #[arg(long)]
    pub discord_webhook_file: Option<PathBuf>,
    /// A first protected domain, with `--backend` or `--static-root`.
    #[arg(long)]
    pub domain: Option<String>,
    #[arg(long, conflicts_with = "static_root")]
    pub backend: Option<String>,
    #[arg(long)]
    pub static_root: Option<PathBuf>,
    #[arg(long, requires = "domain_key")]
    pub domain_cert: Option<PathBuf>,
    #[arg(long, requires = "domain_cert")]
    pub domain_key: Option<PathBuf>,
    /// Answers the domain's uptime monitors directly, with their addresses from these lists:
    /// `hetrixtools`, `uptimerobot`, `betterstack`, comma-separated or repeated.
    #[arg(long, value_delimiter = ',', requires = "domain")]
    pub monitor_feeds: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum UnderAttackAction {
    On,
    Off,
    Auto,
    Status,
}

/// Seconds, or a number followed by `s`, `m`, `h` or `d`.
fn parse_duration(raw: &str) -> Result<u64, String> {
    let raw = raw.trim();
    let (digits, unit) = match raw.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((at, _)) => raw.split_at(at),
        None => (raw, "s"),
    };
    let multiplier = match unit {
        "s" => 1,
        "m" | "min" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err("a duration such as 90s, 15m, 1h or 2d".to_string()),
    };
    digits
        .parse::<u64>()
        .ok()
        .filter(|value| *value > 0)
        .and_then(|value| value.checked_mul(multiplier))
        .ok_or_else(|| "a duration such as 90s, 15m, 1h or 2d".to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum AdminCommand {
    /// Sets a new panel password, asked for twice on a terminal or read as one line from stdin,
    /// and signs out every session once the node reloads its configuration.
    ResetPassword {
        /// Reads the password from the first line of this file.
        #[arg(long, conflicts_with = "generate")]
        password_file: Option<PathBuf>,
        /// Generates a password and prints it once.
        #[arg(long)]
        generate: bool,
    },
    /// Turns two-factor sign-in off: discards the TOTP secret, the recovery codes and every passkey.
    DisableTotp,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum FeedsCommand {
    /// Downloads one feed, or every feed without a name, through its guards, and waits for the
    /// result.
    Update { name: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum CertCommand {
    /// Orders a new ACME certificate for the domain now, whatever its schedule or auto-renew
    /// setting say, and waits for the result.
    Renew { domain: String },
}

impl From<crate::config::RoleMode> for OperatingMode {
    fn from(mode: crate::config::RoleMode) -> Self {
        use crate::config::RoleMode;
        match mode {
            RoleMode::All => Self::All,
            RoleMode::WafOnly => Self::WafOnly,
            RoleMode::PanelOnly => Self::PanelOnly,
        }
    }
}

impl From<OperatingMode> for crate::config::RoleMode {
    fn from(mode: OperatingMode) -> Self {
        match mode {
            OperatingMode::All => Self::All,
            OperatingMode::WafOnly => Self::WafOnly,
            OperatingMode::PanelOnly => Self::PanelOnly,
        }
    }
}

impl CliArgs {
    #[must_use]
    pub const fn names_a_mode(&self) -> bool {
        self.all || self.waf_only || self.panel_only
    }

    /// Takes the configured role where the command line names none; a flag always wins.
    pub fn adopt_role(&mut self, role: Option<crate::config::RoleConfig>) {
        let Some(role) = role else {
            return;
        };
        if !self.names_a_mode() {
            match OperatingMode::from(role.mode) {
                OperatingMode::All => self.all = true,
                OperatingMode::WafOnly => self.waf_only = true,
                OperatingMode::PanelOnly => self.panel_only = true,
            }
            self.no_xdp |= !role.xdp;
        }
    }

    #[must_use]
    pub const fn operating_mode(&self) -> OperatingMode {
        if self.waf_only {
            OperatingMode::WafOnly
        } else if self.panel_only {
            OperatingMode::PanelOnly
        } else {
            OperatingMode::All
        }
    }

    /// XDP is required in `All` and `WafOnly` modes unless `--no-xdp` is set; disabled in `PanelOnly`.
    #[must_use]
    pub const fn requires_xdp(&self) -> bool {
        match self.operating_mode() {
            OperatingMode::PanelOnly => false,
            OperatingMode::All | OperatingMode::WafOnly => !self.no_xdp,
        }
    }

    #[must_use]
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    #[must_use]
    pub fn config_path(&self) -> PathBuf {
        self.config
            .clone()
            .unwrap_or_else(|| self.base_dir.join("config.json"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_config_takes_the_role_and_paths_before_or_after_it() {
        for argv in [
            [
                "ditchddos",
                "check-config",
                "--waf-only",
                "--config",
                "/tmp/c.json",
            ],
            [
                "ditchddos",
                "--waf-only",
                "--config",
                "/tmp/c.json",
                "check-config",
            ],
        ] {
            let args = CliArgs::try_parse_from(argv).expect("valid args");
            assert_eq!(
                args.command,
                Some(Command::CheckConfig {
                    allow_unknown: false
                })
            );
            assert_eq!(args.operating_mode(), OperatingMode::WafOnly);
            assert_eq!(args.config_path(), PathBuf::from("/tmp/c.json"));
        }
        assert!(
            CliArgs::try_parse_from(["ditchddos", "check-config", "--all", "--panel-only"])
                .is_err()
        );
        assert_eq!(
            CliArgs::try_parse_from(["ditchddos"])
                .expect("args")
                .command,
            None
        );
    }

    #[test]
    fn everyday_commands_parse() {
        let command = |argv: &[&str]| {
            CliArgs::try_parse_from(argv)
                .map(|args| args.command)
                .expect("valid args")
        };
        assert_eq!(
            command(&["ditchddos", "ban", "203.0.113.7", "--for", "1h"]),
            Some(Command::Ban {
                address: "203.0.113.7".into(),
                for_secs: Some(3600),
                note: String::new(),
                force: false,
            })
        );
        assert_eq!(
            command(&["ditchddos", "domain", "add", "a.example", "10.0.0.5:80"]),
            Some(Command::Domain {
                action: DomainCommand::Add {
                    domain: "a.example".into(),
                    target: "10.0.0.5:80".into(),
                    no_certificate: false,
                }
            })
        );
        assert_eq!(command(&["ditchddos", "status"]), Some(Command::Status));
    }

    #[test]
    fn admin_recovery_commands_parse() {
        let args = CliArgs::try_parse_from(["ditchddos", "admin", "reset-password", "--generate"])
            .expect("reset");
        assert_eq!(
            args.command,
            Some(Command::Admin {
                action: AdminCommand::ResetPassword {
                    password_file: None,
                    generate: true,
                }
            })
        );
        assert!(
            CliArgs::try_parse_from([
                "ditchddos",
                "admin",
                "reset-password",
                "--generate",
                "--password-file",
                "p"
            ])
            .is_err()
        );
        let args = CliArgs::try_parse_from(["ditchddos", "admin", "disable-totp"]).expect("totp");
        assert_eq!(
            args.command,
            Some(Command::Admin {
                action: AdminCommand::DisableTotp
            })
        );
    }

    #[test]
    fn feeds_update_takes_an_optional_name() {
        for (argv, name) in [
            (vec!["ditchddos", "feeds", "update"], None),
            (
                vec!["ditchddos", "feeds", "update", "bitwire"],
                Some("bitwire"),
            ),
        ] {
            let args = CliArgs::try_parse_from(argv).expect("valid args");
            assert_eq!(
                args.command,
                Some(Command::Feeds {
                    action: FeedsCommand::Update {
                        name: name.map(str::to_owned)
                    }
                })
            );
        }
    }

    #[test]
    fn monitor_feeds_need_a_domain_and_split_on_commas() {
        let args = CliArgs::try_parse_from([
            "ditchddos",
            "setup",
            "--domain",
            "shop.example.com",
            "--backend",
            "http://127.0.0.1:8080",
            "--monitor-feeds",
            "hetrixtools,uptimerobot",
        ])
        .expect("valid args");
        let Some(Command::Setup(setup)) = args.command else {
            panic!("not a setup");
        };
        assert_eq!(setup.monitor_feeds, ["hetrixtools", "uptimerobot"]);
        assert!(
            CliArgs::try_parse_from(["ditchddos", "setup", "--monitor-feeds", "hetrixtools"])
                .is_err()
        );
    }

    #[test]
    fn default_flags_select_all_mode_with_xdp_required() {
        let args = CliArgs::try_parse_from(["ditchddos"]).expect("valid default args");
        assert_eq!(args.operating_mode(), OperatingMode::All);
        assert!(args.requires_xdp());
        assert!(args.operating_mode().runs_waf());
        assert!(args.operating_mode().runs_panel());
        assert_eq!(args.base_dir(), Path::new("/etc/ditchddos"));
        assert_eq!(
            args.config_path(),
            PathBuf::from("/etc/ditchddos/config.json")
        );
    }

    #[test]
    fn waf_only_mode_requires_xdp_unless_no_xdp_is_set() {
        let args = CliArgs::try_parse_from(["ditchddos", "--waf-only"]).expect("valid waf-only");
        assert_eq!(args.operating_mode(), OperatingMode::WafOnly);
        assert!(args.requires_xdp());
        assert!(args.operating_mode().runs_waf());
        assert!(!args.operating_mode().runs_panel());

        let args_no_xdp =
            CliArgs::try_parse_from(["ditchddos", "--waf-only", "--no-xdp"]).expect("valid flags");
        assert_eq!(args_no_xdp.operating_mode(), OperatingMode::WafOnly);
        assert!(!args_no_xdp.requires_xdp());
    }

    #[test]
    fn panel_only_automatically_disables_xdp_requirement() {
        let args =
            CliArgs::try_parse_from(["ditchddos", "--panel-only"]).expect("valid panel-only");
        assert_eq!(args.operating_mode(), OperatingMode::PanelOnly);
        assert!(!args.requires_xdp());
        assert!(!args.operating_mode().runs_waf());
        assert!(args.operating_mode().runs_panel());
    }

    #[test]
    fn mutually_exclusive_mode_flags_are_rejected() {
        let err = CliArgs::try_parse_from(["ditchddos", "--all", "--waf-only"]);
        assert!(err.is_err());

        let err2 = CliArgs::try_parse_from(["ditchddos", "--waf-only", "--panel-only"]);
        assert!(err2.is_err());
    }
}
