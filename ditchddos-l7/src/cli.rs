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

#[derive(Debug, Clone, Parser)]
#[command(
    name = "ditchddos",
    version,
    about = "DitchDDoS L7 WAF, Reverse Proxy, XDP Integration, and Control Plane",
    group(
        ArgGroup::new("mode")
            .args(["all", "waf_only", "panel_only"])
            .multiple(false)
    )
)]
pub struct CliArgs {
    /// Launches the L7 WAF/Proxy engine, XDP integration, and the Management Panel server (default).
    #[arg(long = "all", global = true, conflicts_with_all = ["waf_only", "panel_only"])]
    pub all: bool,

    /// Launches exclusively the L7 WAF/Proxy engine and XDP integration (worker node).
    #[arg(long = "waf-only", global = true, conflicts_with = "panel_only")]
    pub waf_only: bool,

    /// Launches exclusively the Management Panel and cluster API (disables XDP requirement).
    #[arg(long = "panel-only", global = true)]
    pub panel_only: bool,

    /// Runs exclusively at the L7 layer without loading eBPF or requiring `/sys/fs/bpf`.
    #[arg(long = "no-xdp", global = true)]
    pub no_xdp: bool,

    /// Base directory for DitchDDoS configuration, ipsets, certs, templates, and xdp objects.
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

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Runs every check a node applies to its configuration, for the role chosen with `--all`,
    /// `--waf-only` or `--panel-only`, and exits non-zero with the first error. Nothing is written.
    CheckConfig,
    /// Asks the node running from the same base directory about its certificates.
    Cert {
        #[command(subcommand)]
        action: CertCommand,
    },
    /// Recovers the panel's admin account by editing `config.json` directly.
    Admin {
        #[command(subcommand)]
        action: AdminCommand,
    },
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
    /// Turns two-factor sign-in off and discards the recovery codes.
    DisableTotp,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum CertCommand {
    /// Orders a new ACME certificate for the domain now, whatever its schedule or auto-renew
    /// setting say, and waits for the result.
    Renew { domain: String },
}

impl CliArgs {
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
            assert_eq!(args.command, Some(Command::CheckConfig));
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
