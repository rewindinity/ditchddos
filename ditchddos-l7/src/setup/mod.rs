pub mod answers;
pub(crate) mod cluster_ca;
pub mod console;
pub mod detect;
pub mod web;

pub use answers::{
    Applied, DomainAnswers, DomainCertificate, PanelTlsChoice, SetupAnswers, ShownOnce,
};
pub use web::{SetupServer, SetupServerError, TOKEN_FILE};

use crate::cli::{CliArgs, SetupArgs};
use crate::config::{ConfigEngine, DitchConfig, RoleMode};
use crate::layout::DirectoryLayout;
use crate::notify::Discord;
use std::net::SocketAddr;
use std::path::Path;

/// `true` without a `config.json`, or with `setup_completed: false`. A file that does not parse
/// is an error, never a reason to start over.
pub fn needs_setup(config_path: &Path) -> Result<bool, String> {
    if !config_path.exists() {
        return Ok(true);
    }
    ConfigEngine::read_file(config_path)
        .map(|config| !config.setup_completed)
        .map_err(|err| err.to_string())
}

/// `apply` may generate the cluster CA and write its key files.
pub(crate) async fn apply_off_runtime(
    answers: &SetupAnswers,
    base: &DitchConfig,
    layout: &DirectoryLayout,
) -> Result<Applied, String> {
    let (answers, base, layout) = (answers.clone(), base.clone(), layout.clone());
    tokio::task::spawn_blocking(move || answers.apply(&base, &layout))
        .await
        .map_err(|err| err.to_string())?
}

/// Writes `config.json` (`0600`). A password set here replaces the generated first one.
pub fn write_config(layout: &DirectoryLayout, config: &DitchConfig) -> Result<(), String> {
    ConfigEngine::write_file(layout.config_file(), config).map_err(|err| err.to_string())?;
    if config.panel.password_hash.is_some() {
        let _ = std::fs::remove_file(layout.base_dir().join(crate::panel::INITIAL_PASSWORD_FILE));
    }
    Ok(())
}

fn existing(layout: &DirectoryLayout) -> Result<DitchConfig, String> {
    if layout.config_file().exists() {
        ConfigEngine::read_file(layout.config_file()).map_err(|err| err.to_string())
    } else {
        Ok(DitchConfig {
            setup_completed: false,
            ..DitchConfig::default()
        })
    }
}

fn print_outcome(applied: &Applied, out: &mut impl FnMut(&str)) {
    for shown in &applied.shown_once {
        out(&format!("{}:\n  {}", shown.label, shown.value));
    }
    for note in &applied.notes {
        out(note);
    }
    if let Some(hint) = xdp_hint(&applied.config) {
        out(&hint);
    }
}

/// Repeated after the summary, because the role step that first said it has scrolled away.
fn xdp_hint(config: &DitchConfig) -> Option<String> {
    let role = config.role?;
    if !role.xdp || !crate::cli::OperatingMode::from(role.mode).runs_waf() {
        return None;
    }
    let found = detect::detect(&config.xdp.bpf_pin_dir);
    if !found.xdp_interfaces.is_empty() {
        return None;
    }
    let command = found
        .attach_command
        .unwrap_or_else(|| detect::attach_command(&config.xdp.bpf_pin_dir, "<interface>"));
    Some(format!(
        "The XDP filter is not attached anywhere yet. Attach it to the uplink as root: {command}"
    ))
}

/// Runs before anything is bound: in the console when there is one, otherwise in the browser.
/// Returns once `config.json` holds a finished setup.
pub async fn first_run(args: &CliArgs, setup_bind: SocketAddr) -> Result<(), String> {
    let layout = DirectoryLayout::with_config_path(args.base_dir(), args.config_path());
    layout.ensure_directories().map_err(|err| err.to_string())?;
    let base = existing(&layout)?;
    let mode_hint = args.names_a_mode().then(|| args.operating_mode());

    if console::Terminal::is_interactive() {
        let mut terminal = console::Terminal;
        let applied = console::run(
            &mut terminal,
            &base,
            mode_hint,
            &layout,
            &Discord::default(),
        )
        .await?
        .ok_or("setup cancelled; nothing was written")?;
        write_config(&layout, &applied.config)?;
        print_outcome(&applied, &mut |text| eprintln!("{text}"));
        return Ok(());
    }
    // The browser shows what it must show once; the server wrote the file itself.
    SetupServer::start(&layout, setup_bind, base, mode_hint, Discord::default())
        .await
        .map_err(|err| err.to_string())?
        .finished()
        .await
        .map(drop)
        .ok_or_else(|| "the setup server stopped before setup finished".to_string())
}

/// `ditchddos setup`, which edits an existing configuration too and exits once written.
pub async fn command(args: &CliArgs, setup: &SetupArgs) -> Result<(), String> {
    let layout = DirectoryLayout::with_config_path(args.base_dir(), args.config_path());
    layout.ensure_directories().map_err(|err| err.to_string())?;
    let base = existing(&layout)?;
    let mode_hint = args.names_a_mode().then(|| args.operating_mode());

    let applied = if setup.non_interactive {
        let mut answers = SetupAnswers::from_config(&base, mode_hint);
        unattended(&mut answers, setup, args)?;
        answers.apply(&base, &layout)?
    } else if console::Terminal::is_interactive() {
        let mut terminal = console::Terminal;
        match console::run(
            &mut terminal,
            &base,
            mode_hint,
            &layout,
            &Discord::default(),
        )
        .await?
        {
            Some(applied) => applied,
            None => return Err("nothing was written".to_string()),
        }
    } else {
        return Err("no terminal; use `--non-interactive` with flags".to_string());
    };
    write_config(&layout, &applied.config)?;
    print_outcome(&applied, &mut |text| println!("{text}"));
    println!(
        "Wrote {}. A running node applies it on reload (SIGHUP); bind addresses and the role \
         need a restart.",
        layout.config_file().display()
    );
    Ok(())
}

fn read_secret_file(path: &Path) -> Result<String, String> {
    crate::layout::read_as_invoker(path)
        .map(|text| text.lines().next().unwrap_or_default().trim().to_string())
        .map_err(|err| format!("{}: {err}", path.display()))
}

/// Applies the flags given; everything else keeps its current or default value.
fn unattended(answers: &mut SetupAnswers, flags: &SetupArgs, args: &CliArgs) -> Result<(), String> {
    if let Some(role) = flags.role {
        answers.role = role;
    } else if args.names_a_mode() {
        answers.role = RoleMode::from(args.operating_mode());
    }
    if args.no_xdp {
        answers.xdp = false;
    }
    let panel = &mut answers.panel;
    if let Some(host) = &flags.panel_host {
        panel.host.clone_from(host);
    }
    if let Some(bind) = &flags.panel_bind {
        panel.bind.clone_from(bind);
    }
    if !flags.panel_allow.is_empty() {
        panel.allowed_networks.clone_from(&flags.panel_allow);
    }
    if let Some(tls) = flags.panel_tls {
        panel.tls = tls;
    } else if panel.host.parse::<std::net::IpAddr>().is_ok() {
        panel.tls = PanelTlsChoice::SelfSigned;
    }
    if flags.panel_cert.is_some() || flags.panel_key.is_some() {
        panel.cert_path.clone_from(&flags.panel_cert);
        panel.key_path.clone_from(&flags.panel_key);
    }
    if let Some(email) = &flags.acme_email {
        panel.acme_email = Some(email.clone());
    }
    panel.acme_staging |= flags.acme_staging;

    if let Some(user) = &flags.admin_user {
        answers.admin.username.clone_from(user);
    }
    if let Some(file) = &flags.admin_password_file {
        answers.admin.password = Some(read_secret_file(file)?);
    }
    answers.admin.generate_password |= flags.generate_admin_password;

    if let Some(auto_renew) = flags.auto_renew {
        answers.renewal.auto_renew = auto_renew;
    }
    if let Some(days) = flags.renew_before_days {
        answers.renewal.renew_before_days = days;
    }

    if let Some(mode) = flags.statistics {
        answers.statistics.mode = mode;
    }
    if let Some(file) = &flags.postgres_url_file {
        answers.statistics.postgres_url = Some(read_secret_file(file)?);
    }
    if let Some(hours) = flags.retention_hours {
        answers.statistics.overall_retention_hours = hours;
        answers.statistics.full_retention_hours = hours;
    }

    if !flags.worker.is_empty() {
        answers.cluster.worker_nodes.clone_from(&flags.worker);
    }
    if let Some(file) = &flags.cluster_api_key_file {
        answers.cluster.api_key = Some(read_secret_file(file)?);
    }
    if let Some(bind) = &flags.cluster_api_bind {
        answers.cluster.api_bind.clone_from(bind);
    }
    answers.cluster.generate_ca |= flags.generate_cluster_ca;

    if let Some(file) = &flags.discord_webhook_file {
        answers.notifications.webhook_url = Some(read_secret_file(file)?);
    }

    if let Some(domain) = &flags.domain {
        answers.domain = Some(DomainAnswers {
            domain: domain.clone(),
            backend_url: flags.backend.clone(),
            static_root: flags.static_root.clone(),
            certificate: if flags.domain_cert.is_some() {
                DomainCertificate::Custom
            } else {
                DomainCertificate::Acme
            },
            cert_path: flags.domain_cert.clone(),
            key_path: flags.domain_key.clone(),
            uptime_monitor: !flags.monitor_feeds.is_empty(),
            monitor_feeds: flags.monitor_feeds.clone(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use tempfile::TempDir;

    #[test]
    fn setup_runs_without_a_file_or_with_an_unfinished_one_only() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("config.json");
        assert_eq!(needs_setup(&path), Ok(true));

        std::fs::write(&path, "{}").expect("write");
        assert_eq!(needs_setup(&path), Ok(false), "older files count as set up");
        std::fs::write(&path, r#"{ "setup_completed": false }"#).expect("write");
        assert_eq!(needs_setup(&path), Ok(true));
        std::fs::write(&path, "{ broken").expect("write");
        assert!(needs_setup(&path).is_err());
    }

    #[tokio::test]
    async fn applying_off_the_runtime_gives_what_apply_gives() {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("dirs");
        let base = DitchConfig::default();
        let mut answers = SetupAnswers::from_config(&base, None);
        answers.role = RoleMode::WafOnly;
        let without_secret = |applied: Applied| DitchConfig {
            server_secret_key: String::new(),
            ..applied.config
        };
        let direct = answers.apply(&base, &layout).map(without_secret);
        let off = apply_off_runtime(&answers, &base, &layout)
            .await
            .map(without_secret);
        assert!(direct.is_ok(), "{direct:?}");
        assert_eq!(off, direct);

        let mut broken = answers.clone();
        broken.panel.bind = "not an address".to_string();
        broken.role = RoleMode::PanelOnly;
        let direct = broken.apply(&base, &layout).map(drop);
        assert!(direct.is_err());
        assert_eq!(
            apply_off_runtime(&broken, &base, &layout).await.map(drop),
            direct
        );
    }

    #[tokio::test]
    async fn an_unattended_setup_writes_a_private_file_from_flags() {
        let tmp = TempDir::new().expect("tempdir");
        let password = tmp.path().join("password");
        std::fs::write(&password, "a long enough passphrase\n").expect("password");
        let args = CliArgs::try_parse_from([
            "ditchddos",
            "--base-dir",
            tmp.path().to_str().expect("utf8"),
            "setup",
            "--non-interactive",
            "--role",
            "panel-only",
            "--panel-host",
            "192.0.2.10",
            "--admin-user",
            "ops",
            "--admin-password-file",
            password.to_str().expect("utf8"),
            "--worker",
            "http://127.0.0.1:9443",
        ])
        .expect("args");
        let Some(crate::cli::Command::Setup(setup)) = &args.command else {
            panic!("not the setup command");
        };

        command(&args, setup).await.expect("setup");

        let path = tmp.path().join("config.json");
        let config = ConfigEngine::read_file(&path).expect("config");
        assert!(config.setup_completed);
        assert_eq!(config.panel.admin_username, "ops");
        assert_eq!(
            config.panel.tls,
            Some(crate::config::PanelTlsConfig::SelfSigned)
        );
        assert!(config.cluster.api_key.is_some());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let edit = CliArgs::try_parse_from([
            "ditchddos",
            "--base-dir",
            tmp.path().to_str().expect("utf8"),
            "setup",
            "--non-interactive",
            "--statistics",
            "off",
        ])
        .expect("args");
        let Some(crate::cli::Command::Setup(setup)) = &edit.command else {
            panic!("not the setup command");
        };
        command(&edit, setup).await.expect("edit");
        let edited = ConfigEngine::read_file(&path).expect("config");
        assert_eq!(edited.panel.password_hash, config.panel.password_hash);
        assert_eq!(edited.cluster.api_key, config.cluster.api_key);
        assert_eq!(edited.server_secret_key, config.server_secret_key);
    }
}
