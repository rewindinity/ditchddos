use anyhow::{Context, Result};
use clap::Parser;
use ditchddos_l7::cli::{
    AdminCommand, CertCommand, DomainCommand, FeedsCommand, UnderAttackAction,
};
use ditchddos_l7::config::{ConfigCheck, ConfigEngine, LogFormat, spawn_database_watch};
use ditchddos_l7::config_check::{check_config, validate_config};
use ditchddos_l7::layout::DirectoryLayout;
use ditchddos_l7::panel::PanelCertificates;
use ditchddos_l7::tls::{AcmeChallengeStore, AcmeManager};
use ditchddos_l7::{
    BanBackend, CertRegistry, CliArgs, ClusterManager, Command, L7Server, LocalNode, MetricsError,
    MetricsServer, MetricsSources, NodeRefresh, OperatingMode, PanelContext, PanelServer,
    RuntimeContext, WorkerApi, WorkerApiContext,
};
use std::process::ExitCode;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

/// Every request allocates a few dozen times; measured against glibc this takes a tenth off its CPU.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

unsafe extern "C" {
    fn mi_collect(force: bool);
}

/// Runs as a runtime worker goes idle, so that what a flood left behind goes back to the system.
fn collect_when_due() {
    if ditchddos_l7::supervise::collect_is_due() {
        // SAFETY: it only releases unused pages of this thread's heap.
        unsafe { mi_collect(true) };
    }
}

/// Set once the L7 listeners exist; reloads before that have nothing of theirs to refresh.
type LateRefresh = Arc<OnceLock<NodeRefresh>>;

/// How long blocking tasks get to finish once the node has drained, before the process exits.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(3);

fn main() -> Result<ExitCode> {
    ditchddos_l7::supervise::avoid_huge_pages();
    ditchddos_l7::supervise::limit_malloc_arenas();
    let args = CliArgs::parse();
    init_logging(&args);
    ditchddos_l7::supervise::install_panic_hook();
    if matches!(
        args.command,
        Some(
            Command::Setup(_)
                | Command::Admin { .. }
                | Command::Cluster { .. }
                | Command::Domain {
                    action: DomainCommand::Add { .. } | DomainCommand::Remove { .. }
                }
        )
    ) && !act_as_base_owner(&args)
    {
        return Ok(ExitCode::FAILURE);
    }

    match &args.command {
        Some(Command::CheckConfig { allow_unknown }) => Ok(run_check_config(&args, *allow_unknown)),
        Some(Command::Cert {
            action: CertCommand::Renew { domain },
        }) => Ok(run_cert_renew(&args, domain)),
        Some(Command::Feeds {
            action: FeedsCommand::Update { name },
        }) => Ok(run_feeds_update(&args, name.as_deref())),
        Some(Command::UnderAttack {
            action,
            domain,
            for_secs,
        }) => Ok(run_under_attack(
            &args,
            *action,
            domain.as_deref(),
            *for_secs,
        )),
        Some(Command::Admin { action }) => Ok(run_admin(&args, action)),
        #[cfg(unix)]
        Some(
            Command::Status
            | Command::Doctor
            | Command::Panel
            | Command::Reload
            | Command::Menu
            | Command::Domain { .. }
            | Command::Ban { .. }
            | Command::Unban { .. }
            | Command::Bans { .. }
            | Command::Ha { .. },
        ) => Ok(ditchddos_l7::operate::run(&args)),
        #[cfg(not(unix))]
        Some(_) => {
            eprintln!("this command needs a Unix system");
            Ok(ExitCode::FAILURE)
        }
        Some(Command::Cluster { action }) => Ok(run_cluster(&args, action)),
        Some(Command::Setup(setup)) => {
            let outcome = tokio::runtime::Runtime::new()
                .context("failed to start the async runtime")?
                .block_on(ditchddos_l7::setup::command(&args, setup));
            Ok(match outcome {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("setup: {err}");
                    ExitCode::FAILURE
                }
            })
        }
        #[cfg(unix)]
        None if ditchddos_l7::operate::already_running(&args)
            || ditchddos_l7::operate::refuses_root(&args) =>
        {
            Ok(ExitCode::FAILURE)
        }
        None => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .on_thread_park(collect_when_due)
                .build()
                .context("failed to start the async runtime")?;
            let outcome = runtime.block_on(run(args));
            // Dropping the runtime would wait for every blocking task, however long it runs, while
            // the ports stay unbound for the node systemd starts next.
            runtime.shutdown_timeout(SHUTDOWN_GRACE);
            outcome?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn act_as_base_owner(args: &CliArgs) -> bool {
    match ditchddos_l7::layout::act_as_base_owner(args.base_dir()) {
        Ok(None) => true,
        Ok(Some(account)) => {
            eprintln!(
                "Writing as {account}, the owner of {}, so that the service can read what this \
                 writes.",
                args.base_dir().display()
            );
            true
        }
        Err(err) => {
            eprintln!(
                "cannot switch to the owner of {}: {err}",
                args.base_dir().display()
            );
            false
        }
    }
}

/// The format comes from the file as it stands before startup, which may still sync it from
/// PostgreSQL or create it. Commands print for a person, so they always log text.
fn init_logging(args: &CliArgs) {
    let default_filter = if args.command.is_some() {
        "warn"
    } else {
        "info"
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let format = match args.command {
        Some(_) => LogFormat::Text,
        None => ConfigEngine::read_file(&args.config_path())
            .map(|config| config.logging.format)
            .unwrap_or_default(),
    };

    // Under systemd stdout is the journal, which shows escape codes literally.
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()));
    match format {
        LogFormat::Text => subscriber.init(),
        LogFormat::Json => subscriber
            .json()
            .flatten_event(true)
            .with_current_span(false)
            .init(),
    }
}

fn run_check_config(args: &CliArgs, allow_unknown: bool) -> ExitCode {
    let path = args.config_path();
    let layout = DirectoryLayout::with_config_path(args.base_dir(), &path);
    let checked = ConfigEngine::read_file_reporting(&path)
        .map_err(|err| err.to_string())
        .and_then(|(config, unknown)| {
            for key in &unknown {
                eprintln!("{}: unknown key `{key}`", path.display());
            }
            if !unknown.is_empty() && !allow_unknown {
                return Err(format!(
                    "{} unknown key(s); fix them or pass --allow-unknown",
                    unknown.len()
                ));
            }
            let mut args = args.clone();
            args.adopt_role(config.role);
            check_config(&config, &layout, args.operating_mode())?;
            let mut warnings: Vec<String> = args
                .requires_xdp()
                .then(|| ditchddos_l7::config_check::missing_xdp_maps(&config.xdp.bpf_pin_dir))
                .flatten()
                .into_iter()
                .collect();
            warnings.extend(ditchddos_l7::xdp::firewall_warnings(&config));
            warnings.extend(ditchddos_l7::config::access_warnings(&config));
            if layout.emergency_marker().exists() {
                warnings.push(format!(
                    "the emergency bypass is on ({}), so nothing is filtered; `ditchddos-emergency on` ends it",
                    layout.emergency_marker().display()
                ));
            }
            Ok((warnings, config.listeners))
        });
    match checked {
        Ok((warnings, listeners)) => {
            for warning in warnings {
                eprintln!("{}: warning: {warning}", path.display());
            }
            ditchddos_l7::server::raise_nofile_limit();
            let budget = ditchddos_l7::server::effective_max_connections(&listeners);
            let source = if listeners.max_connections.is_some() {
                "listeners.max_connections"
            } else {
                "derived from the open file limit and memory"
            };
            println!(
                "{}: open connections in all: {budget} ({source})",
                path.display()
            );
            println!("{}: configuration is valid", path.display());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}: {err}", path.display());
            ExitCode::FAILURE
        }
    }
}

fn run_cluster(args: &CliArgs, action: &ditchddos_l7::cli::ClusterCommand) -> ExitCode {
    use ditchddos_l7::cli::ClusterCommand;
    use ditchddos_l7::cluster::scopes::SyncState;

    let path = args.config_path();
    let layout = DirectoryLayout::with_config_path(args.base_dir(), &path);
    match action {
        ClusterCommand::Join { token } => return run_cluster_join(&layout, token.as_deref()),
        ClusterCommand::Leave { remove_domains } => {
            return run_cluster_leave(&layout, *remove_domains);
        }
        _ => {}
    }
    let file = layout.cluster_sync_file();
    let mut state = SyncState::load(&file);
    let promoted = match action {
        ClusterCommand::Status => {
            match &state.source {
                Some(source) => println!(
                    "source {source}, last push {} s ago{}",
                    ditchddos_l7::challenge::unix_now().saturating_sub(state.last_push_unix),
                    if state.promoted { ", promoted" } else { "" }
                ),
                None => println!("no edge has pushed to this node"),
            }
            for scope in state.applied.keys() {
                println!("managed: {scope}");
            }
            if let Some(held) = &state.held {
                let scopes: Vec<&str> = held.scopes.iter().map(|scope| scope.as_str()).collect();
                println!("held for review: {}", scopes.join(", "));
            }
            return ExitCode::SUCCESS;
        }
        ClusterCommand::Promote => true,
        ClusterCommand::Demote | ClusterCommand::Join { .. } | ClusterCommand::Leave { .. } => {
            false
        }
    };
    state.promoted = promoted;
    match state.save(&file) {
        Ok(()) => {
            println!(
                "{}; a running node applies it with its next push or restart",
                if promoted { "promoted" } else { "demoted" }
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}: {err}", file.display());
            ExitCode::FAILURE
        }
    }
}

fn run_cluster_join(layout: &DirectoryLayout, token: Option<&str>) -> ExitCode {
    use ditchddos_l7::cluster::join::{self, JoinToken};
    use std::io::Read as _;

    let raw = match token {
        Some(token) => token.to_owned(),
        None => {
            let mut text = String::new();
            if let Err(err) = std::io::stdin().take(1 << 20).read_to_string(&mut text) {
                eprintln!("cannot read the join token: {err}");
                return ExitCode::FAILURE;
            }
            text
        }
    };
    let outcome = (|| {
        let token = JoinToken::decode(&raw, ditchddos_l7::challenge::unix_now())?;
        let path = layout.config_file();
        let mut config = if path.exists() {
            ConfigEngine::read_file(path).map_err(|err| err.to_string())?
        } else {
            return Err(format!(
                "`{}` does not exist: install and set up this node first",
                path.display()
            ));
        };
        layout.ensure_directories().map_err(|err| err.to_string())?;
        let joined = join::apply(&mut config, layout.base_dir(), &token)?;
        ditchddos_l7::config_check::validate_config(&config)?;
        ConfigEngine::write_file(path, &config).map_err(|err| err.to_string())?;
        if config.database_config_url.is_some() {
            eprintln!(
                "This node reads its configuration from PostgreSQL: save the cluster section there \
                 too, or the next start restores the old one."
            );
        }
        Ok((joined, config.setup_completed))
    })();
    match outcome {
        Ok((joined, set_up)) => {
            match &joined.fetches_from {
                Some(url) => println!(
                    "This node now fetches from {} at {url}; it opens no port of its own.",
                    joined.source
                ),
                None => println!(
                    "This node now takes pushes from {} on {}.",
                    joined.source, joined.bind
                ),
            }
            if let Some(id) = &joined.renamed_to {
                println!(
                    "Its node id was {}'s own, so it is now `{id}`.",
                    joined.source
                );
            }
            if joined.accept_set {
                println!(
                    "It takes every scope; the panel of {} chooses what it sends.",
                    joined.source
                );
            }
            println!("Domains added on this node stay its own.");
            if !set_up {
                println!("Finish the first-run setup of this node as well.");
            }
            println!("Restart the service to apply it: sudo systemctl restart ditchddos");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("cluster join: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_cluster_leave(layout: &DirectoryLayout, remove_domains: bool) -> ExitCode {
    use ditchddos_l7::cluster::join;
    use ditchddos_l7::cluster::scopes::SyncState;

    let outcome = (|| {
        let path = layout.config_file();
        let mut config = ConfigEngine::read_file(path).map_err(|err| err.to_string())?;
        let state_file = layout.cluster_sync_file();
        let state = SyncState::load(&state_file);
        let left = join::leave(&mut config, layout.base_dir(), &state, remove_domains);
        ditchddos_l7::config_check::validate_config(&config)?;
        ConfigEngine::write_file(path, &config).map_err(|err| err.to_string())?;
        let deleted_files = left.delete_files()?;
        match std::fs::remove_file(&state_file) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("{}: {err}", state_file.display())),
        }
        let waf_only = config
            .role
            .as_ref()
            .is_some_and(|role| role.mode == ditchddos_l7::config::RoleMode::WafOnly);
        Ok((
            left,
            deleted_files,
            waf_only,
            config.database_config_url.is_some(),
        ))
    })();
    match outcome {
        Ok((left, deleted_files, waf_only, in_database)) => {
            match &left.source {
                Some(source) => println!("This node no longer takes pushes from {source}."),
                None => println!("This node no longer takes pushes."),
            }
            if !left.domains.is_empty() {
                let verb = if left.removed {
                    "Removed"
                } else {
                    "Kept as this node's own"
                };
                println!("{verb}: {}", left.domains.join(", "));
            }
            if deleted_files {
                println!("Deleted the join certificate.");
            }
            println!("ACME renews this node's certificates itself again.");
            println!(
                "Remove the node in the panel of its source as well (Administration → Clusters)."
            );
            if waf_only {
                println!(
                    "This node runs as waf-only, without a panel: set `role.mode` to `all` to manage it here."
                );
            }
            if in_database {
                eprintln!(
                    "This node reads its configuration from PostgreSQL: save the cluster section there too."
                );
            }
            println!("Restart the service to apply it: sudo systemctl restart ditchddos");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("cluster leave: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_admin(args: &CliArgs, action: &AdminCommand) -> ExitCode {
    use ditchddos_l7::panel::recovery;

    let path = args.config_path();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };
    let outcome = match action {
        AdminCommand::ResetPassword {
            password_file,
            generate,
        } => {
            let password = match (password_file, generate) {
                (_, true) => recovery::generate_password().ok_or_else(|| "no randomness".into()),
                (Some(file), false) => ditchddos_l7::layout::read_as_invoker(file)
                    .map_err(|err| format!("{}: {err}", file.display()))
                    .map(|text| text.lines().next().unwrap_or_default().to_string()),
                (None, false) => prompt_new_password(),
            };
            password.and_then(|password| {
                let username = runtime.block_on(recovery::reset_password(&path, &password))?;
                if *generate {
                    println!("New password for `{username}`: {password}");
                } else {
                    println!("Password changed for `{username}`.");
                }
                Ok(())
            })
        }
        AdminCommand::DisableTotp => {
            runtime
                .block_on(recovery::disable_totp(&path))
                .map(|was_on| {
                    if was_on {
                        println!(
                            "Two-factor sign-in is off; the recovery codes and passkeys are gone."
                        );
                    } else {
                        println!("Two-factor sign-in was already off.");
                    }
                })
        }
    };
    match outcome {
        Ok(()) => {
            println!(
                "A running node applies it with `ditchddos reload`, or at once where its \
                 configuration comes from PostgreSQL."
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}: {err}", path.display());
            ExitCode::FAILURE
        }
    }
}

/// Asks twice on a terminal, with echo off; reads one line otherwise.
fn prompt_new_password() -> Result<String, String> {
    use std::io::{BufRead, IsTerminal, Write};
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        let mut line = String::new();
        stdin
            .lock()
            .read_line(&mut line)
            .map_err(|err| err.to_string())?;
        return Ok(line.trim_end_matches(['\r', '\n']).to_string());
    }
    let ask = |prompt: &str| -> Result<String, String> {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        let _echo = ditchddos_l7::setup::console::EchoOff::new();
        let mut line = String::new();
        stdin
            .lock()
            .read_line(&mut line)
            .map_err(|err| err.to_string())?;
        eprintln!();
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    };
    let first = ask("New panel password: ")?;
    if ask("Repeat it: ")? != first {
        return Err("the passwords differ".to_string());
    }
    Ok(first)
}

#[cfg(unix)]
fn run_cert_renew(args: &CliArgs, domain: &str) -> ExitCode {
    use ditchddos_l7::control::{ControlReply, ControlRequest, send};

    let layout = DirectoryLayout::with_config_path(args.base_dir(), args.config_path());
    let request = ControlRequest::RenewCertificate {
        domain: domain.to_owned(),
    };
    let sent = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| err.to_string())
        .and_then(|runtime| {
            runtime
                .block_on(send(&layout.control_socket(), &request))
                .map_err(|err| err.to_string())
        });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let days_from_now = |at: u64| (at.saturating_sub(now) + 43_200) / 86_400;

    match sent {
        Ok(ControlReply::Renewed { status }) => {
            let expires = status.expires_at.map_or_else(
                || "with no expiry read".to_string(),
                |at| {
                    format!(
                        "expiring in {} days",
                        days_from_now(u64::try_from(at).unwrap_or(0))
                    )
                },
            );
            let next = status.next_attempt.map_or_else(
                || "auto-renew is off".to_string(),
                |at| format!("next renewal in {} days", days_from_now(at)),
            );
            println!("{}: new certificate {expires}; {next}", status.domain);
            ExitCode::SUCCESS
        }
        Ok(ControlReply::Failed { error }) => {
            eprintln!("{domain}: renewal failed: {error}");
            ExitCode::FAILURE
        }
        Ok(_) => {
            eprintln!("{domain}: the node answered a different request");
            ExitCode::FAILURE
        }
        Err(err) => {
            eprintln!("{domain}: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
fn run_under_attack(
    args: &CliArgs,
    action: UnderAttackAction,
    domain: Option<&str>,
    for_secs: Option<u64>,
) -> ExitCode {
    use ditchddos_l7::control::{ControlReply, ControlRequest, send};
    use ditchddos_l7::under_attack::{AutoHold, Source, Switch};

    let switch = match action {
        UnderAttackAction::On => Some(Switch::On),
        UnderAttackAction::Off => Some(Switch::Off),
        UnderAttackAction::Auto => Some(Switch::Auto),
        UnderAttackAction::Status => None,
    };
    let layout = DirectoryLayout::with_config_path(args.base_dir(), args.config_path());
    let request = ControlRequest::UnderAttack {
        domain: domain.map(str::to_owned),
        switch,
        for_secs,
    };
    let sent = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| err.to_string())
        .and_then(|runtime| {
            runtime
                .block_on(send(&layout.control_socket(), &request))
                .map_err(|err| err.to_string())
        });
    let domains = match sent {
        Ok(ControlReply::UnderAttack { domains }) => domains,
        Ok(ControlReply::Failed { error }) => {
            eprintln!("under-attack: {error}");
            return ExitCode::FAILURE;
        }
        Ok(_) => {
            eprintln!("under-attack: the node answered a different request");
            return ExitCode::FAILURE;
        }
        Err(err) => {
            eprintln!("under-attack: {err}");
            return ExitCode::FAILURE;
        }
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    for status in domains {
        let line = match (&status.active, status.auto_suppressed) {
            (Some(active), _) => {
                let source = match active.source {
                    Source::Manual => "manual",
                    Source::Auto => "auto",
                };
                let until = active.until.map_or_else(
                    || "until turned off".to_string(),
                    |until| format!("for {} more min", until.saturating_sub(now).div_ceil(60)),
                );
                let trigger = active
                    .incident
                    .as_ref()
                    .map_or_else(String::new, |incident| format!(", incident {incident}"));
                format!("on ({source}{trigger}), {until}")
            }
            (None, Some(AutoHold { until: Some(until) })) => format!(
                "off, automatic activation held back for {} more min",
                until.saturating_sub(now).div_ceil(60)
            ),
            (None, Some(AutoHold { until: None })) => "off until changed".to_string(),
            (None, None) if status.auto => "off, automatic".to_string(),
            (None, None) => "off".to_string(),
        };
        println!("{}: {line}", status.domain);
    }
    ExitCode::SUCCESS
}

#[cfg(unix)]
fn run_feeds_update(args: &CliArgs, name: Option<&str>) -> ExitCode {
    use ditchddos_l7::control::{ControlReply, ControlRequest, send};
    use ditchddos_l7::feeds::Outcome;

    let layout = DirectoryLayout::with_config_path(args.base_dir(), args.config_path());
    let request = ControlRequest::UpdateFeeds {
        name: name.map(str::to_owned),
    };
    let sent = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| err.to_string())
        .and_then(|runtime| {
            runtime
                .block_on(send(&layout.control_socket(), &request))
                .map_err(|err| err.to_string())
        });
    let runs = match sent {
        Ok(ControlReply::FeedsUpdated { runs }) => runs,
        Ok(ControlReply::Failed { error }) => {
            eprintln!("feeds: {error}");
            return ExitCode::FAILURE;
        }
        Ok(_) => {
            eprintln!("feeds: the node answered a different request");
            return ExitCode::FAILURE;
        }
        Err(err) => {
            eprintln!("feeds: {err}");
            return ExitCode::FAILURE;
        }
    };
    if runs.is_empty() {
        println!("No feeds are configured.");
    }
    let mut failed = false;
    for run in runs {
        match (run.record, run.error) {
            (Some(record), error) => {
                let outcome = match record.outcome {
                    Outcome::Updated => "updated",
                    Outcome::Unchanged => "unchanged",
                    Outcome::NotModified => "not modified",
                    Outcome::Held => "held for review",
                    Outcome::Rejected => "rejected",
                    Outcome::Failed => "failed",
                };
                failed |= matches!(record.outcome, Outcome::Rejected | Outcome::Failed);
                let note = error.map(|error| format!("; {error}")).unwrap_or_default();
                println!(
                    "{}: {outcome}, {} entries (was {}){note}",
                    run.feed, record.entries_after, record.entries_before
                );
            }
            (None, error) => {
                failed = true;
                eprintln!("{}: {}", run.feed, error.unwrap_or_default());
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(not(unix))]
fn run_under_attack(
    _args: &CliArgs,
    _action: UnderAttackAction,
    _domain: Option<&str>,
    _for_secs: Option<u64>,
) -> ExitCode {
    eprintln!("under-attack: the control socket needs a Unix system");
    ExitCode::FAILURE
}

#[cfg(not(unix))]
fn run_feeds_update(_args: &CliArgs, _name: Option<&str>) -> ExitCode {
    eprintln!("feeds: the control socket needs a Unix system");
    ExitCode::FAILURE
}

#[cfg(not(unix))]
fn run_cert_renew(_args: &CliArgs, domain: &str) -> ExitCode {
    eprintln!("{domain}: the control socket needs a Unix system");
    ExitCode::FAILURE
}

async fn run(mut args: CliArgs) -> Result<()> {
    ditchddos_l7::server::raise_nofile_limit();
    let _watchdog = ditchddos_l7::supervise::spawn_watchdog();
    ditchddos_l7::supervise::spawn_memory_trim();
    let config_path = args.config_path();
    #[cfg(unix)]
    let hangups = listen_for_hangups();
    // Nothing binds or touches XDP before the setup has finished.
    if ditchddos_l7::setup::needs_setup(&config_path).map_err(anyhow::Error::msg)? {
        // The setup waits on a person, which no start timeout should cut short.
        ditchddos_l7::supervise::ready("waiting for the first-run setup");
        ditchddos_l7::setup::first_run(&args, args.setup_bind)
            .await
            .map_err(anyhow::Error::msg)
            .context("the first-run setup did not finish")?;
        info!("Setup finished; starting");
    }
    if let Ok(config) = ConfigEngine::read_file(&config_path) {
        args.adopt_role(config.role);
    }
    let runtime = RuntimeContext::bootstrap(&args)
        .await
        .context("failed to bootstrap DitchDDoS runtime")?;
    let emergency = ditchddos_l7::emergency::watch(runtime.layout.emergency_marker()).await;

    let cfg = runtime.config_engine.load();
    info!(
        node_id = %cfg.node_id,
        mode = ?runtime.mode,
        xdp_active = runtime.xdp_active,
        domains_configured = cfg.domains.len(),
        "DitchDDoS initialized and ready"
    );
    drop(cfg);

    let manager = runtime
        .mode
        .runs_panel()
        .then(|| ClusterManager::new(runtime.config_engine.clone(), runtime.layout.clone()));
    let cluster_sync = manager.as_ref().map(ClusterManager::spawn);
    let ban_relay = manager.as_ref().map(|manager| {
        let local = (runtime.defense.clone(), runtime.bans.clone());
        manager.spawn_ban_relay(runtime.mode.runs_waf().then_some(local))
    });
    if let Some(manager) = &manager {
        runtime.feeds.attach_cluster(manager.clone());
    }
    let feeds = runtime.feeds.spawn();
    let export = ditchddos_l7::export::ExportService::start(
        runtime.config_engine.clone(),
        runtime.layout.clone(),
    );

    let late_refresh: LateRefresh = Arc::default();
    #[cfg(unix)]
    let reload = reloader(&runtime, manager.clone(), Arc::clone(&late_refresh));
    #[cfg(unix)]
    if let Some(hangups) = hangups {
        spawn_reload_on_sighup(hangups, Arc::clone(&reload));
    }
    spawn_database_follower(&runtime, manager.clone(), Arc::clone(&late_refresh));

    if runtime.mode.runs_waf() {
        let server = L7Server::from_runtime(&runtime)
            .context("failed to initialize TLS certificates and L7 listener builder")?
            .bind_and_spawn()
            .await
            .context("failed to bind DitchDDoS L7 HTTP/HTTPS/HTTP3 listeners")?;

        let _ = late_refresh.set(NodeRefresh {
            layout: runtime.layout.clone(),
            certs: Arc::clone(server.cert_registry()),
            acme: server.acme_manager().cloned(),
            error_pages: runtime.error_pages.clone(),
        });

        let defense = runtime.defense.spawn(ditchddos_l7::defense::Sources {
            detector: server.detector().clone(),
            under_attack: runtime.under_attack.clone(),
            bans: runtime.bans.clone(),
        });
        let captures = ditchddos_l7::xdp::capture::Captures::new(
            match &runtime.bans {
                BanBackend::Xdp(maps) => Some(Arc::clone(maps)),
                BanBackend::Memory(_) => None,
            },
            &runtime.layout,
            Some(runtime.config_engine.clone()),
        );
        let capture_trigger = captures.spawn_incident_trigger(server.detector().clone());
        let jwks_task = ditchddos_l7::apiguard::spawn_jwks_refresh(runtime.config_engine.clone());
        let crs_task = ditchddos_l7::waf::crs::spawn_feed(
            runtime.config_engine.clone(),
            runtime.layout.state_dir().to_path_buf(),
        );
        let signature_task = ditchddos_l7::waf::signatures::spawn(
            runtime.config_engine.clone(),
            server.detector().clone(),
        );
        let l3_signature_task = match &runtime.bans {
            BanBackend::Xdp(maps) => ditchddos_l7::xdp::l3_signatures::spawn_signature_miner(
                maps,
                runtime.config_engine.clone(),
                server.detector().clone(),
            ),
            BanBackend::Memory(_) => None,
        };
        let ban_log_task = ditchddos_l7::waf::spawn_ban_log_flush();
        let takes_pushes = runtime.mode == OperatingMode::WafOnly
            || runtime.config_engine.load().cluster.accept.is_some();
        let worker_api = if takes_pushes {
            WorkerApi::start(WorkerApiContext::from_runtime(&runtime, &server))
                .await
                .context("failed to start the cluster API")?
        } else {
            None
        };
        #[cfg(unix)]
        let control = start_control(
            &runtime,
            server.acme_manager().cloned(),
            manager.clone(),
            reload,
        )
        .await;
        let metrics = start_metrics(
            &runtime,
            Some(runtime.bans.clone()),
            Some(Arc::clone(server.cert_registry())),
            manager.clone(),
        )
        .await?;
        let panel = match &manager {
            Some(manager) => {
                let local = LocalNode {
                    xdp: Arc::new(runtime.bans.clone()),
                    maps: match &runtime.bans {
                        BanBackend::Xdp(maps) => Some(Arc::clone(maps)),
                        BanBackend::Memory(_) => None,
                    },
                    cache: server.response_cache().clone(),
                    refresh: NodeRefresh {
                        layout: runtime.layout.clone(),
                        certs: Arc::clone(server.cert_registry()),
                        acme: server.acme_manager().cloned(),
                        error_pages: runtime.error_pages.clone(),
                    },
                    xdp_active: runtime.xdp_active,
                    watch: ditchddos_l7::notify::NodeWatch {
                        detector: server.detector().clone(),
                        telemetry: server.telemetry().clone(),
                        bans: Some(runtime.bans.clone()),
                        upstreams: server.upstream_health().clone(),
                        feeds: Some(runtime.feeds.clone()),
                        under_attack: runtime.under_attack.clone(),
                        defense: Some(runtime.defense.clone()),
                    },
                };
                let certificates = PanelCertificates {
                    registry: Arc::clone(&runtime.panel_certs),
                    acme: server.acme_manager().cloned(),
                };
                Some(start_panel(&runtime, manager.clone(), Some(local), certificates).await?)
            }
            None => None,
        };

        ditchddos_l7::supervise::ready("serving");
        wait_for_shutdown_signal().await;
        info!("Shutdown signal received; draining DitchDDoS L7 listeners");
        if let Some(trigger) = capture_trigger {
            trigger.abort();
        }
        captures.stop_for_shutdown();
        signature_task.abort();
        if let Some(task) = l3_signature_task {
            task.abort();
        }
        ban_log_task.abort();
        ditchddos_l7::waf::flush_ban_log();
        jwks_task.abort();
        crs_task.abort();
        if let Some(panel) = panel {
            panel.shutdown().await;
        }
        if let Some(worker_api) = worker_api {
            worker_api.shutdown().await;
        }
        #[cfg(unix)]
        if let Some(control) = control {
            control.shutdown().await;
        }
        // Last of the filters: its routes should outlive the listeners, not the process.
        if runtime.defense.leave() {
            // Until routers have moved the traffic, the listeners stay.
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        server.shutdown().await;
        defense.shutdown().await;
        runtime.save_ban_snapshot().await;
        if let Some(metrics) = metrics {
            metrics.shutdown().await;
        }
    } else {
        info!("Running in --panel-only mode; L7 WAF/Proxy listeners disabled");
        let metrics = start_metrics(&runtime, None, None, manager.clone()).await?;
        let (acme, acme_stop, acme_task) = panel_only_acme(&runtime);
        #[cfg(unix)]
        let control =
            start_control(&runtime, Some(Arc::clone(&acme)), manager.clone(), reload).await;
        let certificates = PanelCertificates {
            registry: Arc::clone(&runtime.panel_certs),
            acme: Some(acme),
        };
        let panel = match &manager {
            Some(manager) => {
                Some(start_panel(&runtime, manager.clone(), None, certificates).await?)
            }
            None => None,
        };
        ditchddos_l7::supervise::ready("serving the panel");
        wait_for_shutdown_signal().await;
        if let Some(panel) = panel {
            panel.shutdown().await;
        }
        let _ = acme_stop.send(true);
        let _ = acme_task.await;
        #[cfg(unix)]
        if let Some(control) = control {
            control.shutdown().await;
        }
        if let Some(metrics) = metrics {
            metrics.shutdown().await;
        }
    }

    if let Some(relay) = ban_relay {
        relay.abort();
    }
    feeds.shutdown().await;
    export.shutdown().await;
    if let Some(cluster_sync) = cluster_sync {
        cluster_sync.shutdown().await;
    }
    emergency.abort();

    match ditchddos_l7::supervise::failed_task() {
        Some(task) => Err(anyhow::anyhow!("the {task} task panicked")),
        None => Ok(()),
    }
}

#[cfg(unix)]
async fn start_control(
    runtime: &RuntimeContext,
    acme: Option<Arc<AcmeManager>>,
    manager: Option<ClusterManager>,
    reload: ditchddos_l7::control::Reload,
) -> Option<ditchddos_l7::control::ControlServer> {
    let targets = ditchddos_l7::control::ControlTargets {
        acme,
        feeds: Some(runtime.feeds.clone()),
        under_attack: Some(ditchddos_l7::control::ControlUnderAttack {
            state: runtime.under_attack.clone(),
            engine: runtime.config_engine.clone(),
            manager: manager.clone(),
        }),
        bans: Some(ditchddos_l7::control::ControlBans {
            store: runtime.manual_bans.clone(),
            engine: runtime.config_engine.clone(),
            backend: runtime.mode.runs_waf().then(|| runtime.bans.clone()),
            manager,
            shared: Some(runtime.defense.shared_bans().clone()),
        }),
        reload: Some(reload),
        defense: runtime.mode.runs_waf().then(|| runtime.defense.clone()),
    };
    match ditchddos_l7::control::ControlServer::start_with(runtime.layout.control_socket(), targets)
        .await
    {
        Ok(control) => Some(control),
        Err(err) => {
            error!(%err, "Running without the control socket; commands such as `ditchddos status` and `ditchddos ban` cannot reach this node");
            None
        }
    }
}

/// A node keeps filtering without its metrics, so a port already taken is logged, not fatal.
async fn start_metrics(
    runtime: &RuntimeContext,
    bans: Option<BanBackend>,
    certs: Option<Arc<CertRegistry>>,
    cluster: Option<ClusterManager>,
) -> Result<Option<MetricsServer>> {
    let sources = MetricsSources {
        engine: runtime.config_engine.clone(),
        base_dir: runtime.layout.base_dir().to_path_buf(),
        bans,
        certs,
        cluster,
        under_attack: Some(runtime.under_attack.clone()),
        defense: runtime.mode.runs_waf().then(|| runtime.defense.clone()),
    };
    match MetricsServer::start(sources).await {
        Err(err @ MetricsError::Bind { .. }) => {
            error!(%err, "Running without the metrics endpoint");
            Ok(None)
        }
        started => started.context("failed to start the metrics endpoint"),
    }
}

/// Orders only the panel's certificate. Nothing listens on port 80 in this mode, so the manager
/// binds `listeners.http_bind` for the length of each order.
fn panel_only_acme(
    runtime: &RuntimeContext,
) -> (
    Arc<AcmeManager>,
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    let mut builder = AcmeManager::builder(
        runtime.config_engine.clone(),
        runtime.layout.clone(),
        Arc::default(),
        Arc::new(AcmeChallengeStore::new()),
    )
    .panel_certificates(Arc::clone(&runtime.panel_certs))
    .panel_only();
    match runtime.config_engine.load().listeners.http_bind.parse() {
        Ok(addr) => builder = builder.standalone_http01(addr),
        Err(err) => {
            error!(%err, "`listeners.http_bind` is invalid; ACME orders for the panel will fail")
        }
    }
    let acme = Arc::new(builder.build());
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let task = ditchddos_l7::supervise::spawn_critical(
        "ACME renewal",
        Arc::clone(&acme).run_renewal_worker(stopped),
    );
    (acme, stop, task)
}

async fn start_panel(
    runtime: &RuntimeContext,
    manager: ClusterManager,
    local: Option<LocalNode>,
    certificates: PanelCertificates,
) -> Result<PanelServer> {
    PanelServer::start(PanelContext {
        engine: runtime.config_engine.clone(),
        layout: runtime.layout.clone(),
        ip_sets: runtime.ip_sets.clone(),
        manager,
        mode: runtime.mode,
        local,
        manual_bans: runtime.manual_bans.clone(),
        threats: runtime.threats.clone(),
        certificates,
        feeds: Some(runtime.feeds.clone()),
        under_attack: runtime.under_attack.clone(),
    })
    .await
    .context("failed to start the management panel")
}

/// Rereads `config.json` in every mode, besides the `.cidr` files and error pages, and returns what
/// was refused. A file that fails the checks this node runs at startup leaves the active
/// configuration in place.
#[cfg(unix)]
fn reloader(
    runtime: &RuntimeContext,
    manager: Option<ClusterManager>,
    late_refresh: LateRefresh,
) -> ditchddos_l7::control::Reload {
    let ip_sets = runtime.ip_sets.clone();
    let manual_bans = runtime.manual_bans.clone();
    let error_pages = runtime.error_pages.clone();
    let config_engine = runtime.config_engine.clone();
    let (layout, mode) = (runtime.layout.clone(), runtime.mode);
    let check: Arc<ConfigCheck> = Arc::new(move |config| check_config(config, &layout, mode));
    Arc::new(move || {
        let (ip_sets, manual_bans) = (ip_sets.clone(), manual_bans.clone());
        let (error_pages, config_engine) = (error_pages.clone(), config_engine.clone());
        let (check, manager) = (Arc::clone(&check), manager.clone());
        let late_refresh = Arc::clone(&late_refresh);
        Box::pin(async move {
            let mut errors = Vec::new();
            match config_engine.reload(&check).await {
                Ok(applied) => {
                    info!("Reloaded the configuration");
                    if let Some(refresh) = late_refresh.get() {
                        refresh.refresh(applied).await;
                    }
                }
                Err(err) => {
                    error!(%err, "Configuration reload failed; keeping the active configuration");
                    errors.push(format!("configuration: {err}"));
                }
            }

            match ip_sets.reload().await {
                Ok(report) => info!(?report, "Reloaded IP sets"),
                Err(err) => {
                    error!(%err, "IP set reload failed; keeping the active sets");
                    errors.push(format!("IP sets: {err}"));
                }
            }

            let manual = manual_bans.clone();
            match tokio::task::spawn_blocking(move || manual.reload()).await {
                Ok(Ok(())) => info!("Reloaded the manual bans"),
                Ok(Err(err)) => {
                    error!(%err, "Manual ban reload failed; keeping the active list");
                    errors.push(format!("manual bans: {err}"));
                }
                Err(err) => error!(%err, "The manual ban reload task failed"),
            }

            let report = error_pages.reload(config_engine.snapshot()).await;
            info!(?report, "Reloaded custom error pages");

            if let Some(manager) = &manager {
                manager.request_sync();
            }
            errors
        })
    })
}

/// Called before systemd learns that the node is up, because a `systemctl reload` would otherwise
/// terminate it. A reload asked for during the start waits until the node can do it.
#[cfg(unix)]
fn listen_for_hangups() -> Option<tokio::signal::unix::Signal> {
    use tokio::signal::unix::{SignalKind, signal};

    signal(SignalKind::hangup())
        .inspect_err(|err| {
            error!(%err, "Failed to install SIGHUP handler; reloading by signal is unavailable");
        })
        .ok()
}

#[cfg(unix)]
fn spawn_reload_on_sighup(
    mut sighup: tokio::signal::unix::Signal,
    reload: ditchddos_l7::control::Reload,
) {
    tokio::spawn(async move {
        while sighup.recv().await.is_some() {
            reload().await;
        }
    });
}

/// A changed `ditch_configs` row passes the same checks as a cluster push.
fn spawn_database_follower(
    runtime: &RuntimeContext,
    manager: Option<ClusterManager>,
    late_refresh: LateRefresh,
) {
    let check: Arc<ConfigCheck> = Arc::new(validate_config);
    spawn_database_watch(runtime.config_engine.clone(), check, move |applied| {
        let late_refresh = Arc::clone(&late_refresh);
        let manager = manager.clone();
        async move {
            if let Some(refresh) = late_refresh.get() {
                refresh.refresh(applied).await;
            }
            if let Some(manager) = &manager {
                manager.request_sync();
            }
        }
    });
}

/// Waits for SIGTERM or Ctrl-C, or for a critical task to fail.
async fn wait_for_shutdown_signal() {
    tokio::select! {
        () = shutdown_signal() => {}
        task = ditchddos_l7::supervise::failed() => {
            tracing::error!(task, "Shutting down after a critical task failed");
        }
    }
    ditchddos_l7::supervise::stopping();
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
