//! The everyday commands: `status`, `doctor`, `menu`, `domain`, `ban`, `panel` and `reload`. They
//! print for a person, so each problem names the command or page that fixes it.

use crate::cli::{CliArgs, Command, DomainCommand, HaCommand, OperatingMode};
use crate::cluster::scopes::SyncState;
use crate::config::{
    ConfigEngine, DitchConfig, DomainConfig, DomainMode, PanelTlsConfig, TelemetryMode,
    TlsCertConfig, normalize_domain,
};
use crate::control::{ControlReply, ControlRequest, send};
use crate::layout::{DirectoryLayout, without_controls};
use crate::setup::detect::{self, Detected};
use crate::setup::{DomainAnswers, TOKEN_FILE};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use std::io::{BufRead, IsTerminal, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

const DIAL_TIMEOUT: Duration = Duration::from_secs(2);
const CERTIFICATE_WARNING_DAYS: i64 = 14;
const SERVICE: &str = "ditchddos";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Good,
    Warn,
    Bad,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Check {
    level: Level,
    text: String,
    fix: Option<String>,
}

impl Check {
    fn good(text: impl Into<String>) -> Self {
        Self {
            level: Level::Good,
            text: text.into(),
            fix: None,
        }
    }

    fn warn(text: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            level: Level::Warn,
            text: text.into(),
            fix: Some(fix.into()),
        }
    }

    fn bad(text: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            level: Level::Bad,
            ..Self::warn(text, fix)
        }
    }

    fn print(&self) {
        let (mark, color) = match self.level {
            Level::Good => (" ok ", "32"),
            Level::Warn => ("note", "33"),
            Level::Bad => ("FAIL", "31"),
        };
        println!(
            "  [{}] {}",
            paint(mark, color),
            without_controls(&self.text)
        );
        if let Some(fix) = &self.fix {
            println!("         {}", without_controls(fix));
        }
    }
}

fn paint(text: &str, color: &str) -> String {
    if std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() {
        format!("\x1b[{color}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// Runs one of the commands above; any other is refused.
pub fn run(args: &CliArgs) -> ExitCode {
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
    let outcome = runtime.block_on(async {
        match &args.command {
            Some(Command::Status) => status(args).await,
            Some(Command::Doctor) => doctor(args).await,
            Some(Command::Panel) => panel(args),
            Some(Command::Reload) => reload(args).await,
            Some(Command::Menu) => menu(args),
            Some(Command::Domain { action }) => domain(args, action).await,
            Some(Command::Ban {
                address,
                for_secs,
                note,
                force,
            }) => {
                let request = ControlRequest::Ban {
                    target: address.clone(),
                    for_secs: *for_secs,
                    note: note.clone(),
                    force: *force,
                };
                ban(args, &request).await
            }
            Some(Command::Unban { address }) => unban(args, address).await,
            Some(Command::Bans { limit }) => bans(args, *limit).await,
            Some(Command::Ha { action }) => ha(args, *action).await,
            _ => Err("not an everyday command".to_string()),
        }
    });
    outcome.unwrap_or_else(|err| {
        eprintln!("{err}");
        ExitCode::FAILURE
    })
}

/// Refuses to start the node by hand as root on the directory of the service's account, and only
/// warns where no person is there to choose otherwise, such as in a unit of the operator's own.
#[must_use]
pub fn refuses_root(args: &CliArgs) -> bool {
    let Some(owner) = crate::layout::service_owner(args.base_dir()) else {
        return false;
    };
    let base = args.base_dir().display();
    if !std::io::stdin().is_terminal() {
        tracing::warn!(
            %owner, %base,
            "Running as root on a directory of another account; run the node as that account"
        );
        return false;
    }
    eprintln!(
        "{base} belongs to {owner}, so the node does not run on it as root.\n\n  \
         sudo systemctl start {SERVICE}    start the service\n  \
         sudo journalctl -u {SERVICE}      why it does not start\n  \
         sudo ditchddos doctor             look for what is wrong"
    );
    true
}

/// Someone who types `ditchddos` on a server where the service already runs wants an overview, not
/// a second node that fails to bind its ports.
#[must_use]
pub fn already_running(args: &CliArgs) -> bool {
    if !std::io::stdin().is_terminal()
        || std::os::unix::net::UnixStream::connect(layout(args).control_socket()).is_err()
    {
        return false;
    }
    eprintln!(
        "DitchDDoS is already running here.\n\n  \
         ditchddos status    is everything all right?\n  \
         ditchddos menu      pick what to do from a list\n  \
         ditchddos --help    every command"
    );
    true
}

fn layout(args: &CliArgs) -> DirectoryLayout {
    DirectoryLayout::with_config_path(args.base_dir(), args.config_path())
}

fn read_config(args: &CliArgs) -> Result<DitchConfig, String> {
    let path = args.config_path();
    if let Err(err) = std::fs::metadata(&path) {
        return Err(match err.kind() {
            std::io::ErrorKind::PermissionDenied => needs_root(&path),
            _ => not_set_up(args),
        });
    }
    if matches!(std::fs::File::open(&path), Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied)
    {
        return Err(needs_root(&path));
    }
    let config = ConfigEngine::read_file(&path)
        .map_err(|err| format!("{err}\nCheck it with: ditchddos check-config"))?;
    if config.setup_completed {
        Ok(config)
    } else {
        Err(not_set_up(args))
    }
}

fn needs_root(path: &Path) -> String {
    format!(
        "Only root may read {}. Run the command again with sudo.",
        path.display()
    )
}

fn not_set_up(args: &CliArgs) -> String {
    format!(
        "DitchDDoS is not set up in {base} yet.\n  \
         In the browser: open http(s)://THIS-SERVER:{port}/ and paste the token from {base}/{TOKEN_FILE}\n  \
         In this console: sudo ditchddos setup",
        base = args.base_dir().display(),
        port = args.setup_bind.port(),
    )
}

async fn ask_node(args: &CliArgs, request: &ControlRequest) -> Result<ControlReply, String> {
    let socket = layout(args).control_socket();
    match send(&socket, request).await {
        Ok(ControlReply::Failed { error }) => Err(error),
        Ok(reply) => Ok(reply),
        Err(crate::control::ControlError::Connect { source, .. }) => {
            Err(if source.kind() == std::io::ErrorKind::PermissionDenied {
                needs_root(&socket)
            } else {
                format!("DitchDDoS is not running. Start it: sudo systemctl start {SERVICE}")
            })
        }
        Err(err) => Err(err.to_string()),
    }
}

fn mode(args: &CliArgs, config: &DitchConfig) -> OperatingMode {
    let mut args = args.clone();
    args.adopt_role(config.role);
    args.operating_mode()
}

/// The address to type into a browser. A bind to every address becomes this server's own.
fn panel_url(config: &DitchConfig, addresses: &[IpAddr]) -> String {
    let bind = config.listeners.panel_bind.parse::<SocketAddr>().ok();
    let host = match (&config.panel.host, &config.panel.tls) {
        (Some(host), _) if !host.is_empty() => host.clone(),
        (_, Some(PanelTlsConfig::Acme { domain })) => domain.clone(),
        _ => match bind.map(|bind| bind.ip()) {
            Some(ip) if !ip.is_unspecified() => ip.to_string(),
            _ => addresses
                .iter()
                .find(|ip| ip.is_ipv4())
                .or_else(|| addresses.first())
                .map_or_else(|| "localhost".to_string(), IpAddr::to_string),
        },
    };
    let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host
    };
    let scheme = if config.panel.tls.is_some() {
        "https"
    } else {
        "http"
    };
    let host = without_controls(&host);
    format!("{scheme}://{host}:{}/", bind.map_or(8998, |b| b.port()))
}

fn target_of(domain: &DomainConfig) -> String {
    match &domain.mode {
        DomainMode::Static { root_dir } => root_dir.display().to_string(),
        DomainMode::Proxy(proxy) => {
            let backends = backend_urls(domain);
            match backends.len() {
                0 => proxy.backend_url.clone(),
                1 => backends[0].clone(),
                more => format!("{} and {} more", backends[0], more - 1),
            }
        }
    }
}

fn backend_urls(domain: &DomainConfig) -> Vec<String> {
    let DomainMode::Proxy(proxy) = &domain.mode else {
        return Vec::new();
    };
    let mut urls: Vec<String> = Vec::new();
    for url in
        std::iter::once(&proxy.backend_url).chain(proxy.backends.iter().map(|backend| &backend.url))
    {
        if !url.is_empty() && !urls.contains(url) {
            urls.push(url.clone());
        }
    }
    urls
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Certificate {
    Off,
    Missing,
    DaysLeft(i64),
}

fn certificate(domain: &DomainConfig, layout: &DirectoryLayout) -> Certificate {
    let path = match &domain.tls {
        TlsCertConfig::NoCertificate => return Certificate::Off,
        TlsCertConfig::Acme { .. } => {
            crate::tls::acme_cert_paths(&domain.domain, layout.certs_acme_dir())
                .ok()
                .map(|(cert, _)| cert)
        }
        TlsCertConfig::Custom { cert_path, .. } => Some(layout.certs_custom_dir().join(cert_path)),
    };
    let expires = path
        .and_then(|path| crate::tls::cert::read_pem_file(&path).ok())
        .and_then(|pem| {
            CertificateDer::pem_slice_iter(&pem)
                .next()
                .and_then(Result::ok)
        })
        .and_then(|leaf| crate::tls::parse_leaf_validity_unix_secs(&leaf, &domain.domain).ok())
        .map(|(_, not_after)| not_after);
    let now = i64::try_from(crate::challenge::unix_now()).unwrap_or(i64::MAX);
    expires.map_or(Certificate::Missing, |at| {
        Certificate::DaysLeft((at - now).div_euclid(86_400))
    })
}

/// `host:port` of a backend URL, or `None` for one that names no host.
fn dial_address(url: &str) -> Option<String> {
    let uri: http::Uri = url.parse().ok()?;
    let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
        Some("https") => 443,
        _ => 80,
    });
    Some(format!("{}:{port}", uri.host()?))
}

async fn answers(address: &str) -> bool {
    matches!(
        tokio::time::timeout(DIAL_TIMEOUT, tokio::net::TcpStream::connect(address)).await,
        Ok(Ok(_))
    )
}

async fn backend_checks(config: &DitchConfig) -> Vec<Check> {
    let mut dials = Vec::new();
    for domain in &config.domains {
        for url in backend_urls(domain) {
            let name = domain.domain.clone();
            dials.push(tokio::spawn(async move {
                let Some(address) = dial_address(&url) else {
                    return Check::bad(
                        format!("{name}: `{url}` is not an address"),
                        "Correct it in the panel under the domain's Origin page.",
                    );
                };
                if answers(&address).await {
                    Check::good(format!("{name}: the site at {url} answers"))
                } else {
                    Check::bad(
                        format!("{name}: nothing answers at {url}, so visitors see an error page"),
                        "Start that server, or correct its address in the panel under Origin.",
                    )
                }
            }));
        }
    }
    let mut checks = Vec::new();
    for dial in dials {
        checks.extend(dial.await.ok());
    }
    checks
}

fn certificate_checks(config: &DitchConfig, layout: &DirectoryLayout) -> Vec<Check> {
    config
        .domains
        .iter()
        .filter_map(|domain| {
            let name = &domain.domain;
            Some(match certificate(domain, layout) {
                Certificate::Off => return None,
                Certificate::Missing => Check::warn(
                    format!("{name}: no certificate yet, so https does not work"),
                    "Let's Encrypt issues it once the name's DNS points at this server and port 80 \
                     is reachable. You can also upload one in the panel.",
                ),
                Certificate::DaysLeft(days) if days < 0 => Check::bad(
                    format!("{name}: the certificate has expired"),
                    format!("Renew it: ditchddos cert renew {name}"),
                ),
                Certificate::DaysLeft(days) if days < CERTIFICATE_WARNING_DAYS => Check::warn(
                    format!("{name}: the certificate expires in {days} days"),
                    format!("Renew it: ditchddos cert renew {name}"),
                ),
                Certificate::DaysLeft(days) => {
                    Check::good(format!("{name}: the certificate is valid for {days} days"))
                }
            })
        })
        .collect()
}

fn filter_check(args: &CliArgs, config: &DitchConfig, found: &Detected) -> Option<Check> {
    let mut args = args.clone();
    args.adopt_role(config.role);
    if !args.requires_xdp() {
        return args.operating_mode().runs_waf().then(|| {
            Check::good("Network filter: switched off in the settings; websites stay protected")
        });
    }
    if !found.xdp_interfaces.is_empty() {
        return Some(Check::good(format!(
            "Network filter: on ({})",
            found.xdp_interfaces.join(", ")
        )));
    }
    let command = found
        .attach_command
        .clone()
        .unwrap_or_else(|| detect::attach_command(&config.xdp.bpf_pin_dir, "NETWORK-CARD"));
    Some(Check::warn(
        "Network filter: off, so floods of packets reach this server",
        format!("Turn it on: sudo {command}"),
    ))
}

fn paused_checks(config: &DitchConfig) -> Vec<Check> {
    config
        .domains
        .iter()
        .filter(|domain| domain.waf.paused)
        .map(|domain| {
            Check::warn(
                format!("{}: protection is paused", domain.domain),
                "Resume it in the panel, on the domain's overview.",
            )
        })
        .collect()
}

fn emergency_check(layout: &DirectoryLayout) -> Option<Check> {
    layout.emergency_marker().exists().then(|| {
        Check::bad(
            "The emergency switch is on: nothing is filtered at all",
            "Turn protection back on: sudo ditchddos-on",
        )
    })
}

/// What the node itself answers: whether it runs, and which domains are under attack.
async fn node_checks(args: &CliArgs) -> (bool, Vec<String>, Vec<Check>) {
    let request = ControlRequest::UnderAttack {
        domain: None,
        switch: None,
        for_secs: None,
    };
    match ask_node(args, &request).await {
        Ok(ControlReply::UnderAttack { domains }) => (
            true,
            domains
                .into_iter()
                .filter(|status| status.active.is_some())
                .map(|status| status.domain)
                .collect(),
            vec![Check::good("DitchDDoS is running")],
        ),
        // An answer of another kind still means that it runs.
        Ok(_) => (true, Vec::new(), vec![Check::good("DitchDDoS is running")]),
        Err(err) => (
            false,
            Vec::new(),
            vec![Check::bad(
                err,
                format!("What it last said: sudo journalctl -u {SERVICE} -n 50"),
            )],
        ),
    }
}

async fn detected(config: &DitchConfig) -> Detected {
    let pin_dir = config.xdp.bpf_pin_dir.clone();
    tokio::task::spawn_blocking(move || detect::detect(&pin_dir))
        .await
        .unwrap_or_default()
}

async fn status(args: &CliArgs) -> Result<ExitCode, String> {
    let config = read_config(args)?;
    let layout = layout(args);
    let found = detected(&config).await;
    let mode = mode(args, &config);
    let ((running, attacked, mut checks), backends) =
        tokio::join!(node_checks(args), backend_checks(&config));

    println!(
        "DitchDDoS {} on {}",
        env!("CARGO_PKG_VERSION"),
        config.node_id
    );
    let state = if running {
        paint("running", "32")
    } else {
        paint("not running", "31")
    };
    println!("  Service         {state}");
    if mode.runs_panel() {
        println!("  Web panel       {}", panel_url(&config, &found.addresses));
    }
    if mode.runs_waf() {
        let filter = if found.xdp_interfaces.is_empty() {
            "off".to_string()
        } else {
            format!("on ({})", found.xdp_interfaces.join(", "))
        };
        println!("  Network filter  {filter}");
        if running {
            let attacked = if attacked.is_empty() {
                "off".to_string()
            } else {
                paint(&format!("on for {}", attacked.join(", ")), "33")
            };
            println!("  Under Attack    {attacked}");
            if let Ok(ControlReply::Bans { manual, listed }) =
                ask_node(args, &ControlRequest::Bans { limit: 0 }).await
            {
                let total = listed.map_or(0, |list| list.total);
                println!(
                    "  Banned now      {total} addresses, {} by hand",
                    manual.len()
                );
            }
        }
    }
    println!();
    print_domains(&config, &layout);

    checks.extend(emergency_check(&layout));
    checks.extend(backends);
    checks.extend(certificate_checks(&config, &layout));
    checks.extend(paused_checks(&config));
    checks.extend(filter_check(args, &config, &found));
    checks.retain(|check| check.level != Level::Good);
    println!();
    if checks.is_empty() {
        println!("{}", paint("Everything is working.", "32"));
    } else {
        println!("Needs your attention:");
        checks.iter().for_each(Check::print);
    }
    Ok(ExitCode::SUCCESS)
}

async fn doctor(args: &CliArgs) -> Result<ExitCode, String> {
    let config = read_config(args)?;
    let layout = layout(args);
    let mode = mode(args, &config);
    let found = detected(&config).await;
    let mut failed = false;
    let mut section = |title: &str, checks: Vec<Check>| {
        if checks.is_empty() {
            return;
        }
        println!("{title}");
        for check in &checks {
            failed |= check.level == Level::Bad;
            check.print();
        }
        println!();
    };

    let mut service = node_checks(args).await.2;
    service.extend(emergency_check(&layout));
    service.push(configuration_check(args));
    section("Service", service);

    if mode.runs_waf() {
        section(
            "Network filter",
            filter_check(args, &config, &found).into_iter().collect(),
        );
        let (backends, dns) = tokio::join!(
            backend_checks(&config),
            dns_checks(&config, &found.addresses)
        );
        let mut sites = backends;
        sites.extend(paused_checks(&config));
        if config.domains.is_empty() {
            sites.push(Check::warn(
                "No domain is protected yet",
                "Add one: ditchddos domain add shop.example.com 192.168.1.20:8080",
            ));
        }
        section("Websites", sites);
        section("Certificates", certificate_checks(&config, &layout));
        section("DNS", dns);
    }
    section("Statistics", vec![statistics_check(&config).await]);

    if failed {
        println!("Fix what is marked FAIL first; `note` lines can wait.");
        Ok(ExitCode::FAILURE)
    } else {
        println!("{}", paint("No broken parts found.", "32"));
        Ok(ExitCode::SUCCESS)
    }
}

fn configuration_check(args: &CliArgs) -> Check {
    let path = args.config_path();
    let fix = format!("Correct {}, then run: ditchddos reload", path.display());
    match ConfigEngine::read_file_reporting(&path) {
        Ok((config, unknown)) => {
            if let Err(err) =
                crate::config_check::check_config(&config, &layout(args), mode(args, &config))
            {
                return Check::bad(format!("The configuration has an error: {err}"), fix);
            }
            if unknown.is_empty() {
                Check::good("The configuration is valid")
            } else {
                Check::warn(
                    format!(
                        "The configuration has settings that do nothing: {}",
                        unknown.join(", ")
                    ),
                    "They may be misspelled; remove or correct them.",
                )
            }
        }
        Err(err) => Check::bad(format!("The configuration cannot be read: {err}"), fix),
    }
}

async fn dns_checks(config: &DitchConfig, local: &[IpAddr]) -> Vec<Check> {
    let mut lookups = Vec::new();
    for domain in &config.domains {
        let (name, local) = (domain.domain.clone(), local.to_vec());
        if name.starts_with("*.") {
            continue;
        }
        lookups.push(tokio::spawn(async move { dns_check(&name, &local).await }));
    }
    let mut checks = Vec::new();
    for lookup in lookups {
        checks.extend(lookup.await.ok());
    }
    checks
}

async fn dns_check(name: &str, local: &[IpAddr]) -> Check {
    let check = detect::check_host(name, local).await;
    if check.points_here {
        return Check::good(format!("{name} points at this server"));
    }
    if check.resolved.is_empty() {
        return Check::warn(
            format!("{name} has no DNS record that this server can see"),
            "Create an A record with your public address at your DNS provider.",
        );
    }
    let resolved: Vec<String> = check.resolved.iter().map(IpAddr::to_string).collect();
    Check::warn(
        format!("{name} points at {}", resolved.join(", ")),
        "That is right when it is your router's public address with ports 80 and 443 forwarded \
         here, or a proxy in front. Otherwise change the A record.",
    )
}

async fn statistics_check(config: &DitchConfig) -> Check {
    if config.telemetry.mode == TelemetryMode::Off {
        return Check::good("Statistics are switched off");
    }
    let Some(url) = config.telemetry_postgres_url() else {
        return Check::warn(
            "Statistics are on, but no database is set",
            "Set one in the panel under Settings, Statistics.",
        );
    };
    match detect::test_postgres(url).await {
        Ok(found) => Check::good(format!(
            "The statistics database answers (PostgreSQL {})",
            found.server_version
        )),
        Err(err) => Check::bad(
            format!("The statistics database does not answer: {err}"),
            "Start PostgreSQL, or correct its address in the panel under Settings, Statistics.",
        ),
    }
}

fn print_domains(config: &DitchConfig, layout: &DirectoryLayout) {
    if config.domains.is_empty() {
        println!("No domain is protected yet. Add one:");
        println!("  ditchddos domain add shop.example.com 192.168.1.20:8080");
        return;
    }
    let rows: Vec<[String; 4]> = config
        .domains
        .iter()
        .map(|domain| {
            [
                domain.domain.clone(),
                target_of(domain),
                match certificate(domain, layout) {
                    Certificate::Off => "http only".to_string(),
                    Certificate::Missing => "none yet".to_string(),
                    Certificate::DaysLeft(days) if days < 0 => "expired".to_string(),
                    Certificate::DaysLeft(days) => format!("{days} days left"),
                },
                if domain.waf.paused {
                    "paused"
                } else {
                    "protected"
                }
                .to_string(),
            ]
        })
        .collect();
    let heads = ["Domain", "Site runs at", "Certificate", "Protection"];
    let widths: Vec<usize> = (0..3)
        .map(|column| {
            rows.iter()
                .map(|row| row[column].chars().count())
                .chain([heads[column].len()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let line = |cells: [&str; 4]| {
        let cells = cells.map(without_controls);
        println!(
            "  {:a$}  {:b$}  {:c$}  {}",
            cells[0],
            cells[1],
            cells[2],
            cells[3],
            a = widths[0],
            b = widths[1],
            c = widths[2]
        );
    };
    line(heads);
    for row in &rows {
        line([&row[0], &row[1], &row[2], &row[3]]);
    }
}

fn panel(args: &CliArgs) -> Result<ExitCode, String> {
    let config = read_config(args)?;
    if !mode(args, &config).runs_panel() {
        return Err("This node has no panel of its own; it is managed from another one.".into());
    }
    let mut addresses: Vec<IpAddr> = crate::bans::local_addresses()
        .into_iter()
        .filter(|ip| !ip.is_loopback())
        .collect();
    addresses.sort();
    println!("Web panel   {}", panel_url(&config, &addresses));
    println!(
        "User        {}",
        without_controls(&config.panel.admin_username)
    );
    let initial = layout(args)
        .base_dir()
        .join(crate::panel::INITIAL_PASSWORD_FILE);
    if initial.exists() {
        println!("Password    in {}", initial.display());
    }
    if config.panel.tls == Some(PanelTlsConfig::SelfSigned) {
        println!(
            "\nThe browser warns about the panel's self-signed certificate; that is expected."
        );
    }
    if !config.panel.allowed_networks.is_empty() {
        let networks: Vec<String> = config
            .panel
            .allowed_networks
            .iter()
            .map(ToString::to_string)
            .collect();
        println!(
            "\nOnly these addresses may open it: {}",
            networks.join(", ")
        );
    }
    println!("\nForgot the password?       sudo ditchddos admin reset-password");
    println!("Lost the authenticator?    sudo ditchddos admin disable-totp");
    Ok(ExitCode::SUCCESS)
}

/// Short enough that keepalived hears it before it gives up on the check.
const CHECK_TIMEOUT: Duration = Duration::from_millis(1500);

async fn ha(args: &CliArgs, action: HaCommand) -> Result<ExitCode, String> {
    let drain = match action {
        HaCommand::Keepalived => {
            let config = read_config(args)?;
            let program = std::env::current_exe().map_err(|err| err.to_string())?;
            let base =
                std::path::absolute(layout(args).base_dir()).map_err(|err| err.to_string())?;
            let text = crate::defense::ha::keepalived_config(&config.ha, &program, &base)
                .ok_or("ha.vrrp is not set in config.json; docs/high-availability.md shows how")?;
            if let Some(unsafe_part) = crate::defense::ha::not_only_roots(&program) {
                eprintln!(
                    "Warning: others than root can change {}. keepalived then ignores the check \
                     without an error, and a node that fails keeps the address.",
                    unsafe_part.display()
                );
            }
            print!("{text}");
            return Ok(ExitCode::SUCCESS);
        }
        HaCommand::Check => {
            let asked = ask_node(args, &ControlRequest::Ha { drain: None });
            let reply = tokio::time::timeout(CHECK_TIMEOUT, asked)
                .await
                .map_err(|_| "the node does not answer".to_string())??;
            return match reply {
                ControlReply::Ha { serving: true, .. } => Ok(ExitCode::SUCCESS),
                _ => Err("this node is drained".to_string()),
            };
        }
        HaCommand::Status => None,
        HaCommand::Drain => Some(true),
        HaCommand::Resume => Some(false),
    };
    let ControlReply::Ha { serving, report } =
        ask_node(args, &ControlRequest::Ha { drain }).await?
    else {
        return Err("the node answered a different request".to_string());
    };
    println!(
        "{}",
        if serving {
            "This node takes traffic."
        } else {
            "This node is drained: it gives up its shared addresses and announces nothing. \
             Put it back with: ditchddos ha resume"
        }
    );
    let Some(report) = report else {
        println!("No shared addresses or announced networks are set (ha in config.json).");
        return Ok(ExitCode::SUCCESS);
    };
    for shared in &report.addresses {
        let state = if shared.held {
            "held here"
        } else {
            "elsewhere"
        };
        println!("  {}  {state}", shared.address);
    }
    for network in &report.networks {
        let state = if report.announced {
            "announced"
        } else {
            "not announced"
        };
        println!("  {network}  {state}");
    }
    Ok(ExitCode::SUCCESS)
}

async fn reload(args: &CliArgs) -> Result<ExitCode, String> {
    match ask_node(args, &ControlRequest::Reload).await? {
        ControlReply::Reloaded { errors } if errors.is_empty() => {
            println!("Reloaded. Changed listener addresses still need a restart.");
            Ok(ExitCode::SUCCESS)
        }
        ControlReply::Reloaded { errors } => Err(format!(
            "Not everything was applied; what was active before stays.\n  {}",
            errors.join("\n  ")
        )),
        _ => Err("the node answered a different request".to_string()),
    }
}

/// `192.168.1.20:8080` gets `http://`; an absolute path is a directory of files.
fn site_of(domain: &str, target: &str) -> DomainAnswers {
    let target = target.trim();
    let mut answers = DomainAnswers {
        domain: domain.trim().to_string(),
        ..DomainAnswers::default()
    };
    if target.starts_with('/') {
        answers.static_root = Some(target.into());
    } else if target.contains("://") {
        answers.backend_url = Some(target.to_string());
    } else {
        answers.backend_url = Some(format!("http://{target}"));
    }
    answers
}

/// A node that takes its domains from a panel elsewhere loses edits with the next push.
fn refuse_managed(args: &CliArgs, config: &DitchConfig) -> Result<(), String> {
    let state = SyncState::load(&layout(args).cluster_sync_file());
    match state.source {
        Some(source) if !state.promoted && mode(args, config) == OperatingMode::WafOnly => Err(
            format!("This node gets its domains from {source}. Change them in the panel there."),
        ),
        _ => Ok(()),
    }
}

async fn edit_config(
    args: &CliArgs,
    change: impl FnOnce(&mut DitchConfig, &DirectoryLayout) -> Result<(), String>,
) -> Result<DitchConfig, String> {
    let mut config = read_config(args)?;
    refuse_managed(args, &config)?;
    let layout = layout(args);
    let engine =
        ConfigEngine::load_or_init_local(args.config_path()).map_err(|err| err.to_string())?;
    change(&mut config, &layout)?;
    crate::config_check::validate_config(&config)?;
    engine
        .save(config.clone())
        .await
        .map_err(|err| err.to_string())?;
    Ok(config)
}

async fn apply_edit(args: &CliArgs) {
    match ask_node(args, &ControlRequest::Reload).await {
        Ok(ControlReply::Reloaded { errors }) if errors.is_empty() => {}
        Ok(ControlReply::Reloaded { errors }) => {
            println!(
                "Saved, but the node reported: {}\nCheck it with: ditchddos doctor",
                errors.join("; ")
            );
        }
        Ok(_) => println!("Saved. Apply it with: ditchddos reload"),
        Err(err) => println!("Saved, but not applied yet. {err}"),
    }
}

async fn domain(args: &CliArgs, action: &DomainCommand) -> Result<ExitCode, String> {
    match action {
        DomainCommand::List => {
            print_domains(&read_config(args)?, &layout(args));
        }
        DomainCommand::Add {
            domain,
            target,
            no_certificate,
        } => {
            let answers = site_of(domain, target);
            let name = normalize_domain(answers.domain.trim()).into_owned();
            let added = name.clone();
            edit_config(args, move |config, layout| {
                if config
                    .domains
                    .iter()
                    .any(|existing| normalize_domain(&existing.domain) == added)
                {
                    return Err(format!(
                        "{added} is already protected; change it in the panel."
                    ));
                }
                crate::setup::answers::apply_domain(config, &answers, layout)?;
                if *no_certificate && let Some(domain) = config.domains.last_mut() {
                    domain.tls = TlsCertConfig::NoCertificate;
                }
                Ok(())
            })
            .await?;
            println!("{name} is protected now.");
            apply_edit(args).await;

            let mut checks = Vec::new();
            if let Some(url) = &site_of(domain, target).backend_url
                && let Some(address) = dial_address(url)
                && !self::answers(&address).await
            {
                checks.push(Check::warn(
                    format!("Nothing answers at {url} yet"),
                    "Start that server; visitors see an error page until then.",
                ));
            }
            let local: Vec<IpAddr> = crate::bans::local_addresses();
            let dns = dns_check(&name, &local).await;
            if dns.level != Level::Good {
                checks.push(dns);
            }
            if !checks.is_empty() {
                println!("\nStill to do:");
                checks.iter().for_each(Check::print);
            }
        }
        DomainCommand::Remove { domain, yes } => {
            let name = normalize_domain(domain.trim()).into_owned();
            if !read_config(args)?
                .domains
                .iter()
                .any(|existing| normalize_domain(&existing.domain) == name)
            {
                return Err(format!(
                    "{name} is not one of the protected domains. List them: ditchddos domain list"
                ));
            }
            if !yes
                && !confirm(&format!(
                    "Remove {name} with all its settings? Visitors get an error page."
                ))?
            {
                println!("Nothing was changed.");
                return Ok(ExitCode::SUCCESS);
            }
            edit_config(args, |config, _| {
                config
                    .domains
                    .retain(|existing| normalize_domain(&existing.domain) != name);
                Ok(())
            })
            .await?;
            println!("{name} was removed.");
            apply_edit(args).await;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn confirm(question: &str) -> Result<bool, String> {
    if !std::io::stdin().is_terminal() {
        return Err("Nobody is here to confirm it; add --yes.".to_string());
    }
    Ok(matches!(
        ask(&format!("{question} [y/N] "))?.to_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn ask(prompt: &str) -> Result<String, String> {
    print!("{prompt}");
    std::io::stdout().flush().map_err(|err| err.to_string())?;
    let mut line = String::new();
    let read = std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|err| err.to_string())?;
    if read == 0 {
        return Err(String::new());
    }
    Ok(line.trim().to_string())
}

fn length(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs} s"),
        60..3600 => format!("{} min", secs.div_ceil(60)),
        3600..86_400 if secs % 3600 < 60 => format!("{} h", secs / 3600),
        3600..86_400 => format!("{} h {} min", secs / 3600, secs % 3600 / 60),
        _ => format!("{} days", secs / 86_400),
    }
}

fn until(expires_at: Option<u64>) -> String {
    expires_at.map_or_else(
        || "until unbanned".to_string(),
        |at| {
            format!(
                "for {}",
                length(at.saturating_sub(crate::challenge::unix_now()))
            )
        },
    )
}

async fn ban(args: &CliArgs, request: &ControlRequest) -> Result<ExitCode, String> {
    match ask_node(args, request).await? {
        ControlReply::Banned { ban } => {
            println!("{} is banned {}.", ban.target, until(ban.expires_at));
            Ok(ExitCode::SUCCESS)
        }
        _ => Err("the node answered a different request".to_string()),
    }
}

async fn unban(args: &CliArgs, address: &str) -> Result<ExitCode, String> {
    let request = ControlRequest::Unban {
        target: address.to_string(),
    };
    match ask_node(args, &request).await? {
        ControlReply::Unbanned { removed: true } => {
            println!("{address} is let back in.");
            Ok(ExitCode::SUCCESS)
        }
        ControlReply::Unbanned { removed: false } => Err(format!(
            "{address} was not banned. A domain's own rules or an IP set can block it as well; \
             the request log in the panel shows which."
        )),
        _ => Err("the node answered a different request".to_string()),
    }
}

async fn bans(args: &CliArgs, limit: usize) -> Result<ExitCode, String> {
    let ControlReply::Bans { manual, listed } =
        ask_node(args, &ControlRequest::Bans { limit }).await?
    else {
        return Err("the node answered a different request".to_string());
    };
    println!("Banned by hand: {}", manual.len());
    for ban in &manual {
        println!(
            "  {:<40} {}{}",
            ban.target.to_string(),
            until(ban.expires_at),
            if ban.note.is_empty() {
                String::new()
            } else {
                format!("  ({})", without_controls(&ban.note))
            }
        );
    }
    let Some(listed) = listed else {
        return Ok(ExitCode::SUCCESS);
    };
    let automatic: Vec<_> = listed
        .bans
        .iter()
        .filter(|record| record.preset != crate::waf::BanPreset::Manual)
        .collect();
    println!(
        "\nBanned in all, automatic bans included: {}",
        listed.total.max(manual.len() as u64)
    );
    for record in &automatic {
        let address = record.prefix_len.map_or_else(
            || record.ip.to_string(),
            |prefix| format!("{}/{prefix}", record.ip),
        );
        println!(
            "  {address:<40} {}",
            record.remaining_secs.map_or_else(
                || "until unbanned".to_string(),
                |secs| format!("for {}", length(secs))
            )
        );
    }
    if listed.total > listed.bans.len() as u64 {
        println!("  … more: ditchddos bans --limit 1000");
    }
    Ok(ExitCode::SUCCESS)
}

/// Each choice runs as a command of its own and is shown, so that the menu teaches the commands.
fn menu(args: &CliArgs) -> Result<ExitCode, String> {
    if !std::io::stdin().is_terminal() {
        return Err("The menu needs a terminal; see ditchddos --help for the commands.".into());
    }
    const ITEMS: [&str; 10] = [
        "Is everything all right?",
        "Find problems and how to fix them",
        "Protect a new domain",
        "Remove a domain",
        "Ban an address",
        "Let a banned address back in",
        "Under Attack mode on or off",
        "Address of the web panel",
        "Reset the panel password",
        "Apply changes to the configuration file",
    ];
    loop {
        println!("\nDitchDDoS: what do you want to do?");
        for (index, item) in ITEMS.iter().enumerate() {
            println!("  {:>2}. {item}", index + 1);
        }
        println!("   q. Quit");
        // The end of input leaves the menu, as `q` does.
        let Ok(choice) = ask("> ") else {
            return Ok(ExitCode::SUCCESS);
        };
        if matches!(choice.as_str(), "q" | "quit" | "exit") {
            return Ok(ExitCode::SUCCESS);
        }
        let Ok(command) = menu_command(&choice) else {
            return Ok(ExitCode::SUCCESS);
        };
        match command {
            Some(command) => run_shown(args, &command),
            None => println!("Nothing to do. Pick a number from the list."),
        }
    }
}

fn menu_command(choice: &str) -> Result<Option<Vec<String>>, String> {
    let words = |words: &[&str]| Some(words.iter().map(ToString::to_string).collect());
    let answered = |command: &[&str], rest: Vec<String>| {
        (!rest.iter().any(String::is_empty)).then(|| {
            command
                .iter()
                .map(ToString::to_string)
                .chain(rest)
                .collect::<Vec<String>>()
        })
    };
    Ok(match choice {
        "1" => words(&["status"]),
        "2" => words(&["doctor"]),
        "3" => {
            let name = ask("Domain, such as shop.example.com: ")?;
            let target = ask("Where the site runs, such as 192.168.1.20:8080: ")?;
            answered(&["domain", "add"], vec![name, target])
        }
        "4" => answered(&["domain", "remove"], vec![ask("Domain to remove: ")?]),
        "5" => {
            let address = ask("Address or network: ")?;
            let mut command = answered(&["ban"], vec![address]);
            if let Some(command) = &mut command {
                let length = ask("For how long, such as 1h or 7d (empty: until unbanned): ")?;
                if !length.is_empty() {
                    command.extend(["--for".to_string(), length]);
                }
            }
            command
        }
        "6" => answered(&["unban"], vec![ask("Address or network: ")?]),
        "7" => match ask("on, off or auto: ")?.as_str() {
            "on" => words(&["under-attack", "on"]),
            "off" => words(&["under-attack", "off"]),
            "auto" => words(&["under-attack", "auto"]),
            _ => None,
        },
        "8" => words(&["panel"]),
        "9" => words(&["admin", "reset-password"]),
        "10" => words(&["reload"]),
        _ => None,
    })
}

fn run_shown(args: &CliArgs, command: &[String]) {
    println!("\n$ ditchddos {}", command.join(" "));
    let program = match std::env::current_exe() {
        Ok(program) => program,
        Err(err) => {
            eprintln!("{err}");
            return;
        }
    };
    let mut child = std::process::Command::new(program);
    child
        .arg("--base-dir")
        .arg(args.base_dir())
        .arg("--config")
        .arg(args.config_path())
        .args(command);
    if let Err(err) = child.status() {
        eprintln!("{err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_address_becomes_a_backend_and_a_path_a_directory() {
        let backend = |target| site_of("a.example", target).backend_url;
        assert_eq!(
            backend("192.168.1.20:8080").as_deref(),
            Some("http://192.168.1.20:8080")
        );
        assert_eq!(
            backend("https://10.0.0.5").as_deref(),
            Some("https://10.0.0.5")
        );
        let files = site_of("a.example", "/var/www/html");
        assert_eq!(files.backend_url, None);
        assert_eq!(files.static_root, Some("/var/www/html".into()));
    }

    #[test]
    fn backends_are_dialed_on_the_port_of_their_scheme() {
        assert_eq!(
            dial_address("http://a.example").as_deref(),
            Some("a.example:80")
        );
        assert_eq!(
            dial_address("https://[2001:db8::1]").as_deref(),
            Some("[2001:db8::1]:443")
        );
        assert_eq!(
            dial_address("http://10.0.0.5:8080/app").as_deref(),
            Some("10.0.0.5:8080")
        );
    }

    #[test]
    fn the_panel_address_is_one_a_browser_can_open() {
        let mut config = DitchConfig::default();
        config.listeners.panel_bind = "0.0.0.0:8998".into();
        config.panel.host = None;
        config.panel.tls = Some(PanelTlsConfig::SelfSigned);
        let local = ["192.168.1.5".parse().expect("ip")];
        assert_eq!(panel_url(&config, &local), "https://192.168.1.5:8998/");
        config.panel.host = Some("panel.example.com".into());
        assert_eq!(
            panel_url(&config, &local),
            "https://panel.example.com:8998/"
        );
        config.panel.tls = None;
        config.panel.host = Some("2001:db8::1".into());
        assert_eq!(panel_url(&config, &local), "http://[2001:db8::1]:8998/");
    }

    #[test]
    fn lengths_read_in_the_largest_unit() {
        assert_eq!(length(45), "45 s");
        assert_eq!(length(90), "2 min");
        assert_eq!(length(3600), "1 h");
        assert_eq!(length(5400), "1 h 30 min");
        assert_eq!(length(172_800), "2 days");
    }
}
