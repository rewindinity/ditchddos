use super::answers::{Applied, DomainAnswers, DomainCertificate, PanelTlsChoice, SetupAnswers};
use super::detect::{self, Detected};
use crate::cli::OperatingMode;
use crate::config::{
    ClusterTlsConfig, DiscordWebhookConfig, DitchConfig, NotificationEvent, RoleMode,
    TelemetryMode, is_discord_webhook_url,
};
use crate::layout::DirectoryLayout;
use crate::notify::{Discord, Message};
use crate::panel::auth::MIN_PASSWORD_CHARS;
use crate::panel::totp;
use qrcodegen::{QrCode, QrCodeEcc};
use std::fmt::Write as _;
use std::io::{self, BufRead, IsTerminal, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// Blocking I/O: only for the setup wizard, which runs before the node serves anything.
pub trait Console {
    /// `None` at the end of input.
    fn line(&mut self, prompt: &str) -> io::Result<Option<String>>;
    /// Like [`Self::line`], without echo where the input is a terminal.
    fn secret(&mut self, prompt: &str) -> io::Result<Option<String>>;
    fn say(&mut self, text: &str);
}

pub struct Terminal;

impl Terminal {
    #[must_use]
    pub fn is_interactive() -> bool {
        io::stdin().is_terminal() && io::stderr().is_terminal()
    }

    fn read(prompt: &str, hidden: bool) -> io::Result<Option<String>> {
        eprint!("{prompt}");
        io::stderr().flush()?;
        let _echo = hidden.then(EchoOff::new);
        let mut line = String::new();
        let read = io::stdin().lock().read_line(&mut line)?;
        if hidden {
            eprintln!();
        }
        Ok((read > 0).then(|| line.trim_end_matches(['\r', '\n']).to_string()))
    }
}

impl Console for Terminal {
    fn line(&mut self, prompt: &str) -> io::Result<Option<String>> {
        Self::read(prompt, false)
    }

    fn secret(&mut self, prompt: &str) -> io::Result<Option<String>> {
        Self::read(prompt, io::stdin().is_terminal())
    }

    fn say(&mut self, text: &str) {
        eprintln!("{text}");
    }
}

pub struct EchoOff {
    #[cfg(unix)]
    saved: Option<libc::termios>,
}

impl EchoOff {
    #[must_use]
    pub fn new() -> Self {
        #[cfg(unix)]
        {
            // SAFETY: `termios` is plain data that `tcgetattr` fills in for the stdin descriptor.
            unsafe {
                let mut saved: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(libc::STDIN_FILENO, &raw mut saved) != 0 {
                    return Self { saved: None };
                }
                let mut quiet = saved;
                quiet.c_lflag &= !libc::ECHO;
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw const quiet);
                Self { saved: Some(saved) }
            }
        }
        #[cfg(not(unix))]
        Self {}
    }
}

impl Default for EchoOff {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(saved) = &self.saved {
            // SAFETY: restores the settings read in `new` on the same descriptor.
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, saved);
            }
        }
    }
}

type Step<T> = Result<T, String>;

fn ended() -> String {
    "setup cancelled: the input ended".to_string()
}

struct Wizard<'a, C: Console> {
    console: &'a mut C,
    detected: &'a Detected,
    discord: &'a Discord,
    base_dir: &'a std::path::Path,
}

impl<C: Console> Wizard<'_, C> {
    fn ask(&mut self, question: &str, default: &str) -> Step<String> {
        let prompt = if default.is_empty() {
            format!("{question}: ")
        } else {
            format!("{question} [{default}]: ")
        };
        let answer = self
            .console
            .line(&prompt)
            .map_err(|err| err.to_string())?
            .ok_or_else(ended)?;
        let answer = answer.trim();
        Ok(if answer.is_empty() { default } else { answer }.to_string())
    }

    fn ask_valid<T>(
        &mut self,
        question: &str,
        default: &str,
        check: impl Fn(&str) -> Result<T, String>,
    ) -> Step<T> {
        loop {
            let answer = self.ask(question, default)?;
            match check(&answer) {
                Ok(value) => return Ok(value),
                Err(err) => self.console.say(&format!("  {err}")),
            }
        }
    }

    fn yes(&mut self, question: &str, default: bool) -> Step<bool> {
        let hint = if default { "Y/n" } else { "y/N" };
        self.ask_valid(&format!("{question} ({hint})"), "", |answer| {
            match answer.to_ascii_lowercase().as_str() {
                "" => Ok(default),
                "y" | "yes" => Ok(true),
                "n" | "no" => Ok(false),
                _ => Err("answer y or n".to_string()),
            }
        })
    }

    fn choose<T: Copy>(&mut self, question: &str, options: &[(&str, T)], default: &str) -> Step<T> {
        let names: Vec<&str> = options.iter().map(|(name, _)| *name).collect();
        self.ask_valid(
            &format!("{question} ({})", names.join(", ")),
            default,
            |answer| {
                options
                    .iter()
                    .find(|(name, _)| *name == answer)
                    .map(|(_, value)| *value)
                    .ok_or_else(|| format!("choose one of {}", names.join(", ")))
            },
        )
    }

    fn secret(&mut self, question: &str) -> Step<String> {
        Ok(self
            .console
            .secret(&format!("{question}: "))
            .map_err(|err| err.to_string())?
            .ok_or_else(ended)?
            .trim()
            .to_string())
    }

    fn heading(&mut self, title: &str) {
        self.console.say(&format!("\n== {title} =="));
    }

    async fn run(&mut self, answers: &mut SetupAnswers) -> Step<()> {
        self.role(answers)?;
        let mode = answers.mode();
        if mode.runs_panel() {
            self.panel(answers).await?;
            self.admin(answers)?;
        }
        self.renewal(answers)?;
        self.statistics(answers).await?;
        self.cluster(answers)?;
        if mode.runs_panel() {
            self.notifications(answers).await?;
            self.domain(answers)?;
        }
        Ok(())
    }

    fn role(&mut self, answers: &mut SetupAnswers) -> Step<()> {
        self.heading("1. Role");
        let default = match answers.role {
            RoleMode::All => "all",
            RoleMode::WafOnly => "waf-only",
            RoleMode::PanelOnly => "panel-only",
        };
        answers.role = self.choose(
            "What does this node run",
            &[
                ("all", RoleMode::All),
                ("waf-only", RoleMode::WafOnly),
                ("panel-only", RoleMode::PanelOnly),
            ],
            default,
        )?;
        if !answers.mode().runs_waf() {
            return Ok(());
        }
        let detected = self.detected;
        if detected.xdp_maps_pinned {
            let attached = if detected.xdp_interfaces.is_empty() {
                "attached nowhere".to_string()
            } else {
                format!("attached to {}", detected.xdp_interfaces.join(", "))
            };
            self.console
                .say(&format!("  XDP maps are pinned, {attached}."));
        } else {
            self.console.say("  No pinned XDP maps were found.");
        }
        answers.xdp = self.yes("Filter at L3/L4 with XDP", answers.xdp)?;
        if answers.xdp
            && detected.xdp_interfaces.is_empty()
            && let Some(command) = &detected.attach_command
        {
            self.console.say(&format!(
                "  Attach the filter to the uplink before starting, as root: {command}"
            ));
        }
        Ok(())
    }

    async fn panel(&mut self, answers: &mut SetupAnswers) -> Step<()> {
        self.heading("2. Panel address");
        let default_host = if answers.panel.host.is_empty() {
            self.detected.hostname.clone().unwrap_or_default()
        } else {
            answers.panel.host.clone()
        };
        answers.panel.host = self.ask("Domain name or IP address of the panel", &default_host)?;
        let bind = answers.panel.bind.clone();
        answers.panel.bind = self.ask_valid("Panel bind address", &bind, |answer| {
            answer
                .parse::<SocketAddr>()
                .map(|addr| addr.to_string())
                .map_err(|err| format!("{answer}: {err}"))
        })?;
        if answers.panel.allowed_networks.is_empty()
            && let Some(admin) = ssh_client()
        {
            answers.panel.allowed_networks = vec![crate::panel::own_network(admin)];
        }
        let allowed = answers.panel.allowed_networks.join(", ");
        answers.panel.allowed_networks = self.ask_valid(
            "Addresses or CIDRs that may open the panel, comma-separated (empty lets anyone)",
            &allowed,
            |answer| {
                let entries: Vec<String> = answer
                    .split([',', ' '])
                    .map(str::trim)
                    .filter(|entry| !entry.is_empty())
                    .map(str::to_owned)
                    .collect();
                crate::panel::check_allowed_networks(&entries).map(|()| entries)
            },
        )?;
        if !answers.panel.allowed_networks.is_empty() {
            self.console
                .say("  Loopback may always connect, so an SSH tunnel still reaches the panel.");
        }
        let host = answers.panel.host.trim().to_string();
        let is_ip = host.parse::<IpAddr>().is_ok();
        if !host.is_empty() && !is_ip {
            let check = detect::check_host(&host, &self.detected.addresses).await;
            if !check.points_here {
                self.console.say(&format!(
                    "  Warning: {host} does not resolve to an address of this host{}.",
                    if check.resolved.is_empty() {
                        String::new()
                    } else {
                        format!(" ({:?})", check.resolved)
                    }
                ));
            }
        }

        self.heading("3. Panel TLS");
        if host.is_empty() || is_ip {
            self.console
                .say("  An IP address takes a self-signed certificate.");
            answers.panel.tls = PanelTlsChoice::SelfSigned;
        } else {
            let mut options = vec![
                ("letsencrypt", PanelTlsChoice::Acme),
                ("self-signed", PanelTlsChoice::SelfSigned),
            ];
            if answers.panel.tls == PanelTlsChoice::Custom {
                options.push(("custom", PanelTlsChoice::Custom));
            }
            let default = match answers.panel.tls {
                PanelTlsChoice::Acme => "letsencrypt",
                PanelTlsChoice::SelfSigned => "self-signed",
                PanelTlsChoice::Custom => "custom",
            };
            answers.panel.tls = self.choose("Panel certificate", &options, default)?;
        }
        if answers.panel.tls == PanelTlsChoice::Acme {
            let email = answers.panel.acme_email.clone().unwrap_or_default();
            let email =
                self.ask_valid("Let's Encrypt contact email (optional)", &email, |answer| {
                    if answer.is_empty() || answer.contains('@') {
                        Ok(answer.to_string())
                    } else {
                        Err("that is not an email address".to_string())
                    }
                })?;
            answers.panel.acme_email = (!email.is_empty()).then_some(email);
            answers.panel.acme_staging = self.yes(
                "Use the Let's Encrypt staging CA",
                answers.panel.acme_staging,
            )?;
        }
        Ok(())
    }

    fn admin(&mut self, answers: &mut SetupAnswers) -> Step<()> {
        self.heading("4. Admin account");
        let username = answers.admin.username.clone();
        answers.admin.username = self.ask_valid("Username", &username, |answer| {
            if answer.chars().any(char::is_whitespace) {
                Err("no spaces".to_string())
            } else {
                Ok(answer.to_string())
            }
        })?;
        let keep = if answers.admin.password_set {
            "Enter keeps the current one"
        } else {
            "Enter generates one"
        };
        loop {
            let first = self.secret(&format!("Password ({keep})"))?;
            if first.is_empty() {
                answers.admin.password = None;
                answers.admin.generate_password = !answers.admin.password_set;
                break;
            }
            if first.chars().count() < MIN_PASSWORD_CHARS {
                self.console
                    .say(&format!("  Use at least {MIN_PASSWORD_CHARS} characters."));
                continue;
            }
            if self.secret("Repeat the password")? != first {
                self.console.say("  The passwords differ.");
                continue;
            }
            answers.admin.password = Some(first);
            break;
        }

        if answers.admin.totp_enabled {
            self.console
                .say("  Two-factor sign-in stays on; `ditchddos admin disable-totp` turns it off.");
            return Ok(());
        }
        if !self.yes(
            "Turn on two-factor sign-in with an authenticator app",
            false,
        )? {
            return Ok(());
        }
        let secret = totp::new_secret().ok_or("no randomness available")?;
        let uri = totp::otpauth_uri(&answers.admin.username, &secret);
        if let Some(drawing) = terminal_qr(&uri) {
            self.console.say(&drawing);
        }
        self.console.say(&format!("  Key: {secret}"));
        let code = self.ask_valid("Code from the app", "", |code| {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            totp::verify(&secret, code, now, None)
                .map(|_| code.to_string())
                .ok_or_else(|| "that code does not match; check the device's clock".to_string())
        })?;
        answers.admin.totp_secret = Some(secret);
        answers.admin.totp_code = Some(code);
        Ok(())
    }

    fn renewal(&mut self, answers: &mut SetupAnswers) -> Step<()> {
        self.heading("5. Certificate renewal");
        answers.renewal.auto_renew = self.yes(
            "Renew certificates automatically",
            answers.renewal.auto_renew,
        )?;
        let days = answers.renewal.renew_before_days.to_string();
        answers.renewal.renew_before_days =
            self.ask_valid("Days before expiry to renew", &days, |answer| {
                answer
                    .parse::<u32>()
                    .ok()
                    .filter(|days| (1..=crate::config::MAX_RENEW_BEFORE_DAYS).contains(days))
                    .ok_or_else(|| "a number of days from 1 to 365".to_string())
            })?;
        Ok(())
    }

    async fn statistics(&mut self, answers: &mut SetupAnswers) -> Step<()> {
        self.heading("6. Statistics");
        let default = match answers.statistics.mode {
            TelemetryMode::Off => "off",
            TelemetryMode::Overall => "overall",
            TelemetryMode::Full => "full",
        };
        answers.statistics.mode = self.choose(
            "Record statistics",
            &[
                ("off", TelemetryMode::Off),
                ("overall", TelemetryMode::Overall),
                ("full", TelemetryMode::Full),
            ],
            default,
        )?;
        if answers.statistics.mode == TelemetryMode::Off {
            return Ok(());
        }
        loop {
            let prompt = if answers.statistics.postgres_configured {
                "PostgreSQL URL (Enter keeps the current one)"
            } else {
                "PostgreSQL URL, such as postgres://ditch:password@db.example.com/ditch"
            };
            let url = self.secret(prompt)?;
            if url.is_empty() && answers.statistics.postgres_configured {
                answers.statistics.postgres_url = None;
                break;
            }
            if url.is_empty() {
                continue;
            }
            self.console.say("  Connecting…");
            match detect::test_postgres(&url).await {
                Ok(check) => {
                    self.console.say(&format!(
                        "  Connected to PostgreSQL {}, {}.",
                        check.server_version,
                        if check.tls { "over TLS" } else { "without TLS" }
                    ));
                    answers.statistics.postgres_url = Some(url);
                    break;
                }
                Err(err) => {
                    self.console.say(&format!("  {err}"));
                    if self.yes("Keep this URL anyway", false)? {
                        answers.statistics.postgres_url = Some(url);
                        break;
                    }
                }
            }
        }
        let hours = |answer: &str| {
            answer
                .parse::<u32>()
                .map_err(|_| "a number of hours".to_string())
        };
        let overall = answers.statistics.overall_retention_hours.to_string();
        answers.statistics.overall_retention_hours = self.ask_valid(
            "Keep traffic totals for how many hours (0 keeps them)",
            &overall,
            hours,
        )?;
        if answers.statistics.mode == TelemetryMode::Full {
            let full = answers.statistics.full_retention_hours.to_string();
            answers.statistics.full_retention_hours = self.ask_valid(
                "Keep request logs for how many hours (0 keeps them)",
                &full,
                hours,
            )?;
        }
        Ok(())
    }

    fn cluster(&mut self, answers: &mut SetupAnswers) -> Step<()> {
        self.heading("7. Cluster");
        match answers.mode() {
            OperatingMode::WafOnly => {
                let bind = answers.cluster.api_bind.clone();
                answers.cluster.api_bind =
                    self.ask_valid("Cluster API bind address", &bind, |answer| {
                        answer
                            .parse::<SocketAddr>()
                            .map(|addr| addr.to_string())
                            .map_err(|err| format!("{answer}: {err}"))
                    })?;
                let prompt = if answers.cluster.api_key_set {
                    "API key from the panel (Enter keeps the current one)"
                } else {
                    "API key from the panel (Enter leaves the API closed)"
                };
                let key = self.secret(prompt)?;
                answers.cluster.api_key = (!key.is_empty()).then_some(key);
                let copied = answers
                    .cluster
                    .tls
                    .clone()
                    .or_else(|| super::cluster_ca::copied_worker_files(self.base_dir));
                let default_path = |path: Option<&PathBuf>, fallback: &str| {
                    path.map_or_else(|| fallback.to_owned(), |path| path.display().to_string())
                };
                if self.yes(
                    "Use certificates copied from the panel for the API",
                    copied.is_some(),
                )? {
                    let copied = copied.unwrap_or_default();
                    let cert = self.ask(
                        "Certificate file",
                        &default_path(copied.cert_path.as_ref(), "certs/cluster/worker.pem"),
                    )?;
                    let key = self.ask(
                        "Key file",
                        &default_path(copied.key_path.as_ref(), "certs/cluster/worker.key"),
                    )?;
                    let ca = self.ask(
                        "Cluster CA file",
                        &default_path(copied.ca_path.as_ref(), "certs/cluster/ca.pem"),
                    )?;
                    answers.cluster.tls = Some(ClusterTlsConfig {
                        cert_path: Some(PathBuf::from(cert)),
                        key_path: Some(PathBuf::from(key)),
                        ca_path: Some(PathBuf::from(ca)),
                    });
                }
            }
            OperatingMode::All | OperatingMode::PanelOnly => {
                let workers = answers.cluster.worker_nodes.join(", ");
                let listed = self.ask(
                    "Worker cluster API URLs, comma-separated (empty for none)",
                    &workers,
                )?;
                answers.cluster.worker_nodes = listed
                    .split([',', ' '])
                    .map(str::trim)
                    .filter(|url| !url.is_empty() && *url != "-")
                    .map(str::to_owned)
                    .collect();
                if !answers.cluster.worker_nodes.is_empty() {
                    answers.cluster.generate_ca =
                        self.yes("Generate a cluster CA with certificates for mTLS", false)?;
                }
            }
        }
        Ok(())
    }

    async fn notifications(&mut self, answers: &mut SetupAnswers) -> Step<()> {
        self.heading("8. Notifications");
        let prompt = if answers.notifications.webhook_set {
            "Discord webhook URL (Enter keeps it, `-` removes it)"
        } else {
            "Discord webhook URL (Enter skips)"
        };
        loop {
            let url = self.secret(prompt)?;
            match url.as_str() {
                "" => {
                    answers.notifications.webhook_url = None;
                    return Ok(());
                }
                "-" => {
                    answers.notifications.webhook_url = Some(String::new());
                    return Ok(());
                }
                url if !is_discord_webhook_url(url) => {
                    self.console
                        .say("  Use a URL like https://discord.com/api/webhooks/<id>/<token>.");
                }
                url => {
                    answers.notifications.webhook_url = Some(url.to_owned());
                    break;
                }
            }
        }
        if self.yes("Send a test message", true)? {
            let hook = DiscordWebhookConfig {
                name: "setup".to_string(),
                webhook_url: answers
                    .notifications
                    .webhook_url
                    .clone()
                    .unwrap_or_default(),
                events: NotificationEvent::ALL.to_vec(),
                domains: Vec::new(),
                mentions: Vec::new(),
                language: None,
            };
            let message = Message {
                title: "DitchDDoS test message".to_string(),
                description: "The setup reached this channel.".to_string(),
                ..Message::default()
            };
            match self.discord.send_and_wait(&hook, &message).await {
                Ok(()) => self.console.say("  Sent."),
                Err(err) => self.console.say(&format!("  Not sent: {err}")),
            }
        }
        Ok(())
    }

    fn domain(&mut self, answers: &mut SetupAnswers) -> Step<()> {
        self.heading("9. First protected domain");
        if !self.yes("Add a protected domain now", false)? {
            answers.domain = None;
            return Ok(());
        }
        let domain = self.ask_valid("Domain name", "", |answer| {
            if crate::tls::is_valid_dns_domain_or_wildcard(answer) {
                Ok(answer.to_ascii_lowercase())
            } else {
                Err("that is not a domain name".to_string())
            }
        })?;
        let target = self.ask_valid(
            "Backend URL, or an absolute directory of static files",
            "http://127.0.0.1:8080",
            |answer| {
                if answer.starts_with("http://")
                    || answer.starts_with("https://")
                    || answer.starts_with('/')
                {
                    Ok(answer.to_string())
                } else {
                    Err(
                        "a URL starting with http:// or https://, or a path starting with /"
                            .to_string(),
                    )
                }
            },
        )?;
        let certificate = self.choose(
            "Certificate",
            &[
                ("letsencrypt", DomainCertificate::Acme),
                ("custom", DomainCertificate::Custom),
            ],
            "letsencrypt",
        )?;
        let (cert_path, key_path) = if certificate == DomainCertificate::Custom {
            (
                Some(PathBuf::from(self.ask("Certificate file", "")?)),
                Some(PathBuf::from(self.ask("Key file", "")?)),
            )
        } else {
            (None, None)
        };
        let uptime_monitor = self.yes(
            "Answer uptime monitors directly, so their checks never reach the backend",
            false,
        )?;
        let mut monitor_feeds = Vec::new();
        if uptime_monitor {
            self.console.say(
                "  Monitors are recognized by address. These lists keep the addresses current:",
            );
            for preset in crate::feeds::PRESETS
                .iter()
                .filter(|preset| preset.category == crate::config::FeedCategory::Uptime)
            {
                if self.yes(&format!("  Fetch {} ({})", preset.name, preset.url), false)? {
                    monitor_feeds.push(preset.name.to_string());
                }
            }
        }
        let is_dir = target.starts_with('/');
        answers.domain = Some(DomainAnswers {
            domain,
            backend_url: (!is_dir).then(|| target.clone()),
            static_root: is_dir.then(|| PathBuf::from(&target)),
            certificate,
            cert_path,
            key_path,
            uptime_monitor,
            monitor_feeds,
        });
        Ok(())
    }
}

/// Two modules a character, light modules drawn, for a dark terminal.
fn terminal_qr(text: &str) -> Option<String> {
    let code = QrCode::encode_text(text, QrCodeEcc::Low).ok()?;
    let border = 2;
    let light = |x: i32, y: i32| {
        x < 0 || y < 0 || x >= code.size() || y >= code.size() || !code.get_module(x, y)
    };
    let mut out = String::new();
    let mut y = -border;
    while y < code.size() + border {
        out.push_str("  ");
        for x in -border..code.size() + border {
            out.push(match (light(x, y), light(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push('\n');
        y += 2;
    }
    Some(out)
}

fn summary(applied: &Applied, config_path: &std::path::Path) -> String {
    let config = &applied.config;
    let mut out = String::from("\n== 10. Summary ==\n");
    let role = config.role.map_or(RoleMode::All, |role| role.mode);
    let _ = writeln!(
        out,
        "  Role: {}, XDP {}",
        match role {
            RoleMode::All => "all",
            RoleMode::WafOnly => "waf-only",
            RoleMode::PanelOnly => "panel-only",
        },
        if config.role.is_none_or(|role| role.xdp) {
            "on"
        } else {
            "off"
        }
    );
    if OperatingMode::from(role).runs_panel() {
        let tls = match &config.panel.tls {
            Some(crate::config::PanelTlsConfig::Acme { .. }) => "Let's Encrypt",
            Some(crate::config::PanelTlsConfig::Custom(_)) => "custom certificate",
            _ => "self-signed",
        };
        let _ = writeln!(
            out,
            "  Panel: {} on {}, {tls}, admin `{}`{}",
            config.panel.host.as_deref().unwrap_or("(no name)"),
            config.listeners.panel_bind,
            config.panel.admin_username,
            if config.panel.totp_secret.is_some() {
                " with two-factor sign-in"
            } else {
                ""
            }
        );
    }
    let _ = writeln!(
        out,
        "  Renewal: {}, {} days before expiry",
        if config.acme.auto_renew {
            "automatic"
        } else {
            "on request"
        },
        config.acme.renew_before_days
    );
    let _ = writeln!(out, "  Statistics: {:?}", config.telemetry.mode);
    let _ = writeln!(
        out,
        "  Cluster: {} worker(s), API key {}",
        config.cluster.worker_nodes.len(),
        if config.cluster.api_key.is_some() {
            "set"
        } else {
            "not set"
        }
    );
    let _ = writeln!(
        out,
        "  Discord webhooks: {}",
        config.notifications.discord.len()
    );
    let _ = writeln!(out, "  Protected domains: {}", config.domains.len());
    let _ = write!(out, "  File: {}", config_path.display());
    out
}

/// Asks every question, shows the summary, and returns what to write once confirmed. `None`
/// means the person chose not to write anything.
pub async fn run<C: Console>(
    console: &mut C,
    base: &DitchConfig,
    mode_hint: Option<OperatingMode>,
    layout: &DirectoryLayout,
    discord: &Discord,
) -> Step<Option<Applied>> {
    let detected = detect::detect(&base.xdp.bpf_pin_dir);
    let mut answers = SetupAnswers::from_config(base, mode_hint);
    console.say(if base.setup_completed {
        "DitchDDoS setup: Enter keeps each current value, and secrets stay unless replaced."
    } else {
        "DitchDDoS setup: Enter takes the value in brackets."
    });
    loop {
        let mut wizard = Wizard {
            console,
            detected: &detected,
            discord,
            base_dir: layout.base_dir(),
        };
        wizard.run(&mut answers).await?;
        match super::apply_off_runtime(&answers, base, layout).await {
            Ok(applied) => {
                wizard.console.say(&summary(&applied, layout.config_file()));
                if mode_hint.is_some_and(|mode| mode != answers.mode()) {
                    wizard
                        .console
                        .say("  The role flag on the command line still wins until it is removed.");
                }
                if wizard.yes("Write this configuration", true)? {
                    return Ok(Some(applied));
                }
                if !wizard.yes("Go through the questions again", true)? {
                    return Ok(None);
                }
            }
            Err(err) => {
                wizard.console.say(&format!("\n  {err}"));
                if !wizard.yes("Go through the questions again", true)? {
                    return Ok(None);
                }
            }
        }
    }
}

/// The address an SSH session to this host comes from, which the panel's allow list offers.
fn ssh_client() -> Option<IpAddr> {
    let connection = std::env::var("SSH_CONNECTION")
        .or_else(|_| std::env::var("SSH_CLIENT"))
        .ok()?;
    connection.split_whitespace().next()?.parse().ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::VecDeque;
    use tempfile::TempDir;

    pub(crate) struct Scripted {
        pub(crate) input: VecDeque<String>,
        pub(crate) output: String,
    }

    impl Scripted {
        pub(crate) fn new(lines: &[&str]) -> Self {
            Self {
                input: lines.iter().map(|line| (*line).to_string()).collect(),
                output: String::new(),
            }
        }
    }

    impl Console for Scripted {
        fn line(&mut self, prompt: &str) -> io::Result<Option<String>> {
            self.output.push_str(prompt);
            self.output.push('\n');
            Ok(self.input.pop_front())
        }

        fn secret(&mut self, prompt: &str) -> io::Result<Option<String>> {
            self.line(prompt)
        }

        fn say(&mut self, text: &str) {
            self.output.push_str(text);
            self.output.push('\n');
        }
    }

    fn layout() -> (TempDir, DirectoryLayout) {
        let tmp = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(tmp.path());
        layout.ensure_directories().expect("dirs");
        (tmp, layout)
    }

    #[tokio::test]
    async fn a_panel_is_set_up_from_typed_answers() {
        let (_tmp, layout) = layout();
        let mut console = Scripted::new(&[
            "panel-only",
            "192.0.2.10",
            "",
            "198.51.100.0/33",
            "198.51.100.0/24, 2001:db8::/48",
            "ops",
            "short",
            "a long enough passphrase",
            "a long enough passphrase",
            "",
            "",
            "",
            "",
            "http://127.0.0.1:9443",
            "",
            "",
            "y",
            "shop.example.com",
            "",
            "",
            "y",
            "y",
            "",
            "y",
            "",
        ]);

        let applied = run(
            &mut console,
            &DitchConfig::default(),
            None,
            &layout,
            &Discord::default(),
        )
        .await
        .expect("setup")
        .expect("written");

        let config = &applied.config;
        assert_eq!(config.panel.host.as_deref(), Some("192.0.2.10"));
        assert_eq!(
            config.panel.tls,
            Some(crate::config::PanelTlsConfig::SelfSigned)
        );
        assert_eq!(config.panel.admin_username, "ops");
        assert_eq!(
            config.panel.allowed_networks,
            ["198.51.100.0/24", "2001:db8::/48"]
        );
        assert!(console.output.contains("is not an address or a CIDR"));
        assert_eq!(config.cluster.worker_nodes, ["http://127.0.0.1:9443"]);
        assert_eq!(config.domains[0].domain, "shop.example.com");
        assert!(config.domains[0].uptime_monitor.enabled);
        let feeds: Vec<&str> = config
            .feeds
            .sources
            .iter()
            .map(|source| source.name.as_str())
            .collect();
        assert_eq!(feeds, ["hetrixtools", "betterstack"]);
        assert!(console.output.contains("Use at least 12 characters."));
        assert!(
            console
                .output
                .contains("An IP address takes a self-signed certificate.")
        );
        assert!(console.output.contains("== 10. Summary =="));
        assert_eq!(applied.shown_once.len(), 1, "the generated API key");
        assert!(console.input.is_empty(), "every answer was used");
    }

    #[tokio::test]
    async fn the_input_ending_cancels_the_setup() {
        let (_tmp, layout) = layout();
        let mut console = Scripted::new(&["waf-only"]);

        let err = run(
            &mut console,
            &DitchConfig::default(),
            None,
            &layout,
            &Discord::default(),
        )
        .await
        .expect_err("cancelled");
        assert!(err.contains("cancelled"));
    }

    #[test]
    fn the_terminal_qr_code_is_square() {
        let drawing = terminal_qr("otpauth://totp/DitchDDoS:admin?secret=ABC").expect("qr");
        let widths: Vec<usize> = drawing.lines().map(|line| line.chars().count()).collect();
        assert!(widths.windows(2).all(|pair| pair[0] == pair[1]));
    }
}
