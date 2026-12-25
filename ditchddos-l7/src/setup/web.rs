use super::answers::{Applied, SetupAnswers};
use super::detect::{self, Detected};
use super::write_config;
use crate::cli::OperatingMode;
use crate::cluster::files::atomic_write_private;
use crate::config::{DiscordWebhookConfig, DitchConfig, NotificationEvent, PanelTlsConfig};
use crate::layout::DirectoryLayout;
use crate::notify::{Discord, Message};
use crate::panel::auth::{LoginThrottle, random_hex};
use crate::panel::tls::{PanelCertificates, PanelTls};
use crate::panel::{CONTENT_POLICY, totp};
use crate::server::admin::{
    AdminLimits, Admission, ApiResponse, Refusal, json_response, read_body, reply,
    run_admin_listener,
};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HOST, HeaderValue, ORIGIN,
    REFERRER_POLICY, SET_COOKIE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot, watch};
use tracing::{info, warn};

pub const TOKEN_FILE: &str = "setup-token";
const TOKEN_TTL: Duration = Duration::from_secs(3600);
const SESSION_COOKIE: &str = "ditch_setup";
const REQUEST_HEADER: &str = "x-ditch-setup";
const MAX_CONNECTIONS: usize = 64;
/// Far below the total, so that one address cannot take every slot of a wizard open to the
/// Internet. A browser needs a few.
const MAX_CONNECTIONS_PER_ADDRESS: usize = 6;
/// Kept for loopback, such as an SSH tunnel, and for the address that holds the session.
const RESERVED_CONNECTIONS: usize = 16;
const MAX_BODY_BYTES: usize = 64 * 1024;
/// Lets the answer to the final request reach the browser before the listener closes.
const CLOSE_DELAY: Duration = Duration::from_millis(500);

const PAGE: &[u8] = include_bytes!("assets/setup.html");
const SCRIPT: &[u8] = include_bytes!("assets/setup.js");
/// Shared with the panel; nothing else of it is served here.
const PANEL_ASSETS: &[&str] = &[
    "css/panel.css",
    "img/chevron.svg",
    "img/logo.svg",
    "js/dom.js",
    "js/i18n.js",
    "js/ui.js",
];

#[derive(Debug, Error)]
pub enum SetupServerError {
    #[error("cannot serve the setup on `{addr}`: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    #[error("setup TLS: {0}")]
    Tls(String),

    #[error("cannot write the setup token: {0}")]
    Token(String),
}

struct Token {
    value: String,
    issued: Instant,
    used: bool,
}

struct Session {
    value: String,
    client: IpAddr,
}

struct SetupState {
    layout: DirectoryLayout,
    base: DitchConfig,
    mode_hint: Option<OperatingMode>,
    detected: Detected,
    token: Mutex<Token>,
    session: Mutex<Option<Session>>,
    throttle: LoginThrottle,
    probes: Semaphore,
    discord: Discord,
    applied: Mutex<Option<oneshot::Sender<Applied>>>,
    url_host: String,
    port: u16,
    fingerprint: String,
}

/// The browser wizard: until it is finished, this is all the node serves.
pub struct SetupServer {
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    applied: oneshot::Receiver<Applied>,
    token_file: PathBuf,
}

impl SetupServer {
    /// Boxed for the reason given at [`crate::PanelServer::start_with_options`].
    pub fn start(
        layout: &DirectoryLayout,
        bind: SocketAddr,
        base: DitchConfig,
        mode_hint: Option<OperatingMode>,
        discord: Discord,
    ) -> BoxFuture<'_, Result<Self, SetupServerError>> {
        Box::pin(Self::bind_and_spawn(layout, bind, base, mode_hint, discord))
    }

    async fn bind_and_spawn(
        layout: &DirectoryLayout,
        bind: SocketAddr,
        base: DitchConfig,
        mode_hint: Option<OperatingMode>,
        discord: Discord,
    ) -> Result<Self, SetupServerError> {
        let mut for_tls = base.clone();
        for_tls.panel.tls = Some(PanelTlsConfig::SelfSigned);
        let panel_tls = PanelTls::start(&for_tls, layout, bind, PanelCertificates::default())
            .map_err(SetupServerError::Tls)?
            .ok_or_else(|| SetupServerError::Tls("no certificate".to_string()))?;
        let acceptor = panel_tls.acceptor().map_err(SetupServerError::Tls)?;
        let fingerprint = panel_tls.fingerprint().unwrap_or_default();

        let listener = TcpListener::bind(bind)
            .await
            .map_err(|source| SetupServerError::Bind { addr: bind, source })?;
        let addr = listener
            .local_addr()
            .map_err(|source| SetupServerError::Bind { addr: bind, source })?;

        let detected = detect::detect(&base.xdp.bpf_pin_dir);
        let url_host = if bind.ip().is_unspecified() {
            detected
                .addresses
                .iter()
                .find(|ip| ip.is_ipv4())
                .map_or_else(|| "127.0.0.1".to_string(), ToString::to_string)
        } else {
            bind.ip().to_string()
        };
        let token_file = layout.base_dir().join(TOKEN_FILE);
        let (sender, applied) = oneshot::channel();
        let state = Arc::new(SetupState {
            layout: layout.clone(),
            base,
            mode_hint,
            detected,
            token: Mutex::new(Token {
                value: String::new(),
                issued: Instant::now(),
                used: true,
            }),
            session: Mutex::new(None),
            throttle: LoginThrottle::default(),
            probes: Semaphore::new(1),
            discord,
            applied: Mutex::new(Some(sender)),
            url_host,
            port: addr.port(),
            fingerprint,
        });
        state.issue_token(&token_file)?;

        let (shutdown, shutdown_rx) = watch::channel(false);
        let limits = AdminLimits {
            max_connections: MAX_CONNECTIONS,
            keep_alive: true,
            per_address: MAX_CONNECTIONS_PER_ADDRESS,
            reserved: RESERVED_CONNECTIONS,
        };
        let admission: Arc<dyn Admission> = Arc::clone(&state) as Arc<dyn Admission>;
        let handler_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let rotate = {
                let state = Arc::clone(&state);
                let token_file = token_file_for(&state.layout);
                async move {
                    loop {
                        tokio::time::sleep(TOKEN_TTL).await;
                        if let Err(err) = state.issue_token(&token_file) {
                            warn!(%err, "Cannot replace the expired setup token");
                        }
                    }
                }
            };
            tokio::select! {
                () = run_admin_listener(listener, Some(acceptor), limits, Some(admission), shutdown_rx, move |req, peer| {
                    let state = Arc::clone(&handler_state);
                    async move { state.handle(req, peer).await }
                }) => {}
                () = rotate => {}
            }
        });
        Ok(Self {
            shutdown,
            task,
            applied,
            token_file,
        })
    }

    /// Resolves once the wizard wrote its configuration, then closes the listener for good.
    pub async fn finished(self) -> Option<Applied> {
        let applied = self.applied.await.ok();
        tokio::time::sleep(CLOSE_DELAY).await;
        let _ = self.shutdown.send(true);
        self.task.abort();
        let _ = self.task.await;
        let _ = std::fs::remove_file(&self.token_file);
        applied
    }
}

fn token_file_for(layout: &DirectoryLayout) -> PathBuf {
    layout.base_dir().join(TOKEN_FILE)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenExchange {
    token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostQuery {
    host: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PostgresQuery {
    url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscordQuery {
    webhook_url: String,
}

async fn json_body<T: DeserializeOwned>(req: Request<Incoming>) -> Result<T, Refusal> {
    let bytes = read_body(req.into_body(), MAX_BODY_BYTES).await?;
    serde_json::from_slice(&bytes).map_err(Refusal::bad_request)
}

fn cookie_value<'a>(req: &'a Request<Incoming>, name: &str) -> Option<&'a str> {
    req.headers()
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| {
            let (key, value) = pair.trim().split_once('=')?;
            (key == name).then_some(value)
        })
}

/// The same rule as the panel's: a custom header, which needs a preflight nothing answers, and an
/// `Origin` matching the request's host where the browser sends one. Over HTTP/2 the host comes as
/// `:authority`, without a `Host` header.
fn is_same_origin<B>(req: &Request<B>) -> bool {
    if !req.headers().contains_key(REQUEST_HEADER) {
        return false;
    }
    let Some(origin) = req.headers().get(ORIGIN) else {
        return true;
    };
    let host = req
        .headers()
        .get(HOST)
        .and_then(|host| host.to_str().ok())
        .or_else(|| req.uri().authority().map(http::uri::Authority::as_str));
    let origin_host = origin
        .to_str()
        .ok()
        .and_then(|origin| origin.split_once("://"))
        .map(|(_, host)| host);
    origin_host.is_some() && origin_host == host
}

impl Admission for SetupState {
    fn allows(&self, _peer: IpAddr) -> bool {
        true
    }

    fn is_known(&self, peer: IpAddr) -> bool {
        self.session.lock().is_ok_and(|session| {
            session
                .as_ref()
                .is_some_and(|session| session.client == peer)
        })
    }
}

impl SetupState {
    fn issue_token(&self, file: &std::path::Path) -> Result<(), SetupServerError> {
        let value =
            random_hex(16).ok_or_else(|| SetupServerError::Token("no randomness".into()))?;
        atomic_write_private(file, format!("{value}\n").as_bytes())
            .map_err(|err| SetupServerError::Token(err.to_string()))?;
        if let Ok(mut token) = self.token.lock() {
            *token = Token {
                value,
                issued: Instant::now(),
                used: false,
            };
        }
        // The token stays out of the log, which more accounts can read than the token file.
        warn!(
            url = %format!("https://{}:{}/", self.url_host, self.port),
            fingerprint = %self.fingerprint,
            token_file = %file.display(),
            "Setup is waiting in the browser; open the URL, compare the certificate fingerprint, \
             and paste the token from the file within an hour"
        );
        Ok(())
    }

    async fn handle(&self, req: Request<Incoming>, peer: SocketAddr) -> ApiResponse {
        let path = req.uri().path().to_owned();
        let mut response = match path.strip_prefix("/api/setup/") {
            Some(route) => {
                let route = route.to_owned();
                let mut response = self.api(req, peer, &route).await;
                response
                    .headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response
            }
            None => asset(&req, &path),
        };
        let headers = response.headers_mut();
        headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CONTENT_POLICY),
        );
        headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
        response
    }

    fn has_session(&self, req: &Request<Incoming>) -> bool {
        let Some(presented) = cookie_value(req, SESSION_COOKIE) else {
            return false;
        };
        self.session
            .lock()
            .ok()
            .and_then(|session| session.as_ref().map(|session| session.value.clone()))
            .is_some_and(|expected| crate::cluster::key_matches(&expected, presented.as_bytes()))
    }

    async fn api(&self, req: Request<Incoming>, peer: SocketAddr, route: &str) -> ApiResponse {
        if *req.method() != Method::GET && !is_same_origin(&req) {
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::FORBIDDEN,
                "cross-site request refused",
            )));
        }
        if self.applied.lock().is_ok_and(|sender| sender.is_none()) {
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::GONE,
                "setup is finished",
            )));
        }
        let method = req.method().clone();
        if (&method, route) == (&Method::POST, "session") {
            return self.exchange(req, peer).await;
        }
        if !self.has_session(&req) {
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::UNAUTHORIZED,
                "open the setup link from the console or the setup-token file",
            )));
        }
        match (&method, route) {
            (&Method::GET, "state") => {
                let mut answers = SetupAnswers::from_config(&self.base, self.mode_hint);
                let admin = peer.ip().to_canonical();
                if !self.base.setup_completed
                    && answers.panel.allowed_networks.is_empty()
                    && !admin.is_loopback()
                {
                    answers.panel.allowed_networks = vec![crate::panel::own_network(admin)];
                }
                reply(Ok(json!({
                    "answers": answers,
                    "detected": self.detected,
                    "existing": self.base.setup_completed,
                    "mode_flag": self.mode_hint,
                })))
            }
            (&Method::POST, "check-host") => match json_body::<HostQuery>(req).await {
                Ok(query) => reply(Ok(detect::check_host(
                    &query.host,
                    &self.detected.addresses,
                )
                .await)),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, "test-postgres") => match json_body::<PostgresQuery>(req).await {
                Ok(query) => reply(self.probe(detect::test_postgres(&query.url)).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, "test-discord") => match json_body::<DiscordQuery>(req).await {
                Ok(query) => reply(self.probe(self.test_discord(query.webhook_url)).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, "totp") => reply(totp_setup(&self.base)),
            (&Method::POST, "apply") => match json_body::<SetupAnswers>(req).await {
                Ok(answers) => reply(self.apply(answers).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    /// The link's token works once: it becomes this browser's session, so a copy of the link
    /// found later in a log opens nothing.
    async fn exchange(&self, req: Request<Incoming>, peer: SocketAddr) -> ApiResponse {
        let client = peer.ip().to_canonical();
        let now = Instant::now();
        let presented = match json_body::<TokenExchange>(req).await {
            Ok(exchange) => exchange.token,
            Err(refused) => return reply(Err::<(), _>(refused)),
        };
        let accepted = self.token.lock().is_ok_and(|mut token| {
            let valid = !token.used
                && token.issued.elapsed() < TOKEN_TTL
                && crate::cluster::key_matches(&token.value, presented.trim().as_bytes());
            if valid {
                token.used = true;
            }
            valid
        });
        // Checked after the token, which is too long to guess: strangers who send wrong ones must
        // not keep out the operator who has the right one.
        if !accepted {
            if self.throttle.is_blocked(client, now) {
                return reply(Err::<(), _>(Refusal::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many wrong tokens; wait a minute",
                )));
            }
            self.throttle.record_failure(client, now);
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::UNAUTHORIZED,
                "this setup token is wrong, used or expired; take the newest one from the setup-token file",
            )));
        }
        let Some(session) = random_hex(32) else {
            return reply(Err::<(), _>(Refusal::internal("no randomness available")));
        };
        if let Ok(mut current) = self.session.lock() {
            *current = Some(Session {
                value: session.clone(),
                client,
            });
        }
        let cookie =
            format!("{SESSION_COOKIE}={session}; HttpOnly; Secure; SameSite=Strict; Path=/");
        let mut response = json_response(StatusCode::OK, &json!({}));
        if let Ok(cookie) = HeaderValue::from_str(&cookie) {
            response.headers_mut().insert(SET_COOKIE, cookie);
        }
        response
    }

    /// One outbound test at a time, so the wizard cannot be turned into a scanner.
    async fn probe<T>(
        &self,
        test: impl std::future::Future<Output = Result<T, String>>,
    ) -> Result<T, Refusal> {
        let Ok(_permit) = self.probes.try_acquire() else {
            return Err(Refusal::new(
                StatusCode::TOO_MANY_REQUESTS,
                "another test is still running",
            ));
        };
        test.await.map_err(Refusal::unprocessable)
    }

    async fn test_discord(&self, webhook_url: String) -> Result<serde_json::Value, String> {
        let hook = DiscordWebhookConfig {
            name: "setup".to_string(),
            webhook_url: webhook_url.trim().to_string(),
            events: NotificationEvent::ALL.to_vec(),
            domains: Vec::new(),
            mentions: Vec::new(),
            language: None,
        };
        if !crate::config::is_discord_webhook_url(&hook.webhook_url) {
            return Err("that is not a Discord webhook URL".to_string());
        }
        let message = Message {
            title: "DitchDDoS test message".to_string(),
            description: "The setup reached this channel.".to_string(),
            color: 0x0027_A0C4,
            ..Message::default()
        };
        self.discord.send_and_wait(&hook, &message).await?;
        Ok(json!({}))
    }

    async fn apply(&self, answers: SetupAnswers) -> Result<serde_json::Value, Refusal> {
        let (base, layout) = (self.base.clone(), self.layout.clone());
        let applied = tokio::task::spawn_blocking(move || {
            let applied = answers.apply(&base, &layout)?;
            write_config(&layout, &applied.config)?;
            Ok::<_, String>(applied)
        })
        .await
        .map_err(Refusal::internal)?
        .map_err(Refusal::unprocessable)?;

        let config = &applied.config;
        let next = config
            .listeners
            .panel_bind
            .parse::<SocketAddr>()
            .ok()
            .filter(|_| {
                OperatingMode::from(
                    config
                        .role
                        .map_or(crate::config::RoleMode::All, |role| role.mode),
                )
                .runs_panel()
            })
            .map(|bind| {
                let host = config
                    .panel
                    .host
                    .clone()
                    .unwrap_or_else(|| self.url_host.clone());
                format!("https://{host}:{}/", bind.port())
            });
        let body = json!({
            "shown_once": applied.shown_once,
            "notes": applied.notes,
            "panel_url": next,
        });
        info!("Setup wrote the configuration from the browser");
        if let Ok(mut sender) = self.applied.lock()
            && let Some(sender) = sender.take()
        {
            let _ = sender.send(applied);
        }
        Ok(body)
    }
}

fn totp_setup(base: &DitchConfig) -> Result<serde_json::Value, Refusal> {
    let secret = totp::new_secret().ok_or_else(|| Refusal::internal("no randomness available"))?;
    let uri = totp::otpauth_uri(&base.panel.admin_username, &secret);
    let (size, path) =
        totp::qr_path(&uri).ok_or_else(|| Refusal::internal("the QR code did not fit"))?;
    Ok(json!({ "secret": secret, "uri": uri, "qr_size": size, "qr_path": path }))
}

fn asset(req: &Request<Incoming>, path: &str) -> ApiResponse {
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return reply(Err::<(), _>(Refusal::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed",
        )));
    }
    let file = path.trim_start_matches('/');
    let (bytes, content_type): (&'static [u8], &'static str) = match file {
        "" | "index.html" => (PAGE, "text/html; charset=utf-8"),
        "js/setup.js" => (SCRIPT, "text/javascript; charset=utf-8"),
        _ if PANEL_ASSETS.contains(&file)
            || file.starts_with("vendor/")
            || file.starts_with("locales/") =>
        {
            match crate::panel::assets::find(file) {
                Some(asset) => (asset.bytes, asset.content_type),
                None => return reply(Err::<(), _>(Refusal::not_found("not found"))),
            }
        }
        _ => return reply(Err::<(), _>(Refusal::not_found("not found"))),
    };
    let mut response = Response::new(Full::new(Bytes::from_static(bytes)));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_origin_matches_the_host_over_http1_and_http2() {
        let request = |uri: &str, host: Option<&str>, origin: &str| {
            let mut builder = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(REQUEST_HEADER, "1")
                .header(ORIGIN, origin);
            if let Some(host) = host {
                builder = builder.header(HOST, host);
            }
            builder.body(()).expect("request")
        };
        let own = "https://127.0.0.1:22273";
        assert!(is_same_origin(&request(
            "/api/setup/session",
            Some("127.0.0.1:22273"),
            own
        )));
        // HTTP/2: the authority is in the URI and there is no Host header.
        assert!(is_same_origin(&request(
            "https://127.0.0.1:22273/api/setup/session",
            None,
            own
        )));
        assert!(!is_same_origin(&request(
            "https://127.0.0.1:22273/api/setup/session",
            None,
            "https://evil.example"
        )));
        assert!(!is_same_origin(&request("/api/setup/session", None, own)));
    }

    #[test]
    fn the_wizard_never_builds_html_from_strings() {
        let script = std::str::from_utf8(SCRIPT).expect("utf8");
        for forbidden in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
        ] {
            assert!(!script.contains(forbidden), "{forbidden}");
        }
        let page = std::str::from_utf8(PAGE).expect("utf8");
        assert!(!page.contains("<script>"), "no inline script under the CSP");
    }

    #[test]
    fn only_the_shared_panel_files_are_served() {
        for file in PANEL_ASSETS {
            assert!(crate::panel::assets::find(file).is_some(), "{file}");
        }
        assert!(crate::panel::assets::find("locales/index.json").is_some());
    }
}
