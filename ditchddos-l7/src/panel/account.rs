use super::INITIAL_PASSWORD_FILE;
use super::Panel;
use super::activity::ActivityKind;
use super::api::{host_of, json_body, session_token, with_header};
use super::auth::{MIN_PASSWORD_CHARS, credential, hash_password};
use super::totp::{
    ISSUER, decode_secret, is_recovery_digest, new_secret, otpauth_uri, qr_path, recovery_codes,
    recovery_digest, verify,
};
use crate::config::{PanelAppearance, PanelConfig};
use crate::server::admin::Refusal;
use crate::server::admin::{ApiResponse, json_response, reply};
use http::StatusCode;
use http::header::{HeaderValue, SET_COOKIE};
use http::{Method, Request};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long a secret shown for scanning waits for its first code.
const PENDING_TTL: Duration = Duration::from_secs(10 * 60);

pub(crate) fn validate_panel_secrets(panel: &PanelConfig) -> Result<(), String> {
    if let Some(secret) = &panel.totp_secret
        && decode_secret(secret).is_none()
    {
        return Err("panel.totp_secret is not a base32 secret of at least 80 bits".to_string());
    }
    if !panel
        .totp_recovery_codes
        .iter()
        .all(|code| is_recovery_digest(code))
    {
        return Err("panel.totp_recovery_codes must hold SHA-256 digests".to_string());
    }
    super::passkeys::validate_passkeys(panel)
}

struct Pending {
    secret: String,
    created: Instant,
}

#[derive(Default)]
pub(super) struct TotpState {
    pending: Mutex<Option<Pending>>,
    /// The last step a code was accepted for, so that no code works twice.
    last_step: Mutex<Option<u64>>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[derive(Debug, Serialize)]
pub(super) struct AccountView {
    username: String,
    totp_enabled: bool,
    recovery_codes_left: usize,
    appearance: PanelAppearance,
    passkeys: Vec<super::passkeys::PasskeyView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UsernameChange {
    username: String,
    password: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PasswordOnly {
    password: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CodeOnly {
    code: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PasswordAndCode {
    password: String,
    code: String,
}

#[derive(Debug, Serialize)]
pub(super) struct TotpSetup {
    secret: String,
    uri: String,
    qr_size: i32,
    qr_path: String,
}

impl Panel {
    pub(super) fn account(&self) -> AccountView {
        let config = self.context.engine.load();
        AccountView {
            username: config.panel.admin_username.clone(),
            totp_enabled: config.panel.totp_secret.is_some(),
            recovery_codes_left: config.panel.totp_recovery_codes.len(),
            appearance: config.panel.appearance.clone(),
            passkeys: super::passkeys::views(&config.panel),
        }
    }

    pub(super) async fn save_appearance(
        &self,
        appearance: PanelAppearance,
    ) -> Result<PanelAppearance, Refusal> {
        let applied = self
            .edit_config(move |config| {
                config.panel.appearance = appearance;
                Ok(())
            })
            .await?;
        Ok(applied.panel.appearance.clone())
    }

    pub(super) async fn require_password(&self, password: String) -> Result<(), Refusal> {
        if self.verify(password).await? {
            Ok(())
        } else {
            Err(Refusal::new(StatusCode::FORBIDDEN, "the password is wrong"))
        }
    }

    /// A code from the authenticator, or an unused recovery code, which is then spent.
    pub(super) async fn second_factor(&self, code: &str) -> Result<bool, Refusal> {
        let Some(secret) = self.context.engine.load().panel.totp_secret.clone() else {
            return Ok(true);
        };
        {
            let mut last = self
                .totp
                .last_step
                .lock()
                .map_err(|_| Refusal::internal("TOTP state poisoned"))?;
            if let Some(step) = verify(&secret, code, unix_now(), *last) {
                *last = Some(step);
                return Ok(true);
            }
        }
        let digest = recovery_digest(code);
        if !self
            .context
            .engine
            .load()
            .panel
            .totp_recovery_codes
            .contains(&digest)
        {
            return Ok(false);
        }
        let mut spent = false;
        let spent_flag = &mut spent;
        self.edit_config(move |config| {
            let codes = &mut config.panel.totp_recovery_codes;
            let before = codes.len();
            codes.retain(|stored| *stored != digest);
            *spent_flag = codes.len() < before;
            Ok(())
        })
        .await?;
        Ok(spent)
    }

    pub(super) async fn change_username(
        &self,
        change: UsernameChange,
    ) -> Result<serde_json::Value, Refusal> {
        self.require_password(change.password).await?;
        let username = change.username.trim().to_owned();
        self.edit_config(move |config| {
            // Sign-in looks the name up among the users first, so a shared name would lock the
            // admin out.
            let wanted = username.to_lowercase();
            if let Some(user) = config
                .panel
                .users
                .iter()
                .find(|user| user.username.to_lowercase() == wanted)
            {
                return Err(Refusal::new(
                    StatusCode::CONFLICT,
                    format!("the name {} belongs to a panel user", user.username),
                ));
            }
            config.panel.admin_username = username;
            Ok(())
        })
        .await?;
        self.sessions.end_all();
        Ok(json!({}))
    }

    pub(super) async fn begin_totp(&self, request: PasswordOnly) -> Result<TotpSetup, Refusal> {
        self.require_password(request.password).await?;
        let config = self.context.engine.load();
        if config.panel.totp_secret.is_some() {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "two-factor sign-in is already on; turn it off first",
            ));
        }
        let secret = new_secret().ok_or_else(|| Refusal::internal("no randomness available"))?;
        let uri = otpauth_uri(&config.panel.admin_username, &secret);
        let (qr_size, qr_path) =
            qr_path(&uri).ok_or_else(|| Refusal::internal("the QR code did not fit"))?;
        *self
            .totp
            .pending
            .lock()
            .map_err(|_| Refusal::internal("TOTP state poisoned"))? = Some(Pending {
            secret: secret.clone(),
            created: Instant::now(),
        });
        Ok(TotpSetup {
            secret,
            uri,
            qr_size,
            qr_path,
        })
    }

    /// Takes the first code from the new secret, so that a mistyped scan never locks anyone out.
    pub(super) async fn enable_totp(
        &self,
        request: CodeOnly,
    ) -> Result<serde_json::Value, Refusal> {
        let secret = {
            let mut pending = self
                .totp
                .pending
                .lock()
                .map_err(|_| Refusal::internal("TOTP state poisoned"))?;
            let fresh = pending
                .as_ref()
                .filter(|pending| pending.created.elapsed() < PENDING_TTL)
                .map(|pending| pending.secret.clone());
            let Some(secret) = fresh else {
                *pending = None;
                return Err(Refusal::new(
                    StatusCode::CONFLICT,
                    "start the setup again; the code shown has expired",
                ));
            };
            let step = verify(&secret, &request.code, unix_now(), None).ok_or_else(|| {
                Refusal::unprocessable("that code does not match; check the device's clock")
            })?;
            *pending = None;
            if let Ok(mut last) = self.totp.last_step.lock() {
                *last = Some(step);
            }
            secret
        };

        let codes = recovery_codes().ok_or_else(|| Refusal::internal("no randomness available"))?;
        let digests: Vec<String> = codes.iter().map(|code| recovery_digest(code)).collect();
        self.edit_config(move |config| {
            config.panel.totp_secret = Some(secret);
            config.panel.totp_recovery_codes = digests;
            Ok(())
        })
        .await?;
        Ok(json!({ "issuer": ISSUER, "recovery_codes": codes }))
    }

    /// Replaces every recovery code, which a stolen or nearly used-up sheet calls for.
    pub(super) async fn regenerate_recovery_codes(
        &self,
        request: PasswordAndCode,
    ) -> Result<serde_json::Value, Refusal> {
        self.require_password(request.password).await?;
        if self.context.engine.load().panel.totp_secret.is_none() {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "recovery codes come with two-factor sign-in, which is off",
            ));
        }
        if !self.second_factor(&request.code).await? {
            return Err(Refusal::new(StatusCode::FORBIDDEN, "the code is wrong"));
        }
        let codes = recovery_codes().ok_or_else(|| Refusal::internal("no randomness available"))?;
        let digests: Vec<String> = codes.iter().map(|code| recovery_digest(code)).collect();
        self.edit_config(move |config| {
            config.panel.totp_recovery_codes = digests;
            Ok(())
        })
        .await?;
        Ok(json!({ "issuer": ISSUER, "recovery_codes": codes }))
    }

    pub(super) async fn disable_totp(
        &self,
        request: PasswordAndCode,
    ) -> Result<serde_json::Value, Refusal> {
        self.require_password(request.password).await?;
        if !self.second_factor(&request.code).await? {
            return Err(Refusal::new(StatusCode::FORBIDDEN, "the code is wrong"));
        }
        self.edit_config(|config| {
            config.panel.totp_secret = None;
            config.panel.totp_recovery_codes.clear();
            Ok(())
        })
        .await?;
        Ok(json!({}))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordBody {
    password: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordChange {
    current: String,
    new: String,
    /// Someone who had the old password may have registered a passkey, which signs in without it.
    #[serde(default)]
    end_passkeys: bool,
    #[serde(default)]
    end_tokens: bool,
}

impl Panel {
    /// Boxed apart from `signed_in_route`: a debug build gives one `match` a poll frame holding every
    /// arm's temporaries, and together they overflow the 2 MiB stack of a test thread.
    pub(super) async fn account_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
        peer: SocketAddr,
        grant: Option<&super::tokens::TokenGrant>,
    ) -> ApiResponse {
        // `tokens::refusal` lets a user reach only these.
        if let Some(id) = grant.and_then(super::tokens::TokenGrant::user) {
            return match (method, parts) {
                (&Method::POST, ["logout"]) => self.logout(&req),
                (&Method::POST, ["password"]) => reply(self.change_own_password(id, req).await),
                (&Method::GET, ["account"]) => reply(self.own_account(id)),
                _ => reply(Err::<(), _>(Refusal::new(
                    StatusCode::FORBIDDEN,
                    "only the panel's admin may do this",
                ))),
            };
        }
        match (method, parts) {
            (&Method::POST, ["logout"]) => self.logout(&req),
            (&Method::POST, ["password"]) => reply(self.change_password(req).await),
            (&Method::GET, ["account"]) => reply(Ok(self.account())),
            (&Method::PUT, ["account", "username"]) => match json_body(req).await {
                Ok(change) => reply(self.change_username(change).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::GET, ["account", "tokens"]) => reply(Ok::<_, Refusal>(self.api_tokens())),
            (&Method::POST, ["account", "tokens"]) => match json_body(req).await {
                Ok(request) => reply(self.create_api_token(request).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["account", "tokens", id]) => match json_body(req).await {
                Ok(change) => reply(self.change_api_token(id, change).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::DELETE, ["account", "tokens", id]) => reply(self.revoke_api_token(id).await),
            (&Method::PUT, ["account", "appearance"]) => match json_body(req).await {
                Ok(appearance) => reply(self.save_appearance(appearance).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["account", "totp", "setup"]) => match json_body(req).await {
                Ok(request) => reply(self.begin_totp(request).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["account", "totp", "enable"]) => match json_body(req).await {
                Ok(request) => reply(self.enable_totp(request).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["account", "totp", "disable"]) => match json_body(req).await {
                Ok(request) => reply(self.disable_totp(request).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["account", "totp", "recovery-codes"]) => match json_body(req).await {
                Ok(request) => reply(self.regenerate_recovery_codes(request).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::POST, ["account", "passkeys", "options"]) => {
                let host = host_of(&req);
                match json_body::<PasswordBody>(req).await {
                    Ok(body) => reply(
                        self.passkey_creation_options(
                            body.password,
                            host.as_deref(),
                            peer.ip().to_canonical(),
                        )
                        .await,
                    ),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::POST, ["account", "passkeys"]) => {
                let host = host_of(&req);
                match json_body(req).await {
                    Ok(registration) => {
                        reply(self.register_passkey(registration, host.as_deref()).await)
                    }
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::POST, ["account", "passkeys", id, "remove"]) => {
                let id = (*id).to_owned();
                match json_body::<PasswordBody>(req).await {
                    Ok(body) => reply(self.remove_passkey(&id, body.password).await),
                    Err(refused) => reply(Err::<(), _>(refused)),
                }
            }
            (&Method::GET, ["account", "sessions"]) => {
                let current = session_token(&req).map(str::to_owned);
                reply(Ok::<_, Refusal>(self.account_sessions(current.as_deref())))
            }
            (&Method::DELETE, ["account", "sessions", id]) => reply(self.end_session(id)),
            (&Method::POST, ["account", "sessions", "end-all"]) => {
                reply(Ok::<_, Refusal>(self.end_all_sessions()))
            }
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    fn logout(&self, req: &Request<Incoming>) -> ApiResponse {
        if let Some(token) = session_token(req) {
            self.sessions.end(token);
        }
        self.activity
            .record(ActivityKind::SignOut, "Signed out", Vec::new());
        with_header(
            json_response(StatusCode::OK, &json!({})),
            SET_COOKIE,
            HeaderValue::from_static("ditch_panel=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
        )
    }

    async fn change_password(&self, req: Request<Incoming>) -> Result<serde_json::Value, Refusal> {
        let change: PasswordChange = json_body(req).await?;
        if change.new.chars().count() < MIN_PASSWORD_CHARS {
            return Err(Refusal::unprocessable(format!(
                "use at least {MIN_PASSWORD_CHARS} characters"
            )));
        }
        if !self.verify(change.current).await? {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "the current password is wrong",
            ));
        }

        let (end_passkeys, end_tokens) = (change.end_passkeys, change.end_tokens);
        let hash = tokio::task::spawn_blocking(move || hash_password(&change.new))
            .await
            .map_err(Refusal::internal)?
            .ok_or_else(|| Refusal::internal("no randomness available"))?;
        self.edit_config(move |config| {
            config.panel.password_hash = Some(hash);
            if end_passkeys {
                config.panel.passkeys.clear();
            }
            if end_tokens {
                config.panel.api_tokens.clear();
            }
            Ok(())
        })
        .await?;

        // Anyone holding the old password may hold a session too.
        self.sessions.end_all();
        let _ = std::fs::remove_file(self.context.layout.base_dir().join(INITIAL_PASSWORD_FILE));
        Ok(json!({}))
    }

    fn account_sessions(&self, current: Option<&str>) -> serde_json::Value {
        let bound = credential(&self.context.engine.load().panel);
        json!({ "sessions": self.sessions.list(current, &bound) })
    }

    fn end_session(&self, id: &str) -> Result<serde_json::Value, Refusal> {
        if !self.sessions.end_by_id(id) {
            return Err(Refusal::not_found("no such session"));
        }
        self.activity
            .record(ActivityKind::Sessions, "Signed out one session", Vec::new());
        Ok(json!({}))
    }

    fn end_all_sessions(&self) -> serde_json::Value {
        self.sessions.end_all();
        self.activity.record(
            ActivityKind::Sessions,
            "Signed out every session",
            Vec::new(),
        );
        json!({})
    }
}
