use super::Panel;
use super::activity::ActivityKind;
use super::api::{host_of, json_body, with_header};
use super::auth::{
    MAX_USER_SIGN_INS, SESSION_COOKIE, credential, same_text, user_credential, verify_password,
};
use crate::server::admin::{ApiResponse, Refusal, json_response, reply};
use http::header::{HeaderValue, SET_COOKIE};
use http::{Request, StatusCode};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

#[derive(Debug, Deserialize)]
struct Login {
    #[serde(default)]
    username: String,
    password: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    passkey: Option<super::passkeys::AssertionResponse>,
}

fn user_agent_of(req: &Request<Incoming>) -> String {
    req.headers()
        .get(http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

impl Panel {
    pub(super) fn session(&self, req: &Request<Incoming>) -> serde_json::Value {
        let config = self.context.engine.load();
        let signed = self.signed(req);
        let (username, user) = match &signed {
            None => (None, None),
            Some(super::api::Signed::Admin) => (Some(config.panel.admin_username.clone()), None),
            Some(super::api::Signed::User(grant)) => (
                Some(grant.token.name.clone()),
                Some(json!({
                    "permissions": grant.token.permissions,
                    "domains": grant.token.domains,
                })),
            ),
        };
        json!({
            "signed_in": signed.is_some(),
            "node_id": config.node_id,
            "mode": self.context.mode,
            "username": username,
            // Present for a user, whose panel shows only what they may use.
            "user": user,
        })
    }

    pub(super) async fn verify(&self, password: String) -> Result<bool, Refusal> {
        let stored = self.context.engine.load().panel.password_hash.clone();
        self.verify_against(&self.step_up_hashing, stored, password)
            .await
    }

    pub(super) async fn verify_against(
        &self,
        hashing: &tokio::sync::Semaphore,
        stored: Option<String>,
        password: String,
    ) -> Result<bool, Refusal> {
        let Some(stored) = stored else {
            return Ok(false);
        };
        let Ok(_permit) = hashing.try_acquire() else {
            return Err(Refusal::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many sign-in attempts at once; try again shortly",
            ));
        };
        tokio::task::spawn_blocking(move || verify_password(&stored, &password))
            .await
            .map_err(Refusal::internal)
    }

    pub(super) async fn login(&self, req: Request<Incoming>, peer: SocketAddr) -> ApiResponse {
        let client = peer.ip().to_canonical();
        let now = Instant::now();
        if self.throttle.is_blocked(client, now) {
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed attempts; wait a minute and try again",
            )));
        }

        let user_agent = user_agent_of(&req);
        let host = host_of(&req);
        let login: Login = match json_body(req).await {
            Ok(login) => login,
            Err(refusal) => return reply(Err::<(), _>(refusal)),
        };
        // One snapshot for the check and the session, so a credential change while the hash runs
        // leaves this sign-in bound to the credential it proved, which is then refused.
        let proved = self.context.engine.snapshot();
        if let Some(user) = proved
            .panel
            .users
            .iter()
            .find(|user| same_text(login.username.trim(), &user.username))
        {
            return self
                .login_user(user, login.password, client, now, &user_agent)
                .await;
        }
        let bound = credential(&proved.panel);
        // The password is checked whatever the username, so the time taken does not tell them apart.
        let username_matches = same_text(login.username.trim(), &proved.panel.admin_username);
        match self
            .verify_against(
                &self.hashing,
                proved.panel.password_hash.clone(),
                login.password,
            )
            .await
        {
            Ok(true) if username_matches => {}
            Ok(_) => {
                self.throttle.record_failure(client, now);
                self.activity.record(
                    ActivityKind::SignInFailed,
                    "Wrong username or password",
                    Vec::new(),
                );
                return reply(Err::<(), _>(Refusal::new(
                    StatusCode::UNAUTHORIZED,
                    "wrong username or password",
                )));
            }
            Err(refusal) => return reply(Err::<(), _>(refusal)),
        }

        let (totp, passkeys) = {
            let panel = &self.context.engine.load().panel;
            (panel.totp_secret.is_some(), !panel.passkeys.is_empty())
        };
        // The JSON says which second factors there are, so the page offers the right ones.
        let needed = |error: &str| {
            json_response(
                StatusCode::UNAUTHORIZED,
                &json!({
                    "error": error,
                    "totp_required": true,
                    "totp": totp,
                    "passkey": passkeys,
                }),
            )
        };
        if totp || passkeys {
            let passed = match (
                &login.passkey,
                login.code.filter(|code| !code.trim().is_empty()),
            ) {
                (Some(assertion), _) => {
                    match self
                        .check_assertion(assertion, host.as_deref(), false)
                        .await
                    {
                        Ok(()) => true,
                        Err(refusal) if refusal.0 == StatusCode::UNAUTHORIZED => false,
                        Err(refusal) => return reply(Err::<(), _>(refusal)),
                    }
                }
                (None, Some(code)) if totp => match self.second_factor(&code).await {
                    Ok(passed) => passed,
                    Err(refusal) => return reply(Err::<(), _>(refusal)),
                },
                // The password alone proves nothing here; counted so that it cannot repeat freely.
                _ => {
                    self.throttle.record_failure(client, now);
                    return needed(if totp {
                        "enter the code from your authenticator app"
                    } else {
                        "confirm with your passkey"
                    });
                }
            };
            if !passed {
                self.throttle.record_failure(client, now);
                self.activity.record(
                    ActivityKind::SignInFailed,
                    "Wrong second factor",
                    Vec::new(),
                );
                return needed("the second factor was not accepted");
            }
        }

        self.throttle.clear(client);
        let username = &proved.panel.admin_username;
        self.begin_session(
            client,
            &user_agent,
            &bound,
            None,
            format!("Signed in as {username}"),
        )
    }

    /// Users sign in with their password alone; the second factors belong to the admin account.
    async fn login_user(
        &self,
        user: &crate::config::PanelUserConfig,
        password: String,
        client: IpAddr,
        now: Instant,
        user_agent: &str,
    ) -> ApiResponse {
        // Counted by successes alone, so a stranger who tries the name cannot lock the user out.
        if self.user_sign_ins.is_over(&user.id, MAX_USER_SIGN_INS, now) {
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many sign-ins; wait a minute and try again",
            )));
        }
        let bound = user_credential(user);
        // An address outside their networks gets the answer a wrong password gets, after the same
        // hashing, so it cannot tell when it guessed right.
        let admitted = super::tokens::TokenGrant::for_user(user).admits(client);
        match self
            .verify_against(&self.hashing, Some(user.password_hash.clone()), password)
            .await
        {
            Ok(true) if !user.disabled && admitted => {}
            Ok(_) => {
                self.throttle.record_failure(client, now);
                self.activity.record(
                    ActivityKind::SignInFailed,
                    "Wrong username or password",
                    Vec::new(),
                );
                return reply(Err::<(), _>(Refusal::new(
                    StatusCode::UNAUTHORIZED,
                    "wrong username or password",
                )));
            }
            Err(refusal) => return reply(Err::<(), _>(refusal)),
        }
        // The failures of this network stay: they may be guesses at the administrator's password.
        self.user_sign_ins.count(&user.id, now);
        self.begin_session(
            client,
            user_agent,
            &bound,
            Some(&user.id),
            format!("Signed in as {} (user)", user.username),
        )
    }

    pub(super) fn passkey_sign_in_options(
        &self,
        req: &Request<Incoming>,
        peer: SocketAddr,
    ) -> Result<serde_json::Value, Refusal> {
        let client = peer.ip().to_canonical();
        if self.throttle.is_blocked(client, Instant::now()) {
            return Err(Refusal::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed attempts; wait a minute and try again",
            ));
        }
        self.passkey_request_options(host_of(req).as_deref(), client)
    }

    /// Without the password, so only a passkey that checked a PIN or biometric itself will do.
    pub(super) async fn login_with_passkey(
        &self,
        req: Request<Incoming>,
        peer: SocketAddr,
    ) -> ApiResponse {
        let client = peer.ip().to_canonical();
        let now = Instant::now();
        if self.throttle.is_blocked(client, now) {
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed attempts; wait a minute and try again",
            )));
        }
        let user_agent = user_agent_of(&req);
        let host = host_of(&req);
        let assertion: super::passkeys::AssertionResponse = match json_body(req).await {
            Ok(assertion) => assertion,
            Err(refusal) => return reply(Err::<(), _>(refusal)),
        };
        let proved = self.context.engine.snapshot();
        let bound = credential(&proved.panel);
        if let Err(refusal) = self
            .check_assertion(&assertion, host.as_deref(), true)
            .await
        {
            if refusal.0 == StatusCode::UNAUTHORIZED {
                self.throttle.record_failure(client, now);
                self.activity.record(
                    ActivityKind::SignInFailed,
                    "Passkey not accepted",
                    Vec::new(),
                );
            }
            return reply(Err::<(), _>(refusal));
        }
        self.throttle.clear(client);
        let username = &proved.panel.admin_username;
        self.begin_session(
            client,
            &user_agent,
            &bound,
            None,
            format!("Signed in as {username} with a passkey"),
        )
    }

    /// `bound` is the credential the sign-in proved, read before its checks began.
    fn begin_session(
        &self,
        client: IpAddr,
        user_agent: &str,
        bound: &[u8],
        user: Option<&str>,
        summary: String,
    ) -> ApiResponse {
        let config = self.context.engine.load();
        let current = match user {
            None => Some(credential(&config.panel)),
            Some(id) => config
                .panel
                .users
                .iter()
                .find(|user| user.id == id && !user.disabled)
                .map(user_credential),
        };
        if current.as_deref() != Some(bound) {
            return reply(Err::<(), _>(Refusal::new(
                StatusCode::UNAUTHORIZED,
                "the username or password changed while signing in",
            )));
        }
        self.activity
            .record(ActivityKind::SignIn, summary, Vec::new());
        let ttl = Duration::from_secs(config.panel.session_ttl_secs.max(60));
        let Some(token) = self.sessions.create_for(
            ttl,
            bound,
            Some(client),
            user_agent,
            user.map(str::to_owned),
        ) else {
            return reply(Err::<(), _>(Refusal::internal("no randomness available")));
        };

        let secure = if self.secure_cookies { "; Secure" } else { "" };
        let cookie = format!(
            "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{secure}",
            ttl.as_secs()
        );
        match HeaderValue::from_str(&cookie) {
            Ok(cookie) => with_header(
                json_response(StatusCode::OK, &json!({})),
                SET_COOKIE,
                cookie,
            ),
            Err(err) => reply(Err::<(), _>(Refusal::internal(err))),
        }
    }
}
