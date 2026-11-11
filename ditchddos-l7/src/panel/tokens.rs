use super::Panel;
use super::auth::{random_hex, same_text};
use crate::cluster::sha256_hex;
use crate::config::{ApiTokenConfig, ApiTokenScope, MAX_API_TOKENS, PanelConfig};
use crate::server::admin::Refusal;
use http::header::AUTHORIZATION;
use http::{Method, Request, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const PREFIX: &str = "ddp_";
const ID_BYTES: usize = 6;
const SECRET_BYTES: usize = 32;
const MAX_NAME_CHARS: usize = 64;
const MAX_LIFETIME_DAYS: u64 = 3650;

/// Routes no token reaches: with them a stolen token could mint more tokens or lock the owner out.
const ACCOUNT_ROUTES: &[&str] = &["account", "password", "login", "logout", "session"];

pub(super) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// What a request presented in `Authorization`, before anything is checked.
pub(super) fn presented<B>(req: &Request<B>) -> Option<&str> {
    let value = req.headers().get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|token| token.starts_with(PREFIX))
}

fn split(token: &str) -> Option<(&str, &str)> {
    token.strip_prefix(PREFIX)?.split_once('.')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TokenGrant {
    pub(super) id: String,
    pub(super) scope: ApiTokenScope,
}

/// Every stored digest is compared, so the time taken says nothing about which id exists.
pub(super) fn verify(panel: &PanelConfig, token: &str, now: u64) -> Option<TokenGrant> {
    let (id, secret) = split(token)?;
    let digest = sha256_hex(secret.as_bytes());
    let mut grant = None;
    for stored in &panel.api_tokens {
        let matches = same_text(&digest, &stored.digest) & same_text(id, &stored.id);
        if matches && stored.expires.is_none_or(|expires| now < expires) {
            grant = Some(TokenGrant {
                id: stored.id.clone(),
                scope: stored.scope,
            });
        }
    }
    grant
}

/// Why a valid token may still not make this request, if it may not.
pub(super) fn refusal(grant: &TokenGrant, method: &Method, parts: &[&str]) -> Option<Refusal> {
    if parts
        .first()
        .is_some_and(|first| ACCOUNT_ROUTES.contains(first))
    {
        return Some(Refusal::new(
            StatusCode::FORBIDDEN,
            "API tokens cannot use account routes; sign in to the panel instead",
        ));
    }
    let reads = matches!(*method, Method::GET | Method::HEAD);
    (grant.scope == ApiTokenScope::Read && !reads).then(|| {
        Refusal::new(
            StatusCode::FORBIDDEN,
            "this token is read-only; create a token with write access to change settings",
        )
    })
}

#[derive(Default)]
pub(super) struct TokenUse {
    last_used: Mutex<HashMap<String, u64>>,
}

impl TokenUse {
    pub(super) fn record(&self, id: &str) {
        if let Ok(mut used) = self.last_used.lock() {
            used.insert(id.to_owned(), unix_now());
        }
    }

    fn last(&self, id: &str) -> Option<u64> {
        self.last_used.lock().ok()?.get(id).copied()
    }

    fn forget(&self, id: &str) {
        if let Ok(mut used) = self.last_used.lock() {
            used.remove(id);
        }
    }
}

#[derive(Debug, Serialize)]
pub(super) struct TokenView {
    id: String,
    name: String,
    scope: ApiTokenScope,
    created: u64,
    expires: Option<u64>,
    expired: bool,
    /// Since this process started, as uses are not written to disk.
    last_used: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewToken {
    name: String,
    #[serde(default)]
    scope: ApiTokenScope,
    /// `None` never expires.
    #[serde(default)]
    expires_in_days: Option<u64>,
    password: String,
}

impl Panel {
    pub(super) fn api_tokens(&self) -> Vec<TokenView> {
        let now = unix_now();
        self.context
            .engine
            .load()
            .panel
            .api_tokens
            .iter()
            .map(|token| TokenView {
                id: token.id.clone(),
                name: token.name.clone(),
                scope: token.scope,
                created: token.created,
                expires: token.expires,
                expired: token.expires.is_some_and(|expires| now >= expires),
                last_used: self.token_use.last(&token.id),
            })
            .collect()
    }

    pub(super) async fn create_api_token(
        &self,
        request: NewToken,
    ) -> Result<serde_json::Value, Refusal> {
        self.require_password(request.password).await?;
        let name = request.name.trim().to_owned();
        if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
            return Err(Refusal::unprocessable(format!(
                "name the token in 1 to {MAX_NAME_CHARS} characters"
            )));
        }
        let created = unix_now();
        let expires = match request.expires_in_days {
            None => None,
            Some(days @ 1..=MAX_LIFETIME_DAYS) => Some(created + days * 86_400),
            Some(_) => {
                return Err(Refusal::unprocessable(format!(
                    "a token lasts 1 to {MAX_LIFETIME_DAYS} days, or never expires"
                )));
            }
        };
        let (Some(id), Some(secret)) = (random_hex(ID_BYTES), random_hex(SECRET_BYTES)) else {
            return Err(Refusal::internal("no randomness available"));
        };
        let stored = ApiTokenConfig {
            id: id.clone(),
            name,
            digest: sha256_hex(secret.as_bytes()),
            scope: request.scope,
            created,
            expires,
        };
        self.edit_config_noted(
            Some(format!("Created API token {}", stored.name)),
            move |config| {
                if config.panel.api_tokens.len() >= MAX_API_TOKENS {
                    return Err(Refusal::new(
                        StatusCode::CONFLICT,
                        format!("there are already {MAX_API_TOKENS} tokens; revoke one first"),
                    ));
                }
                config.panel.api_tokens.push(stored);
                Ok(())
            },
        )
        .await?;
        Ok(json!({
            "token": format!("{PREFIX}{id}.{secret}"),
            "tokens": self.api_tokens(),
        }))
    }

    pub(super) async fn revoke_api_token(&self, id: &str) -> Result<serde_json::Value, Refusal> {
        let target = id.to_owned();
        let name = self
            .context
            .engine
            .load()
            .panel
            .api_tokens
            .iter()
            .find(|token| token.id == target)
            .map(|token| token.name.clone())
            .ok_or_else(|| Refusal::not_found("no token with that id"))?;
        self.edit_config_noted(Some(format!("Revoked API token {name}")), move |config| {
            config.panel.api_tokens.retain(|token| token.id != target);
            Ok(())
        })
        .await?;
        self.token_use.forget(id);
        Ok(json!({ "tokens": self.api_tokens() }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn panel_with(scope: ApiTokenScope, expires: Option<u64>) -> PanelConfig {
        PanelConfig {
            api_tokens: vec![ApiTokenConfig {
                id: "a1b2c3".to_string(),
                name: "ci".to_string(),
                digest: sha256_hex(b"secret"),
                scope,
                created: 1,
                expires,
            }],
            ..PanelConfig::default()
        }
    }

    #[test]
    fn only_the_exact_token_is_accepted() {
        let panel = panel_with(ApiTokenScope::Read, None);

        assert!(verify(&panel, "ddp_a1b2c3.secret", 10).is_some());
        assert!(verify(&panel, "ddp_a1b2c3.secreT", 10).is_none());
        assert!(verify(&panel, "ddp_ffffff.secret", 10).is_none());
        assert!(verify(&panel, "a1b2c3.secret", 10).is_none());
        assert!(verify(&panel, "ddp_a1b2c3", 10).is_none());
    }

    #[test]
    fn an_expired_token_stops_working() {
        let panel = panel_with(ApiTokenScope::Write, Some(100));

        assert!(verify(&panel, "ddp_a1b2c3.secret", 99).is_some());
        assert!(verify(&panel, "ddp_a1b2c3.secret", 100).is_none());
    }

    #[test]
    fn read_tokens_only_read_and_no_token_touches_the_account() {
        let read = TokenGrant {
            id: "a".to_string(),
            scope: ApiTokenScope::Read,
        };
        let write = TokenGrant {
            id: "a".to_string(),
            scope: ApiTokenScope::Write,
        };

        assert!(refusal(&read, &Method::GET, &["domains"]).is_none());
        assert!(refusal(&read, &Method::PUT, &["domains", "a.example"]).is_some());
        assert!(refusal(&write, &Method::PUT, &["domains", "a.example"]).is_none());
        assert!(refusal(&write, &Method::POST, &["account", "tokens"]).is_some());
        assert!(refusal(&write, &Method::GET, &["account"]).is_some());
        assert!(refusal(&write, &Method::POST, &["password"]).is_some());
    }

    #[test]
    fn only_bearer_tokens_with_the_prefix_count() {
        let request = |value: &str| {
            Request::builder()
                .header(AUTHORIZATION, value)
                .body(())
                .expect("request")
        };

        assert_eq!(presented(&request("Bearer ddp_x.y")), Some("ddp_x.y"));
        assert_eq!(presented(&request("bearer ddp_x.y")), Some("ddp_x.y"));
        assert_eq!(presented(&request("Bearer other")), None);
        assert_eq!(presented(&request("Basic ddp_x.y")), None);
    }
}
