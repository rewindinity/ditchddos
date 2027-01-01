//! People besides the admin who sign in to the panel. Only the admin's session reaches these
//! routes: API tokens and the users themselves are refused before them.

use super::Panel;
use super::api::json_body;
use super::auth::{MAX_WRONG_CURRENT_PASSWORDS, MIN_PASSWORD_CHARS, hash_password, random_hex};
use super::tokens::{Shape, shape, unix_now};
use crate::config::{ApiPermissions, MAX_PANEL_USERS, PanelUserConfig};
use crate::server::admin::{ApiResponse, Refusal, reply};
use http::{Method, Request, StatusCode};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::Instant;

const ID_BYTES: usize = 6;

#[derive(Debug, Serialize)]
pub(super) struct UserView {
    id: String,
    username: String,
    permissions: ApiPermissions,
    domains: Vec<String>,
    networks: Vec<String>,
    disabled: bool,
    created: u64,
}

impl UserView {
    fn of(user: &PanelUserConfig) -> Self {
        Self {
            id: user.id.clone(),
            username: user.username.clone(),
            permissions: user.permissions.clone(),
            domains: user.domains.clone(),
            networks: user.networks.clone(),
            disabled: user.disabled,
            created: user.created,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewUser {
    username: String,
    password: String,
    permissions: ApiPermissions,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    networks: Vec<String>,
    /// The admin's own password, as for a new API token.
    admin_password: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UserChange {
    username: String,
    permissions: ApiPermissions,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    networks: Vec<String>,
    #[serde(default)]
    disabled: bool,
    /// A new password for them; it needs `admin_password`.
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    admin_password: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnPassword {
    current: String,
    new: String,
}

fn check_password(password: &str) -> Result<(), Refusal> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(Refusal::unprocessable(format!(
            "use at least {MIN_PASSWORD_CHARS} characters"
        )));
    }
    Ok(())
}

/// The name, permissions, domains and networks, checked as the token form checks them.
fn shaped(
    username: &str,
    permissions: &ApiPermissions,
    domains: Vec<String>,
    networks: Vec<String>,
) -> Result<Shape, Refusal> {
    PanelUserConfig::check_username(username.trim()).map_err(Refusal::unprocessable)?;
    shape(username, permissions, domains, networks).map_err(|refused| {
        // The token form's wording names a token.
        Refusal::new(refused.0, refused.1.replace("the token", "the user"))
    })
}

async fn hashed(password: String) -> Result<String, Refusal> {
    tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(Refusal::internal)?
        .ok_or_else(|| Refusal::internal("no randomness available"))
}

fn taken(username: &str) -> Refusal {
    Refusal::new(
        StatusCode::CONFLICT,
        format!("the name {username} is taken by the admin or another user"),
    )
}

impl Panel {
    pub(super) async fn users_route(
        &self,
        method: &Method,
        parts: &[&str],
        req: Request<Incoming>,
    ) -> ApiResponse {
        match (method, parts) {
            (&Method::GET, ["account", "users"]) => reply(Ok::<_, Refusal>(self.users())),
            (&Method::POST, ["account", "users"]) => match json_body(req).await {
                Ok(user) => reply(self.create_user(user).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::PUT, ["account", "users", id]) => match json_body(req).await {
                Ok(change) => reply(self.change_user(id, change).await),
                Err(refused) => reply(Err::<(), _>(refused)),
            },
            (&Method::DELETE, ["account", "users", id]) => reply(self.delete_user(id).await),
            _ => reply(Err::<(), _>(Refusal::not_found("unknown route"))),
        }
    }

    fn users(&self) -> Vec<UserView> {
        let config = self.context.engine.load();
        config.panel.users.iter().map(UserView::of).collect()
    }

    async fn create_user(&self, request: NewUser) -> Result<UserView, Refusal> {
        self.require_password(request.admin_password).await?;
        check_password(&request.password)?;
        let Shape {
            name,
            domains,
            networks,
        } = shaped(
            &request.username,
            &request.permissions,
            request.domains,
            request.networks,
        )?;
        let id =
            random_hex(ID_BYTES).ok_or_else(|| Refusal::internal("no randomness available"))?;
        let user = PanelUserConfig {
            id,
            username: name,
            password_hash: hashed(request.password).await?,
            permissions: request.permissions,
            domains,
            networks,
            disabled: false,
            created: unix_now(),
        };
        let view = UserView::of(&user);
        let note = format!("Added panel user {}", user.username);
        self.edit_config_noted(Some(note), move |config| {
            if config.panel.users.len() >= MAX_PANEL_USERS {
                return Err(Refusal::unprocessable(format!(
                    "the panel holds at most {MAX_PANEL_USERS} users"
                )));
            }
            if is_taken(config, &user.username, None) {
                return Err(taken(&user.username));
            }
            config.panel.users.push(user);
            Ok(())
        })
        .await?;
        Ok(view)
    }

    async fn change_user(&self, id: &str, change: UserChange) -> Result<UserView, Refusal> {
        let Shape {
            name,
            domains,
            networks,
        } = shaped(
            &change.username,
            &change.permissions,
            change.domains,
            change.networks,
        )?;
        let password_hash = match change.password {
            Some(password) => {
                let admin = change.admin_password.unwrap_or_default();
                self.require_password(admin).await?;
                check_password(&password)?;
                Some(hashed(password).await?)
            }
            None => None,
        };
        let (id, permissions, disabled) = (id.to_owned(), change.permissions, change.disabled);
        let mut view = None;
        let result = &mut view;
        let note = format!("Changed panel user {name}");
        self.edit_config_noted(Some(note), move |config| {
            if is_taken(config, &name, Some(&id)) {
                return Err(taken(&name));
            }
            let user = config
                .panel
                .users
                .iter_mut()
                .find(|user| user.id == id)
                .ok_or_else(|| Refusal::not_found("no user with that id"))?;
            user.username = name;
            user.permissions = permissions;
            user.domains = domains;
            user.networks = networks;
            user.disabled = disabled;
            if let Some(hash) = password_hash {
                user.password_hash = hash;
            }
            *result = Some(UserView::of(user));
            Ok(())
        })
        .await?;
        let view = view.ok_or_else(|| Refusal::internal("the user went missing"))?;
        // Their grant is read from the configuration on every request, so the change already
        // holds; a disabled user's sessions are dropped as well, not only refused.
        if view.disabled {
            self.sessions.end_user(&view.id);
        }
        Ok(view)
    }

    async fn delete_user(&self, id: &str) -> Result<serde_json::Value, Refusal> {
        let id = id.to_owned();
        let name = self
            .context
            .engine
            .load()
            .panel
            .users
            .iter()
            .find(|user| user.id == id)
            .map(|user| user.username.clone())
            .ok_or_else(|| Refusal::not_found("no user with that id"))?;
        let gone = id.clone();
        self.edit_config_noted(Some(format!("Removed panel user {name}")), move |config| {
            config.panel.users.retain(|user| user.id != gone);
            Ok(())
        })
        .await?;
        self.sessions.end_user(&id);
        Ok(json!({}))
    }

    /// What a signed-in user sees of their own account.
    pub(super) fn own_account(&self, id: &str) -> Result<serde_json::Value, Refusal> {
        let config = self.context.engine.load();
        let user = config
            .panel
            .users
            .iter()
            .find(|user| user.id == id)
            .ok_or_else(|| Refusal::not_found("no user with that id"))?;
        Ok(json!({
            "username": user.username,
            "user": true,
            "permissions": user.permissions,
            "domains": user.domains,
            "networks": user.networks,
        }))
    }

    /// Their other sessions end with the old password; this one is kept on a fresh session.
    pub(super) async fn change_own_password(
        &self,
        id: &str,
        req: Request<Incoming>,
    ) -> Result<serde_json::Value, Refusal> {
        let change: OwnPassword = json_body(req).await?;
        check_password(&change.new)?;
        let now = Instant::now();
        if self
            .user_wrong_passwords
            .is_over(id, MAX_WRONG_CURRENT_PASSWORDS, now)
        {
            return Err(Refusal::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed attempts; wait a minute and try again",
            ));
        }
        let stored = self
            .context
            .engine
            .load()
            .panel
            .users
            .iter()
            .find(|user| user.id == id)
            .map(|user| user.password_hash.clone())
            .ok_or_else(|| Refusal::not_found("no user with that id"))?;
        if !self
            .verify_against(&self.user_step_up_hashing, Some(stored), change.current)
            .await?
        {
            self.user_wrong_passwords.count(id, now);
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "the current password is wrong",
            ));
        }
        let hash = hashed(change.new).await?;
        let owner = id.to_owned();
        self.edit_config_noted(Some("Changed own password".to_owned()), move |config| {
            let user = config
                .panel
                .users
                .iter_mut()
                .find(|user| user.id == owner)
                .ok_or_else(|| Refusal::not_found("no user with that id"))?;
            user.password_hash = hash;
            Ok(())
        })
        .await?;
        self.sessions.end_user(id);
        Ok(json!({ "signed_out": true }))
    }
}

/// Names are compared without case, so two people cannot look alike in the activity log.
fn is_taken(config: &crate::config::DitchConfig, name: &str, except: Option<&str>) -> bool {
    let wanted = name.to_lowercase();
    config.panel.admin_username.to_lowercase() == wanted
        || config
            .panel
            .users
            .iter()
            .any(|user| Some(user.id.as_str()) != except && user.username.to_lowercase() == wanted)
}
