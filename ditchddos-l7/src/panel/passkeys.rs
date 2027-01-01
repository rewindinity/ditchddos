use super::Panel;
use super::webauthn::{self, ALGORITHMS, MAX_CREDENTIAL_ID, PublicKey, RelyingParty};
use crate::config::{MAX_PASSKEYS, PanelConfig, PasskeyConfig};
use crate::server::admin::Refusal;
use http::StatusCode;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const CHALLENGE_TTL: Duration = Duration::from_secs(300);
/// For each ceremony. Unauthenticated callers can ask for sign-in challenges, so their number is
/// bounded, and a flood pushes out the oldest of whichever network holds the most.
const MAX_OPEN_CHALLENGES: usize = 64;
/// Per IPv4 address or IPv6 client prefix.
const MAX_PER_CLIENT: usize = 8;
const MAX_NAME_CHARS: usize = 64;
/// One administrator, so one stable handle that says nothing about who it is.
const USER_HANDLE: &[u8] = b"ditchddos-panel-admin";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ceremony {
    Register,
    SignIn,
}

struct Open {
    challenge: [u8; 32],
    ceremony: Ceremony,
    network: IpAddr,
    issued: Instant,
}

#[derive(Default)]
pub(super) struct Challenges {
    open: Mutex<Vec<Open>>,
}

impl Challenges {
    fn issue(&self, ceremony: Ceremony, client: IpAddr) -> Result<[u8; 32], Refusal> {
        let mut challenge = [0u8; 32];
        SystemRandom::new()
            .fill(&mut challenge)
            .map_err(|_| Refusal::internal("no randomness available"))?;
        let mut open = self
            .open
            .lock()
            .map_err(|_| Refusal::internal("passkey state poisoned"))?;
        open.retain(|item| item.issued.elapsed() < CHALLENGE_TTL);
        let network = crate::net::client_bucket(client);
        let held = |open: &[Open], network: IpAddr| {
            open.iter()
                .filter(|item| item.ceremony == ceremony && item.network == network)
                .count()
        };
        let crowded = if held(&open, network) >= MAX_PER_CLIENT {
            Some(network)
        } else if open.iter().filter(|item| item.ceremony == ceremony).count()
            >= MAX_OPEN_CHALLENGES
        {
            // The first of equals, so that the oldest goes when every network holds the same.
            open.iter()
                .rev()
                .filter(|item| item.ceremony == ceremony)
                .map(|item| item.network)
                .max_by_key(|network| held(&open, *network))
        } else {
            None
        };
        if let Some(crowded) = crowded
            && let Some(oldest) = open
                .iter()
                .position(|item| item.ceremony == ceremony && item.network == crowded)
        {
            open.remove(oldest);
        }
        open.push(Open {
            challenge,
            ceremony,
            network,
            issued: Instant::now(),
        });
        Ok(challenge)
    }

    /// Single use: a challenge is gone once presented, whether the signature verifies or not.
    fn take(&self, challenge: &[u8], ceremony: Ceremony) -> bool {
        let Ok(mut open) = self.open.lock() else {
            return false;
        };
        let Some(index) = open
            .iter()
            .position(|item| item.challenge[..] == *challenge && item.ceremony == ceremony)
        else {
            return false;
        };
        open.remove(index).issued.elapsed() < CHALLENGE_TTL
    }
}

pub(crate) fn validate_passkeys(panel: &PanelConfig) -> Result<(), String> {
    if panel.passkeys.len() > MAX_PASSKEYS {
        return Err(format!(
            "panel.passkeys holds at most {MAX_PASSKEYS} passkeys"
        ));
    }
    for (index, passkey) in panel.passkeys.iter().enumerate() {
        let id = webauthn::decode(&passkey.id)
            .ok()
            .filter(|id| (1..=MAX_CREDENTIAL_ID).contains(&id.len()));
        let key_ok = webauthn::decode(&passkey.public_key).is_ok_and(|key| !key.is_empty());
        if id.is_none() || !key_ok || !ALGORITHMS.contains(&passkey.algorithm) {
            return Err(format!(
                "panel.passkeys[{index}] needs a base64url id and public key and a supported algorithm"
            ));
        }
        if panel.passkeys[..index]
            .iter()
            .any(|other| other.id == passkey.id)
        {
            return Err(format!("panel.passkeys[{index}] repeats a credential ID"));
        }
        let name = passkey.name.trim();
        if name.is_empty()
            || name.chars().count() > MAX_NAME_CHARS
            || name.chars().any(char::is_control)
        {
            return Err(format!(
                "panel.passkeys[{index}].name must be 1 to {MAX_NAME_CHARS} characters"
            ));
        }
    }
    Ok(())
}

/// What `navigator.credentials` returned, each binary field in base64url.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AssertionResponse {
    id: String,
    client_data: String,
    authenticator_data: String,
    signature: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registration {
    name: String,
    client_data: String,
    attestation_object: String,
}

#[derive(Debug, Serialize)]
pub(super) struct PasskeyView {
    id: String,
    name: String,
    rp_id: String,
    user_verified: bool,
    created: u64,
    last_used: Option<u64>,
}

pub(super) fn views(panel: &PanelConfig) -> Vec<PasskeyView> {
    panel
        .passkeys
        .iter()
        .map(|passkey| PasskeyView {
            id: passkey.id.clone(),
            name: passkey.name.clone(),
            rp_id: passkey.rp_id.clone(),
            user_verified: passkey.user_verified,
            created: passkey.created,
            last_used: passkey.last_used,
        })
        .collect()
}

fn unauthorized(message: &str) -> Refusal {
    Refusal::new(StatusCode::UNAUTHORIZED, message)
}

impl Panel {
    pub(super) fn relying_party(&self, host: Option<&str>) -> Result<RelyingParty, Refusal> {
        let host = host.ok_or_else(|| Refusal::unprocessable("the request names no host"))?;
        RelyingParty::from_host(host, self.secure_cookies).map_err(Refusal::unprocessable)
    }

    /// For `navigator.credentials.create`, after the password is confirmed.
    pub(super) async fn passkey_creation_options(
        &self,
        password: String,
        host: Option<&str>,
        client: IpAddr,
    ) -> Result<Value, Refusal> {
        self.require_password(password).await?;
        let rp = self.relying_party(host)?;
        let config = self.context.engine.load();
        if config.panel.passkeys.len() >= MAX_PASSKEYS {
            return Err(Refusal::unprocessable(format!(
                "at most {MAX_PASSKEYS} passkeys; remove one first"
            )));
        }
        let challenge = self.passkey_challenges.issue(Ceremony::Register, client)?;
        let username = &config.panel.admin_username;
        Ok(json!({
            "challenge": webauthn::encode(&challenge),
            "rp": { "id": rp.id, "name": "DitchDDoS" },
            "user": {
                "id": webauthn::encode(USER_HANDLE),
                "name": username,
                "displayName": format!("{username} (DitchDDoS)"),
            },
            "pubKeyCredParams": ALGORITHMS
                .iter()
                .map(|alg| json!({ "type": "public-key", "alg": alg }))
                .collect::<Vec<_>>(),
            "excludeCredentials": config.panel.passkeys.iter()
                .map(|passkey| json!({ "type": "public-key", "id": passkey.id }))
                .collect::<Vec<_>>(),
            "authenticatorSelection": { "residentKey": "preferred", "userVerification": "preferred" },
            "attestation": "none",
            "timeout": CHALLENGE_TTL.as_millis(),
        }))
    }

    pub(super) async fn register_passkey(
        &self,
        registration: Registration,
        host: Option<&str>,
    ) -> Result<Value, Refusal> {
        let rp = self.relying_party(host)?;
        let name = registration.name.trim().to_owned();
        let client_data =
            webauthn::decode(&registration.client_data).map_err(Refusal::unprocessable)?;
        let challenge = webauthn::client_data(&client_data, "webauthn.create", &rp)
            .map_err(Refusal::unprocessable)?;
        if !self.passkey_challenges.take(&challenge, Ceremony::Register) {
            return Err(Refusal::new(
                StatusCode::CONFLICT,
                "the registration has expired; start again",
            ));
        }
        let attestation =
            webauthn::decode(&registration.attestation_object).map_err(Refusal::unprocessable)?;
        let registered = webauthn::register(&rp, &attestation).map_err(Refusal::unprocessable)?;
        let passkey = PasskeyConfig {
            id: webauthn::encode(&registered.id),
            name: if name.is_empty() {
                "Passkey".to_string()
            } else {
                name
            },
            rp_id: rp.id,
            algorithm: registered.key.algorithm,
            public_key: webauthn::encode(&registered.key.bytes),
            sign_count: registered.sign_count,
            user_verified: registered.user_verified,
            created: crate::challenge::unix_now(),
            last_used: None,
        };
        let applied = self
            .edit_config(move |config| {
                if config.panel.passkeys.iter().any(|old| old.id == passkey.id) {
                    return Err(Refusal::new(
                        StatusCode::CONFLICT,
                        "this passkey is already registered",
                    ));
                }
                config.panel.passkeys.push(passkey);
                Ok(())
            })
            .await?;
        self.activity.record(
            super::activity::ActivityKind::Account,
            "Added a passkey",
            Vec::new(),
        );
        Ok(json!({ "passkeys": views(&applied.panel) }))
    }

    pub(super) async fn remove_passkey(
        &self,
        id: &str,
        password: String,
    ) -> Result<Value, Refusal> {
        self.require_password(password).await?;
        let id = id.to_owned();
        let applied = self
            .edit_config(move |config| {
                let before = config.panel.passkeys.len();
                config.panel.passkeys.retain(|passkey| passkey.id != id);
                if config.panel.passkeys.len() == before {
                    return Err(Refusal::not_found("no such passkey"));
                }
                Ok(())
            })
            .await?;
        self.activity.record(
            super::activity::ActivityKind::Account,
            "Removed a passkey",
            Vec::new(),
        );
        Ok(json!({ "passkeys": views(&applied.panel) }))
    }

    /// For `navigator.credentials.get`, before signing in.
    pub(super) fn passkey_request_options(
        &self,
        host: Option<&str>,
        client: IpAddr,
    ) -> Result<Value, Refusal> {
        let rp = self.relying_party(host)?;
        let config = self.context.engine.load();
        let allowed: Vec<Value> = config
            .panel
            .passkeys
            .iter()
            .filter(|passkey| passkey.rp_id == rp.id)
            .map(|passkey| json!({ "type": "public-key", "id": passkey.id }))
            .collect();
        if allowed.is_empty() {
            return Err(Refusal::not_found(
                "no passkey is registered for this address",
            ));
        }
        let challenge = self.passkey_challenges.issue(Ceremony::SignIn, client)?;
        Ok(json!({
            "challenge": webauthn::encode(&challenge),
            "rpId": rp.id,
            "allowCredentials": allowed,
            "userVerification": "preferred",
            "timeout": CHALLENGE_TTL.as_millis(),
        }))
    }

    /// Checks a sign-in assertion and records the new counter. `alone` asks that the passkey
    /// verified the user itself, since it then stands in for the password too.
    pub(super) async fn check_assertion(
        &self,
        response: &AssertionResponse,
        host: Option<&str>,
        alone: bool,
    ) -> Result<(), Refusal> {
        let rp = self.relying_party(host)?;
        let stored = self
            .context
            .engine
            .load()
            .panel
            .passkeys
            .iter()
            .find(|passkey| passkey.id == response.id.trim_end_matches('='))
            .cloned()
            .ok_or_else(|| unauthorized("this passkey is not registered"))?;
        if stored.rp_id != rp.id {
            return Err(unauthorized(
                "this passkey belongs to another address of the panel",
            ));
        }
        let decode = |field: &str| webauthn::decode(field).map_err(Refusal::unprocessable);
        let client_data = decode(&response.client_data)?;
        let challenge = webauthn::client_data(&client_data, "webauthn.get", &rp)
            .map_err(|err| unauthorized(&err))?;
        if !self.passkey_challenges.take(&challenge, Ceremony::SignIn) {
            return Err(unauthorized("the sign-in has expired; try again"));
        }
        let key = PublicKey {
            algorithm: stored.algorithm,
            bytes: decode(&stored.public_key)?,
        };
        let asserted = webauthn::assert(
            &rp,
            &key,
            stored.sign_count,
            &client_data,
            &decode(&response.authenticator_data)?,
            &decode(&response.signature)?,
        )
        .map_err(|err| unauthorized(&err))?;
        if alone && !asserted.user_verified {
            return Err(unauthorized(
                "this passkey did not check a PIN or fingerprint, so it needs the password too",
            ));
        }
        let id = stored.id;
        self.edit_config(move |config| {
            if let Some(passkey) = config
                .panel
                .passkeys
                .iter_mut()
                .find(|passkey| passkey.id == id)
            {
                passkey.sign_count = asserted.sign_count;
                passkey.last_used = Some(crate::challenge::unix_now());
            }
            Ok(())
        })
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_network_cannot_push_out_another_clients_challenge() {
        let challenges = Challenges::default();
        let admin: IpAddr = "192.0.2.1".parse().expect("ip");
        let sign_in = challenges
            .issue(Ceremony::SignIn, admin)
            .ok()
            .expect("issue");
        let register = challenges
            .issue(Ceremony::Register, admin)
            .ok()
            .expect("issue");
        for host in 1..=200u16 {
            let client = format!("2001:db8::{host:x}").parse().expect("ip");
            challenges
                .issue(Ceremony::SignIn, client)
                .ok()
                .expect("issue");
        }

        assert!(challenges.take(&sign_in, Ceremony::SignIn));
        assert!(challenges.take(&register, Ceremony::Register));
    }

    #[test]
    fn the_table_stays_bounded_and_drops_from_the_largest_holder() {
        let challenges = Challenges::default();
        let crowded: IpAddr = "192.0.2.1".parse().expect("ip");
        let first = challenges
            .issue(Ceremony::SignIn, crowded)
            .ok()
            .expect("issue");
        let second = challenges
            .issue(Ceremony::SignIn, crowded)
            .ok()
            .expect("issue");
        let mut others = Vec::new();
        for host in 1..MAX_OPEN_CHALLENGES as u8 {
            let client = IpAddr::from([198, 51, 100, host]);
            others.push(
                challenges
                    .issue(Ceremony::SignIn, client)
                    .ok()
                    .expect("issue"),
            );
        }

        assert_eq!(
            challenges.open.lock().expect("lock").len(),
            MAX_OPEN_CHALLENGES
        );
        assert!(!challenges.take(&first, Ceremony::SignIn));
        assert!(challenges.take(&second, Ceremony::SignIn));
        assert!(challenges.take(&others[0], Ceremony::SignIn));
    }
}
