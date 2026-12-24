use serde::{Deserialize, Serialize};
use std::fmt;

pub const MAX_ACCESS_ENTRIES: usize = 512;
const MAX_CA_PEM_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    #[default]
    Off,
    /// Visitors sign in at an OpenID Connect provider first.
    Oidc,
    /// Visitors present a TLS client certificate signed by `ca_pem`.
    ClientCertificate,
}

/// Lets only known people reach a domain, ahead of its cache, redirects and backend. A WAF
/// whitelist, a paused WAF and the emergency switch leave it on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccessConfig {
    pub mode: AccessMode,
    /// Path prefixes anyone may reach, such as a webhook. A prefix ends at a `/`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub public_paths: Vec<String>,
    /// The request header that tells the backend who signed in: the e-mail address or subject of
    /// OIDC, or the certificate's common name. What a client sends under this name is removed.
    pub user_header: String,
    pub oidc: OidcConfig,
    pub client_certificate: ClientCertificateConfig,
}

impl Default for AccessConfig {
    fn default() -> Self {
        Self {
            mode: AccessMode::Off,
            public_paths: Vec::new(),
            user_header: "X-Access-User".to_owned(),
            oidc: OidcConfig::default(),
            client_certificate: ClientCertificateConfig::default(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OidcConfig {
    /// The provider's issuer URL; its settings are read from `/.well-known/openid-configuration`.
    pub issuer: String,
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub scopes: String,
    /// E-mail addresses let in, or `@example.com` for every address of a domain.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_emails: Vec<String>,
    /// Values of `groups_claim` let in.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_groups: Vec<String>,
    pub groups_claim: String,
    /// Lets in everyone the provider signs in. Needed when both lists are empty, so that a
    /// forgotten list does not open the domain to every account of a public provider.
    pub allow_any_account: bool,
    pub session_secs: u64,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            issuer: String::new(),
            client_id: String::new(),
            client_secret: None,
            scopes: "openid email profile".to_owned(),
            allowed_emails: Vec::new(),
            allowed_groups: Vec::new(),
            groups_claim: "groups".to_owned(),
            allow_any_account: false,
            session_secs: 8 * 3600,
        }
    }
}

impl fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("allowed_emails", &self.allowed_emails.len())
            .field("allowed_groups", &self.allowed_groups)
            .field("allow_any_account", &self.allow_any_account)
            .field("session_secs", &self.session_secs)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClientCertificateConfig {
    /// The certificate authorities that sign visitors' certificates, in PEM.
    pub ca_pem: String,
    /// Common names, e-mail addresses in the certificate or SHA-256 fingerprints let in. Empty
    /// lets in every certificate the authorities signed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed: Vec<String>,
}

impl AccessConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Whether `path` needs no sign-in. Only a path in its plain form is compared, so nothing
    /// encoded or with dot segments slips past as a public one.
    #[must_use]
    pub fn is_public(&self, path: &str) -> bool {
        if path.contains(['%', '\\', ';']) || path.contains("//") || path.contains("/.") {
            return false;
        }
        self.public_paths.iter().any(|prefix| {
            let bare = prefix.trim_end_matches('/');
            path == bare
                || path
                    .strip_prefix(bare)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }
}

/// `sha256` in lowercase hex without separators, if `raw` is a SHA-256 fingerprint.
#[must_use]
pub fn certificate_fingerprint(raw: &str) -> Option<String> {
    let hex: String = raw
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    (hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(hex)
}

/// Settings that load but cannot do what they say.
#[must_use]
pub fn access_warnings(config: &super::DitchConfig) -> Vec<String> {
    config
        .domains
        .iter()
        .filter(|domain| domain.access.mode != AccessMode::Off)
        .filter(|domain| crate::proxy::sets_or_removes(&domain.access.user_header))
        .map(|domain| {
            format!(
                "{}: access.user_header: `{}` is replaced or removed on the way to the backend, \
                 which so never learns who signed in; use another name",
                domain.domain, domain.access.user_header
            )
        })
        .collect()
}

/// # Errors
/// A mode without the settings it needs, or a value that could never work.
pub fn validate_access(
    config: &AccessConfig,
    protocols: &super::ProtocolConfig,
    domain: &str,
) -> Result<(), String> {
    let name = format!("{domain}: access");
    let header = http::HeaderName::from_bytes(config.user_header.as_bytes()).map_err(|_| {
        format!(
            "{name}.user_header: `{}` is not a header name",
            config.user_header
        )
    })?;
    if [
        http::header::HOST,
        http::header::COOKIE,
        http::header::AUTHORIZATION,
        http::header::CONTENT_LENGTH,
        http::header::TRANSFER_ENCODING,
        http::header::CONNECTION,
    ]
    .contains(&header)
    {
        return Err(format!("{name}.user_header: `{header}` cannot be replaced"));
    }
    for path in &config.public_paths {
        if !path.starts_with('/') || path.trim_end_matches('/').is_empty() {
            return Err(format!(
                "{name}.public_paths: `{path}` must start with / and name more than the root"
            ));
        }
    }
    let oidc = &config.oidc;
    let lists = [
        config.public_paths.len(),
        oidc.allowed_emails.len(),
        oidc.allowed_groups.len(),
        config.client_certificate.allowed.len(),
    ];
    if lists.iter().any(|entries| *entries > MAX_ACCESS_ENTRIES) {
        return Err(format!(
            "{name}: at most {MAX_ACCESS_ENTRIES} entries per list"
        ));
    }
    match config.mode {
        AccessMode::Off => {}
        AccessMode::Oidc => {
            let issuer = crate::feeds::FeedUrl::parse(&oidc.issuer)
                .map_err(|err| format!("{name}.oidc.issuer: {err}"))?;
            if !issuer.https && !super::notify::is_loopback_host(&issuer.host) {
                return Err(format!("{name}.oidc.issuer must be an https:// URL"));
            }
            if oidc.client_id.trim().is_empty() {
                return Err(format!("{name}.oidc.client_id is empty"));
            }
            if !oidc
                .scopes
                .split_whitespace()
                .any(|scope| scope == "openid")
            {
                return Err(format!("{name}.oidc.scopes must hold `openid`"));
            }
            if !(300..=30 * 86_400).contains(&oidc.session_secs) {
                return Err(format!("{name}.oidc.session_secs must be 300 to 2592000"));
            }
            if oidc.allowed_emails.is_empty()
                && oidc.allowed_groups.is_empty()
                && !oidc.allow_any_account
            {
                return Err(format!(
                    "{name}.oidc: list allowed_emails or allowed_groups, or set allow_any_account"
                ));
            }
            if let Some(entry) = oidc
                .allowed_emails
                .iter()
                .find(|entry| !entry.contains('@'))
            {
                return Err(format!(
                    "{name}.oidc.allowed_emails: `{entry}` is neither an address nor @domain"
                ));
            }
        }
        AccessMode::ClientCertificate => {
            if config.client_certificate.ca_pem.len() > MAX_CA_PEM_BYTES {
                return Err(format!("{name}.client_certificate.ca_pem is too large"));
            }
            crate::access::certificate::verifier(&config.client_certificate.ca_pem)
                .map_err(|err| format!("{name}.client_certificate.ca_pem: {err}"))?;
            if protocols.http3 {
                return Err(format!(
                    "{name}: client certificates work over HTTP/1.1 and HTTP/2; switch HTTP/3 off \
                     for this domain"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_header_the_proxy_overwrites_is_reported() {
        let mut config: super::super::DitchConfig = serde_json::from_value(serde_json::json!({
            "domains": [{
                "domain": "example.com",
                "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
                "access": { "mode": "client_certificate" }
            }]
        }))
        .expect("config");
        assert!(access_warnings(&config).is_empty());
        for name in [
            "X-Forwarded-For",
            "x-real-ip",
            "X-Client-IP",
            "TE",
            "Forwarded",
        ] {
            config.domains[0].access.user_header = name.to_owned();
            assert_eq!(access_warnings(&config).len(), 1, "{name}");
        }
        config.domains[0].access.mode = AccessMode::Off;
        assert!(access_warnings(&config).is_empty());
    }
}
