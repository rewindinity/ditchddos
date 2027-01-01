use crate::config::{DitchConfig, normalize_domain};
use serde_json::Value;

pub(super) const REDACTED: &str = "<redacted>";

const SECRET_PATHS: [&[&str]; 11] = [
    &["server_secret_key"],
    &["database_config_url"],
    &["telemetry", "postgres_url"],
    &["panel", "password_hash"],
    &["panel", "totp_secret"],
    &["panel", "totp_recovery_codes"],
    &["cluster", "api_key"],
    &["metrics", "bearer_token"],
    &["threats", "abuseipdb_api_key"],
    &["threats", "sniffcat_api_key"],
    &["reports", "ipinfo_token"],
];

fn redact_at(value: &mut Value, path: &[&str], marker: &dyn Fn(&Value) -> String) {
    let Some((last, parents)) = path.split_last() else {
        return;
    };
    let mut cursor = value;
    for key in parents {
        match cursor.get_mut(*key) {
            Some(next) => cursor = next,
            None => return,
        }
    }
    if let Some(secret) = cursor.get_mut(*last) {
        let empty = secret.is_null()
            || secret.as_str().is_some_and(str::is_empty)
            || secret.as_array().is_some_and(Vec::is_empty);
        if !empty {
            let marker = Value::String(marker(secret));
            *secret = if secret.is_array() {
                Value::Array(vec![marker])
            } else {
                marker
            };
        }
    }
}

/// Replaces every credential in a serialized configuration, leaving absent ones absent so that a
/// redacted export still says which were set.
pub(super) fn redact(value: &mut Value) {
    redact_with(value, &|_| REDACTED.to_owned());
}

/// For diffs: two values of one secret differ in their marker, which says nothing about either.
pub(super) fn redact_for_diff(value: &mut Value) {
    redact_with(value, &|secret| {
        let digest = crate::cluster::sha256_hex(secret.to_string().as_bytes());
        format!("{REDACTED}{}", &digest[..12])
    });
}

fn redact_with(value: &mut Value, marker: &dyn Fn(&Value) -> String) {
    for path in SECRET_PATHS {
        redact_at(value, path, marker);
    }
    for peer in value
        .pointer_mut("/cluster/peers")
        .and_then(Value::as_object_mut)
        .into_iter()
        .flat_map(|peers| peers.values_mut())
    {
        redact_at(peer, &["api_key"], marker);
    }
    for hook in value
        .pointer_mut("/notifications/discord")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        redact_at(hook, &["webhook_url"], marker);
    }
    for (list, fields) in [
        ("/notifications/ntfy", &["access_token", "password"][..]),
        ("/notifications/email", &["password"][..]),
        ("/notifications/slack", &["webhook_url"][..]),
        ("/notifications/matrix", &["access_token"][..]),
        ("/notifications/generic_webhooks", &["url", "secret"][..]),
    ] {
        for channel in value
            .pointer_mut(list)
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            for field in fields {
                redact_at(channel, &[field], marker);
            }
        }
    }
    for hook in value
        .pointer_mut("/notifications/generic_webhooks")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        redact_header_values(hook.get_mut("headers"), marker);
    }
    for sink in value
        .pointer_mut("/event_export/sinks")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        if let Some(target) = sink.get_mut("target") {
            redact_at(target, &["password"], marker);
            redact_header_values(target.get_mut("headers"), marker);
        }
    }
    if let Some(upstream) = value.pointer_mut("/defense/upstream") {
        redact_upstream(upstream, marker);
    }
    for token in value
        .pointer_mut("/panel/api_tokens")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        redact_at(token, &["digest"], marker);
    }
    for user in value
        .pointer_mut("/panel/users")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        redact_at(user, &["password_hash"], marker);
    }
    for domain in value
        .get_mut("domains")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        redact_at(domain, &["challenge", "turnstile_secret_key"], marker);
        redact_at(domain, &["waf", "api", "auth", "hs256_secret"], marker);
        redact_at(domain, &["access", "oidc", "client_secret"], marker);
    }
    for source in value
        .pointer_mut("/feeds/sources")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        let database = matches!(
            source.get("format").and_then(Value::as_str),
            Some("csv" | "archive")
        );
        if database {
            redact_at(source, &["url"], marker);
        }
    }
}

/// The BGP passwords and the headers of the provider's API, which carry its key.
fn redact_upstream(upstream: &mut Value, marker: &dyn Fn(&Value) -> String) {
    for peer in upstream
        .pointer_mut("/bgp/peers")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        redact_at(peer, &["password"], marker);
    }
    for http in upstream
        .get_mut("http")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        for call in ["/start/headers", "/stop/headers"] {
            redact_header_values(http.pointer_mut(call), marker);
        }
    }
}

/// Every setting, defaults included, without the credentials.
pub(super) fn redacted_defense(
    defense: &crate::config::DefenseConfig,
) -> Result<Value, serde_json::Error> {
    let mut upstream = serde_json::to_value(&defense.upstream)?;
    redact_upstream(&mut upstream, &|_| REDACTED.to_owned());
    Ok(serde_json::json!({
        "link": defense.link,
        "carpet": defense.carpet,
        "escalation": defense.escalation,
        "upstream": upstream,
        "shared_bans": defense.shared_bans,
    }))
}

/// A credential returns only to the peer or host it was given for.
pub(super) fn restore_upstream(
    imported: &mut crate::config::UpstreamConfig,
    current: &crate::config::UpstreamConfig,
) {
    for peer in imported.bgp.iter_mut().flat_map(|bgp| &mut bgp.peers) {
        if is_redacted(peer.password.as_deref()) {
            peer.password = current
                .bgp
                .iter()
                .flat_map(|bgp| &bgp.peers)
                .find(|old| (old.address, old.port) == (peer.address, peer.port))
                .and_then(|old| old.password.clone());
        }
    }
    let origin = |url: &str| {
        let url: http::Uri = url.parse().ok()?;
        Some((url.scheme()?.clone(), url.authority()?.clone()))
    };
    for http in &mut imported.http {
        let old = current.http.iter().find(|old| old.name == http.name);
        for (call, old) in [
            (&mut http.start, old.map(|old| &old.start)),
            (&mut http.stop, old.map(|old| &old.stop)),
        ] {
            let same = origin(&call.url);
            let old = old.filter(|old| same.is_some() && origin(&old.url) == same);
            restore_headers(&mut call.headers, old.map(|old| &old.headers));
        }
    }
}

fn redact_header_values(headers: Option<&mut Value>, marker: &dyn Fn(&Value) -> String) {
    for value in headers
        .and_then(Value::as_object_mut)
        .into_iter()
        .flat_map(|headers| headers.values_mut())
    {
        if !value.as_str().is_some_and(str::is_empty) {
            *value = Value::String(marker(value));
        }
    }
}

fn restore_headers(
    imported: &mut std::collections::BTreeMap<String, String>,
    current: Option<&std::collections::BTreeMap<String, String>>,
) {
    imported.retain(|name, value| {
        if value != REDACTED {
            return true;
        }
        match current.and_then(|old| old.get(name)) {
            Some(old) => {
                value.clone_from(old);
                true
            }
            None => false,
        }
    });
}

fn is_redacted(value: Option<&str>) -> bool {
    value == Some(REDACTED)
}

/// Puts back what a redacted export left out, from the configuration in force. A secret with no
/// counterpart here is dropped, since `<redacted>` is no usable value.
pub(super) fn restore(imported: &mut DitchConfig, current: &DitchConfig) {
    let keep = |slot: &mut Option<String>, from: &Option<String>| {
        if is_redacted(slot.as_deref()) {
            slot.clone_from(from);
        }
    };
    if imported.server_secret_key == REDACTED {
        imported
            .server_secret_key
            .clone_from(&current.server_secret_key);
    }
    keep(
        &mut imported.database_config_url,
        &current.database_config_url,
    );
    keep(
        &mut imported.telemetry.postgres_url,
        &current.telemetry.postgres_url,
    );
    keep(
        &mut imported.panel.password_hash,
        &current.panel.password_hash,
    );
    keep(&mut imported.panel.totp_secret, &current.panel.totp_secret);
    keep(&mut imported.cluster.api_key, &current.cluster.api_key);
    for (url, peer) in &mut imported.cluster.peers {
        let current = current
            .cluster
            .peers
            .get(url)
            .and_then(|peer| peer.api_key.clone());
        keep(&mut peer.api_key, &current);
    }
    keep(
        &mut imported.metrics.bearer_token,
        &current.metrics.bearer_token,
    );
    keep(
        &mut imported.threats.abuseipdb_api_key,
        &current.threats.abuseipdb_api_key,
    );
    keep(
        &mut imported.threats.sniffcat_api_key,
        &current.threats.sniffcat_api_key,
    );
    keep(
        &mut imported.reports.ipinfo_token,
        &current.reports.ipinfo_token,
    );
    if imported.panel.totp_recovery_codes == [REDACTED] {
        imported
            .panel
            .totp_recovery_codes
            .clone_from(&current.panel.totp_recovery_codes);
    }

    for hook in &mut imported.notifications.discord {
        if hook.webhook_url == REDACTED {
            hook.webhook_url = current
                .notifications
                .discord
                .iter()
                .find(|old| old.name == hook.name)
                .map(|old| old.webhook_url.clone())
                .unwrap_or_default();
        }
    }
    for ntfy in &mut imported.notifications.ntfy {
        let old = current
            .notifications
            .ntfy
            .iter()
            .find(|old| old.name == ntfy.name);
        if is_redacted(ntfy.access_token.as_deref()) {
            ntfy.access_token = old.and_then(|old| old.access_token.clone());
        }
        if is_redacted(ntfy.password.as_deref()) {
            ntfy.password = old.and_then(|old| old.password.clone());
        }
    }
    for email in &mut imported.notifications.email {
        if is_redacted(email.password.as_deref()) {
            email.password = current
                .notifications
                .email
                .iter()
                .find(|old| old.name == email.name)
                .and_then(|old| old.password.clone());
        }
    }
    for slack in &mut imported.notifications.slack {
        if slack.webhook_url == REDACTED {
            slack.webhook_url = current
                .notifications
                .slack
                .iter()
                .find(|old| old.name == slack.name)
                .map(|old| old.webhook_url.clone())
                .unwrap_or_default();
        }
    }
    for matrix in &mut imported.notifications.matrix {
        if matrix.access_token == REDACTED {
            matrix.access_token = current
                .notifications
                .matrix
                .iter()
                .find(|old| old.name == matrix.name)
                .map(|old| old.access_token.clone())
                .unwrap_or_default();
        }
    }
    for hook in &mut imported.notifications.generic_webhooks {
        let old = current
            .notifications
            .generic_webhooks
            .iter()
            .find(|old| old.name == hook.name);
        if hook.url == REDACTED {
            hook.url = old.map(|old| old.url.clone()).unwrap_or_default();
        }
        if is_redacted(hook.secret.as_deref()) {
            hook.secret = old.and_then(|old| old.secret.clone());
        }
        restore_headers(&mut hook.headers, old.map(|old| &old.headers));
    }
    restore_upstream(&mut imported.defense.upstream, &current.defense.upstream);
    for sink in &mut imported.event_export.sinks {
        let old = current
            .event_export
            .sinks
            .iter()
            .find(|old| old.name == sink.name)
            .map(|old| &old.target);
        match &mut sink.target {
            crate::config::ExportTarget::Loki { password, .. } => {
                if is_redacted(password.as_deref()) {
                    *password = match old {
                        Some(crate::config::ExportTarget::Loki { password, .. }) => {
                            password.clone()
                        }
                        _ => None,
                    };
                }
            }
            crate::config::ExportTarget::Otlp { headers, .. } => {
                let old = match old {
                    Some(crate::config::ExportTarget::Otlp { headers, .. }) => Some(headers),
                    _ => None,
                };
                restore_headers(headers, old);
            }
            _ => {}
        }
    }
    // A user whose password is gone could never sign in, so they are dropped too.
    imported.panel.users.retain_mut(|user| {
        if user.password_hash != REDACTED {
            return true;
        }
        match current.panel.users.iter().find(|old| old.id == user.id) {
            Some(old) => {
                user.password_hash.clone_from(&old.password_hash);
                true
            }
            None => false,
        }
    });
    // A token whose digest is gone could never be presented again, so it is dropped.
    imported.panel.api_tokens.retain_mut(|token| {
        if token.digest != REDACTED {
            return true;
        }
        match current
            .panel
            .api_tokens
            .iter()
            .find(|old| old.id == token.id)
        {
            Some(old) => {
                token.digest.clone_from(&old.digest);
                true
            }
            None => false,
        }
    });
    for source in &mut imported.feeds.sources {
        if is_redacted(source.url.as_deref()) {
            source.url = current
                .feeds
                .sources
                .iter()
                .find(|old| old.name == source.name)
                .and_then(|old| old.url.clone());
        }
    }
    for domain in &mut imported.domains {
        let name = normalize_domain(&domain.domain).into_owned();
        if let Some(crate::config::ApiAuth::Jwt { hs256_secret, .. }) = &mut domain.waf.api.auth
            && is_redacted(hs256_secret.as_deref())
        {
            *hs256_secret = current
                .domains
                .iter()
                .find(|old| normalize_domain(&old.domain) == name)
                .and_then(|old| match &old.waf.api.auth {
                    Some(crate::config::ApiAuth::Jwt { hs256_secret, .. }) => hs256_secret.clone(),
                    _ => None,
                });
        }
        let oidc = &mut domain.access.oidc;
        if is_redacted(oidc.client_secret.as_deref()) {
            oidc.client_secret = current
                .domains
                .iter()
                .find(|old| normalize_domain(&old.domain) == name)
                .filter(|old| old.access.oidc.issuer == oidc.issuer)
                .and_then(|old| old.access.oidc.client_secret.clone());
        }
        let secret = &mut domain.challenge.turnstile_secret_key;
        if is_redacted(secret.as_deref()) {
            let name = normalize_domain(&domain.domain);
            *secret = current
                .domains
                .iter()
                .find(|old| normalize_domain(&old.domain) == name)
                .and_then(|old| old.challenge.turnstile_secret_key.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DiscordWebhookConfig;

    fn with_secrets() -> DitchConfig {
        let mut config = DitchConfig {
            server_secret_key: "s".repeat(40),
            database_config_url: Some("postgres://u:p@db/x".to_string()),
            ..DitchConfig::default()
        };
        config.panel.password_hash = Some("pbkdf2-secret-digest".to_string());
        config.panel.totp_recovery_codes = vec!["code".to_string()];
        config.cluster.api_key = Some("k".repeat(40));
        config.panel.api_tokens = vec![crate::config::ApiTokenConfig {
            id: "t1".to_string(),
            name: "ci".to_string(),
            digest: "token-digest-secret".to_string(),
            permissions: crate::config::ApiTokenConfig::everything(crate::config::ApiAccess::Read),
            domains: Vec::new(),
            networks: Vec::new(),
            created: 1,
            expires: None,
        }];
        config.notifications.discord = vec![DiscordWebhookConfig {
            name: "ops".to_string(),
            webhook_url: "https://discord.com/api/webhooks/1/secret".to_string(),
            events: Vec::new(),
            domains: Vec::new(),
            mentions: Vec::new(),
            language: None,
        }];
        config.notifications.ntfy = vec![
            serde_json::from_value(serde_json::json!({
                "name": "phone", "topic": "t", "access_token": "tk_ntfy-secret",
            }))
            .expect("ntfy"),
            serde_json::from_value(serde_json::json!({
                "name": "self-hosted", "topic": "t", "username": "u", "password": "ntfy-password",
            }))
            .expect("ntfy"),
        ];
        config.notifications.email = vec![
            serde_json::from_value(serde_json::json!({
                "name": "mail", "smtp_host": "smtp.example.com", "username": "u",
                "password": "smtp-password", "from": "a@example.com", "to": ["b@example.com"],
            }))
            .expect("email"),
        ];
        config.feeds.sources = vec![
            serde_json::from_value(serde_json::json!({
                "name": "dbip", "category": "geoip", "format": "csv",
                "url": "https://download.example/db.csv.gz?license_key=vendor-key",
            }))
            .expect("feed"),
        ];
        config.domains = vec![
            serde_json::from_value(serde_json::json!({
                "domain": "a.example",
                "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
                "challenge": { "turnstile_secret_key": "turnstile-secret" },
            }))
            .expect("domain"),
        ];
        config.defense.upstream = serde_json::from_value(serde_json::json!({
            "bgp": {
                "local_as": 64512, "router_id": "192.0.2.1",
                "peers": [{ "address": "192.0.2.2", "remote_as": 64513, "password": "bgp-password" }],
            },
            "http": [{
                "name": "provider",
                "start": {
                    "url": "https://api.provider.example/start",
                    "headers": { "authorization": "Bearer start-key" },
                },
                "stop": {
                    "url": "https://api.provider.example/stop",
                    "headers": { "authorization": "Bearer stop-key" },
                },
            }],
        }))
        .expect("upstream");
        config
    }

    #[test]
    fn no_credential_survives_redaction_and_unset_ones_stay_unset() {
        let config = with_secrets();
        let mut value = serde_json::to_value(&config).expect("json");

        redact(&mut value);
        let text = value.to_string();

        for secret in [
            "postgres://u:p@db/x",
            "pbkdf2-secret-digest",
            "\"code\"",
            "kkkkkkkk",
            "webhooks/1/secret",
            "turnstile-secret",
            "ssssssss",
            "vendor-key",
            "token-digest-secret",
            "tk_ntfy-secret",
            "ntfy-password",
            "smtp-password",
            "bgp-password",
            "start-key",
            "stop-key",
        ] {
            assert!(!text.contains(secret), "{secret} leaked");
        }
        assert_eq!(value["panel"]["totp_secret"], Value::Null);
        assert_eq!(value["metrics"]["bearer_token"], Value::Null);
    }

    #[test]
    fn a_redacted_export_restores_into_the_same_secrets() {
        let config = with_secrets();
        let mut value = serde_json::to_value(&config).expect("json");
        redact(&mut value);
        let mut imported: DitchConfig = serde_json::from_value(value).expect("parse");

        restore(&mut imported, &config);

        assert_eq!(imported, config);
    }
}
