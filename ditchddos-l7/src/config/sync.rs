use serde::{Deserialize, Serialize};
use std::fmt;

/// A named part of the configuration and of the synced files that one edge may push to another.
/// The node's own settings (`node_id`, listeners, panel, cluster, metrics) are never one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncScope {
    /// Domains and everything about them that no other scope claims, error page templates and
    /// the shared secret that signs clearance cookies.
    Domains,
    /// Each domain's backends, their TLS and health settings, and its static root.
    DomainBackends,
    Waf,
    /// Under Attack settings, never the current on/off state.
    UnderAttack,
    Certificates,
    SetsCustom,
    SetsFeeds,
    SetsGeoAsn,
    Bans,
    Alerts,
    Xdp,
    Telemetry,
}

impl SyncScope {
    pub const ALL: [Self; 12] = [
        Self::Domains,
        Self::DomainBackends,
        Self::Waf,
        Self::UnderAttack,
        Self::Certificates,
        Self::SetsCustom,
        Self::SetsFeeds,
        Self::SetsGeoAsn,
        Self::Bans,
        Self::Alerts,
        Self::Xdp,
        Self::Telemetry,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domains => "domains",
            Self::DomainBackends => "domain_backends",
            Self::Waf => "waf",
            Self::UnderAttack => "under_attack",
            Self::Certificates => "certificates",
            Self::SetsCustom => "sets_custom",
            Self::SetsFeeds => "sets_feeds",
            Self::SetsGeoAsn => "sets_geo_asn",
            Self::Bans => "bans",
            Self::Alerts => "alerts",
            Self::Xdp => "xdp",
            Self::Telemetry => "telemetry",
        }
    }

    /// The scopes that hold settings of single domains, which one domain may take apart from the
    /// rest of a node's.
    pub const DOMAIN_LEVEL: [Self; 5] = [
        Self::Domains,
        Self::DomainBackends,
        Self::Waf,
        Self::UnderAttack,
        Self::Certificates,
    ];

    #[must_use]
    pub fn is_domain_level(self) -> bool {
        Self::DOMAIN_LEVEL.contains(&self)
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|scope| scope.as_str() == raw.trim())
    }
}

impl fmt::Display for SyncScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `domains.*.mode.backends`, `domains["homelab.example"].limits` or `xdp.limits`: one config path
/// with `*` for any element or key.
///
/// # Errors
/// An empty segment, an unclosed quote, or a selector on anything but a key.
pub fn parse_local_path(raw: &str) -> Result<Vec<PathSegment>, String> {
    let mut segments = Vec::new();
    let mut rest = raw.trim();
    if rest.is_empty() {
        return Err("an empty path".to_string());
    }
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("[\"") {
            let end = after
                .find("\"]")
                .ok_or_else(|| format!("`{raw}` has an unclosed [\"…\"]"))?;
            segments.push(PathSegment::Name(after[..end].to_string()));
            rest = &after[end + 2..];
        } else {
            let end = rest.find(['.', '[']).unwrap_or(rest.len());
            let key = &rest[..end];
            if key.is_empty() {
                return Err(format!("`{raw}` has an empty segment"));
            }
            segments.push(if key == "*" {
                PathSegment::Any
            } else {
                PathSegment::Key(key.to_string())
            });
            rest = &rest[end..];
        }
        if let Some(after) = rest.strip_prefix('.') {
            if after.is_empty() {
                return Err(format!("`{raw}` ends with a dot"));
            }
            rest = after;
        }
    }
    Ok(segments)
}

/// One step of a local path. A domain list element is chosen by its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSegment {
    Key(String),
    /// `["homelab.example"]`: the element of a list whose `domain` is this.
    Name(String),
    Any,
}

/// # Errors
/// A local path that does not parse.
pub fn validate_sync(cluster: &super::ClusterConfig) -> Result<(), String> {
    for path in &cluster.local_paths {
        parse_local_path(path).map_err(|err| format!("cluster.local_paths: {err}"))?;
    }
    for url in cluster.peer_scopes.keys() {
        if !cluster.worker_nodes.contains(url) {
            return Err(format!(
                "cluster.peer_scopes names {url}, which is not in cluster.worker_nodes"
            ));
        }
    }
    for (url, peer) in &cluster.peers {
        if !cluster.worker_nodes.contains(url) {
            return Err(format!(
                "cluster.peers names {url}, which is not in cluster.worker_nodes"
            ));
        }
        if let Some(name) = &peer.name
            && (name.chars().count() > MAX_PEER_NAME_CHARS || name.chars().any(char::is_control))
        {
            return Err(format!(
                "cluster.peers.{url}.name: up to {MAX_PEER_NAME_CHARS} characters, no control characters"
            ));
        }
        if let Some(key) = &peer.api_key
            && (key.len() < crate::config::MIN_CLUSTER_API_KEY_BYTES
                || !key.bytes().all(|byte| byte.is_ascii_graphic()))
        {
            return Err(format!(
                "cluster.peers.{url}.api_key: at least {} bytes of header-safe text",
                crate::config::MIN_CLUSTER_API_KEY_BYTES
            ));
        }
        let narrowed = peer.domains.is_some() || !peer.domain_scopes.is_empty();
        if narrowed && !cluster.peer_scopes.contains_key(url) {
            return Err(format!(
                "cluster.peers.{url}: domains and domain scopes need the node in cluster.peer_scopes"
            ));
        }
        for (domain, scopes) in &peer.domain_scopes {
            if let Some(scope) = scopes.iter().find(|scope| !scope.is_domain_level()) {
                return Err(format!(
                    "cluster.peers.{url}.domain_scopes.{domain}: {scope} is not a scope of a domain"
                ));
            }
        }
    }
    if let Some(domain) = cluster
        .local_domains
        .iter()
        .find(|domain| domain.trim().is_empty() || domain.len() > 253)
    {
        return Err(format!("cluster.local_domains: `{domain}` is not a domain"));
    }
    let pulls = cluster
        .worker_nodes
        .iter()
        .filter(|url| url.starts_with(PULL_SCHEME))
        .count();
    match &cluster.pull_listener {
        None if pulls > 0 => {
            return Err(
                "cluster.worker_nodes has nodes that fetch (pull://), which need \
                 cluster.pull_listener"
                    .to_string(),
            );
        }
        Some(listener) => {
            listener
                .bind
                .parse::<std::net::SocketAddr>()
                .map_err(|err| format!("cluster.pull_listener.bind: {err}"))?;
            if listener.address.trim().is_empty()
                || listener
                    .address
                    .contains(['/', '@', '?', '#', ' ', '[', ']'])
            {
                return Err("cluster.pull_listener.address: a host name or an address".to_string());
            }
        }
        None => {}
    }
    if let Some(source) = &cluster.source {
        if !source.url.starts_with("https://") {
            return Err("cluster.source.url: an https:// URL".to_string());
        }
        if !is_pull_name(&source.name) {
            return Err(format!(
                "cluster.source.name: {PULL_NAME_RULE}, not `{}`",
                source.name
            ));
        }
        if cluster.tls.is_none() {
            return Err("cluster.source needs cluster.tls with the join certificates".to_string());
        }
    }
    Ok(())
}

/// The scheme of a node in `cluster.worker_nodes` that connects to this one, `pull://<name>`.
pub const PULL_SCHEME: &str = "pull://";
pub const PULL_NAME_RULE: &str = "1 to 63 lowercase letters, digits and dashes";

/// A name a fetching node goes by: also its certificate's host name, so DNS-label rules.
#[must_use]
pub fn is_pull_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub const MAX_PEER_NAME_CHARS: usize = 64;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_paths_name_keys_elements_and_wildcards() {
        assert_eq!(
            parse_local_path("domains.*.mode.backends").unwrap(),
            vec![
                PathSegment::Key("domains".into()),
                PathSegment::Any,
                PathSegment::Key("mode".into()),
                PathSegment::Key("backends".into()),
            ]
        );
        assert_eq!(
            parse_local_path("domains[\"homelab.example\"].limits").unwrap(),
            vec![
                PathSegment::Key("domains".into()),
                PathSegment::Name("homelab.example".into()),
                PathSegment::Key("limits".into()),
            ]
        );
        for bad in ["", "domains..x", "domains[\"x", "xdp."] {
            assert!(parse_local_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_cluster_section_from_before_peer_options_still_loads() {
        let cluster: super::super::ClusterConfig = serde_json::from_value(serde_json::json!({
            "api_key": "k",
            "worker_nodes": ["https://10.0.0.2:9443"],
            "peer_scopes": { "https://10.0.0.2:9443": ["domains", "waf"] },
            "accept": ["waf"],
            "local_paths": ["domains.*.mode.backends"],
        }))
        .expect("old shape");
        assert!(cluster.peers.is_empty());
        validate_sync(&cluster).expect("valid");
        assert!(
            !serde_json::to_value(&cluster)
                .expect("json")
                .as_object()
                .expect("object")
                .contains_key("peers")
        );
    }

    #[test]
    fn peer_options_need_a_scoped_node_and_domain_scopes() {
        let url = "https://10.0.0.2:9443".to_string();
        let mut cluster = super::super::ClusterConfig {
            worker_nodes: vec![url.clone()],
            ..Default::default()
        };
        cluster.peers.insert(
            url.clone(),
            super::super::PeerOptions {
                domains: Some(vec!["a.example".into()]),
                ..Default::default()
            },
        );
        assert!(validate_sync(&cluster).is_err(), "not scoped");
        cluster
            .peer_scopes
            .insert(url.clone(), vec![SyncScope::Domains]);
        validate_sync(&cluster).expect("scoped");
        cluster
            .peers
            .get_mut(&url)
            .expect("peer")
            .domain_scopes
            .insert("a.example".into(), vec![SyncScope::Xdp]);
        assert!(
            validate_sync(&cluster).is_err(),
            "xdp is not a domain scope"
        );
    }

    #[test]
    fn scopes_read_back_by_name() {
        for scope in SyncScope::ALL {
            assert_eq!(SyncScope::parse(scope.as_str()), Some(scope));
            assert_eq!(
                serde_json::to_value(scope).unwrap(),
                serde_json::Value::String(scope.as_str().into())
            );
        }
    }
}
