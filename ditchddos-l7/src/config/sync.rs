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
    Ok(())
}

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
