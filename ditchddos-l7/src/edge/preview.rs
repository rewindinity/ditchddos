use super::cors::{CorsPolicy, CorsRequest};
use super::{DomainEdge, ensure_vary_origin};
use crate::config::{CorsMode, DomainConfig, normalize_domain};
use http::header::{
    ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD, HOST, HeaderMap, HeaderValue,
    ORIGIN,
};
use http::{Method, Request, StatusCode};
use serde::Serialize;

const ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK: &str = "access-control-request-private-network";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PreflightOutcome {
    /// CORS is off, so the backend answers the preflight.
    Backend,
    SameOrigin,
    Allowed,
    /// Answered without CORS headers, which the browser treats as a refusal.
    Refused,
    Forbidden,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreflightPreview {
    pub outcome: PreflightOutcome,
    pub status: Option<u16>,
    pub headers: Vec<(String, String)>,
}

/// Every CORS and header-rule error of one domain, where [`super::Edge::validate`] stops at the
/// first one of the whole configuration.
#[must_use]
pub fn check_domain(domain: &DomainConfig) -> Vec<String> {
    DomainEdge::compile(domain).1
}

/// What the edge would answer to a preflight for this domain as configured, without a request.
pub fn preview_preflight(
    domain: &DomainConfig,
    origin: &str,
    method: &str,
    path: &str,
    request_headers: &str,
    private_network: bool,
) -> Result<PreflightPreview, String> {
    let backend = PreflightPreview {
        outcome: PreflightOutcome::Backend,
        status: None,
        headers: Vec::new(),
    };
    if domain.cors.mode == CorsMode::Off {
        return Ok(backend);
    }
    let policy = CorsPolicy::compile(&domain.cors)?;

    let name = normalize_domain(&domain.domain);
    let host = name
        .strip_prefix("*.")
        .map_or_else(|| name.to_string(), |suffix| format!("www.{suffix}"));
    let path = if path.starts_with('/') { path } else { "/" };
    let mut request = Request::builder()
        .method(Method::OPTIONS)
        .uri(path)
        .header(HOST, host.as_str());
    for (name, value) in [
        (ORIGIN.as_str(), origin.trim()),
        (ACCESS_CONTROL_REQUEST_METHOD.as_str(), method.trim()),
        (
            ACCESS_CONTROL_REQUEST_HEADERS.as_str(),
            request_headers.trim(),
        ),
        (
            ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK,
            if private_network { "true" } else { "" },
        ),
    ] {
        if !value.is_empty() {
            let value = HeaderValue::from_str(value)
                .map_err(|_| format!("`{value}` is not a header value"))?;
            request = request.header(name, value);
        }
    }
    let request = request.body(()).map_err(|err| err.to_string())?;

    let mut headers = HeaderMap::new();
    let (outcome, status) = match policy.classify(&request, &host, path) {
        CorsRequest::SameOrigin => (PreflightOutcome::SameOrigin, None),
        CorsRequest::Allowed {
            set,
            allow_origin,
            preflight: Some(private_network),
        } => {
            policy.write_preflight(set, &allow_origin, private_network, &mut headers);
            ensure_vary_origin(&mut headers);
            (PreflightOutcome::Allowed, Some(StatusCode::NO_CONTENT))
        }
        CorsRequest::Allowed { .. } => (PreflightOutcome::Allowed, None),
        CorsRequest::Refused { forbid: true, .. } => {
            (PreflightOutcome::Forbidden, Some(StatusCode::FORBIDDEN))
        }
        CorsRequest::Refused { .. } => {
            ensure_vary_origin(&mut headers);
            (PreflightOutcome::Refused, Some(StatusCode::NO_CONTENT))
        }
    };
    Ok(PreflightPreview {
        outcome,
        status: status.map(|status| status.as_u16()),
        headers: headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CorsConfig, RejectedOrigin};

    fn domain(cors: CorsConfig) -> DomainConfig {
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "api.example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
        }))
        .expect("domain");
        domain.cors = cors;
        domain
    }

    fn edge(origins: &[&str]) -> CorsConfig {
        CorsConfig {
            mode: CorsMode::Edge,
            allowed_origins: origins.iter().map(ToString::to_string).collect(),
            allowed_headers: vec!["Content-Type".into()],
            ..CorsConfig::default()
        }
    }

    fn header<'a>(preview: &'a PreflightPreview, name: &str) -> Option<&'a str> {
        preview
            .headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn an_allowed_origin_gets_the_headers_the_edge_would_send() {
        let domain = domain(edge(&["https://app.example.com"]));

        let preview = preview_preflight(
            &domain,
            "https://app.example.com",
            "POST",
            "/v1",
            "content-type",
            false,
        )
        .expect("preview");

        assert_eq!(preview.outcome, PreflightOutcome::Allowed);
        assert_eq!(preview.status, Some(204));
        assert_eq!(
            header(&preview, "access-control-allow-origin"),
            Some("https://app.example.com")
        );
        assert_eq!(header(&preview, "access-control-max-age"), Some("600"));
        assert_eq!(header(&preview, "vary"), Some("Origin"));
    }

    #[test]
    fn other_origins_are_refused_or_forbidden_as_configured() {
        let mut cors = edge(&["https://app.example.com"]);
        let preview = |cors: &CorsConfig| {
            preview_preflight(
                &domain(cors.clone()),
                "https://evil.test",
                "GET",
                "/",
                "",
                false,
            )
            .expect("preview")
        };

        let refused = preview(&cors);
        assert_eq!(refused.outcome, PreflightOutcome::Refused);
        assert_eq!(header(&refused, "access-control-allow-origin"), None);

        cors.rejected_origin = RejectedOrigin::Forbid;
        assert_eq!(preview(&cors).status, Some(403));
    }

    #[test]
    fn the_sites_own_origin_and_cors_off_are_told_apart() {
        let own = preview_preflight(
            &domain(edge(&[])),
            "https://api.example.com",
            "GET",
            "/",
            "",
            false,
        )
        .expect("preview");
        assert_eq!(own.outcome, PreflightOutcome::SameOrigin);

        let off = preview_preflight(
            &domain(CorsConfig::default()),
            "https://a.test",
            "GET",
            "/",
            "",
            false,
        )
        .expect("preview");
        assert_eq!(off.outcome, PreflightOutcome::Backend);
    }

    #[test]
    fn every_error_of_a_domain_is_reported() {
        let mut domain = domain(edge(&["*"]));
        domain.cors.allow_credentials = true;
        domain.headers.response = serde_json::from_value(serde_json::json!([
            { "op": "set", "name": "X-A", "value": "{nope}" },
            { "op": "set", "name": "Bad Name", "value": "x" },
        ]))
        .expect("rules");

        let errors = check_domain(&domain);

        assert_eq!(errors.len(), 3, "{errors:?}");
        assert!(
            errors
                .iter()
                .any(|err| err.starts_with("headers.response[0]"))
        );
        assert!(
            errors
                .iter()
                .any(|err| err.starts_with("headers.response[1]"))
        );
        assert!(errors.iter().any(|err| err.starts_with("cors")));
    }
}
