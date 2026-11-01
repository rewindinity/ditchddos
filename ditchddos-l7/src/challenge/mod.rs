mod clearance;
mod pow;

use crate::config::ChallengeType;
use crate::server::handler::{ReqBody, RespBody, empty_response_body, plain_status_response};
use crate::server::metadata::RequestContext;
use http::header::{CACHE_CONTROL, HeaderValue, LOCATION};
use http::uri::PathAndQuery;
use http::{Request, Response, StatusCode, Uri};
use std::net::SocketAddr;

pub use clearance::{
    CLEARANCE_COOKIE, ClearanceCheck, ClearanceKey, ClientBinding, clearance_cookie, unix_now,
};
pub use pow::VERIFY_POW_PATH;
pub(crate) use pow::verify_pow;

const NO_STORE: HeaderValue = HeaderValue::from_static("no-store");

/// Falls back to a plain refusal whenever a client cannot be given anything to solve: a weak server
/// secret, a TLS client without a fingerprint, or a Captcha module that does not exist yet.
pub(crate) fn challenge_response(
    key: Option<&ClearanceKey>,
    req: &Request<ReqBody>,
    ctx: &RequestContext,
) -> Response<RespBody> {
    key.and_then(|key| {
        if !ctx.connection().is_encrypted() {
            return https_redirect(req, ctx);
        }
        match ctx.domain()?.challenge.active_type {
            ChallengeType::JsPow => pow::challenge_page(key, req, ctx),
            _ => None,
        }
    })
    .unwrap_or_else(|| {
        let mut resp = plain_status_response(StatusCode::FORBIDDEN, "Challenge required\n");
        resp.headers_mut().insert(CACHE_CONTROL, NO_STORE);
        resp
    })
}

/// A clearance needs a TLS fingerprint and a `Secure` cookie, so plain HTTP can never earn one.
/// Building a `Uri` rejects a wildcard-matched `Host` such as `evil/.example.com`, which would
/// otherwise turn this into an open redirect.
fn https_redirect(req: &Request<ReqBody>, ctx: &RequestContext) -> Option<Response<RespBody>> {
    let port = ctx
        .config()
        .listeners
        .https_bind
        .parse::<SocketAddr>()
        .map_or(0, |addr| addr.port());
    let authority = match port {
        0 | 443 => ctx.host().to_owned(),
        port => format!("{}:{port}", ctx.host()),
    };
    let path = req
        .uri()
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| PathAndQuery::from_static("/"));
    let location = Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(path)
        .build()
        .ok()?;

    let mut resp = Response::new(empty_response_body());
    *resp.status_mut() = StatusCode::TEMPORARY_REDIRECT;
    let headers = resp.headers_mut();
    headers.insert(LOCATION, HeaderValue::try_from(location.to_string()).ok()?);
    headers.insert(CACHE_CONTROL, NO_STORE);
    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DitchConfig, DomainConfig};
    use crate::server::metadata::ConnectionMetadata;
    use crate::tls::{Ja4Fingerprint, TlsProtocolVersion};
    use std::sync::Arc;

    fn config(https_bind: &str) -> DitchConfig {
        let domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "*.example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" }
        }))
        .expect("domain config");
        let mut config = DitchConfig {
            server_secret_key: "0123456789abcdef0123456789abcdef".to_string(),
            domains: vec![domain],
            ..DitchConfig::default()
        };
        config.listeners.https_bind = https_bind.to_string();
        config
    }

    fn peer() -> (SocketAddr, SocketAddr) {
        (
            "203.0.113.7:1000".parse().expect("peer"),
            "127.0.0.1:80".parse().expect("local"),
        )
    }

    fn context(config: DitchConfig, host: &str, connection: ConnectionMetadata) -> RequestContext {
        RequestContext::new(
            Arc::new(connection),
            Arc::new(config),
            host.to_string(),
            Some(0),
        )
    }

    fn plaintext(config: DitchConfig, host: &str) -> RequestContext {
        let (peer, local) = peer();
        context(config, host, ConnectionMetadata::plaintext(peer, local))
    }

    fn get(uri: &str) -> Request<ReqBody> {
        Request::builder()
            .uri(uri)
            .body(empty_response_body())
            .expect("request")
    }

    fn respond(req: &Request<ReqBody>, ctx: &RequestContext) -> Response<RespBody> {
        let key = ClearanceKey::from_config(ctx.config());
        challenge_response(key.as_ref(), req, ctx)
    }

    #[test]
    fn plain_http_is_sent_to_https_on_the_same_path() {
        let ctx = plaintext(config("0.0.0.0:443"), "a.example.com");

        let resp = respond(&get("/shop?item=1"), &ctx);

        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            resp.headers()[LOCATION],
            "https://a.example.com/shop?item=1"
        );
        assert_eq!(resp.headers()[CACHE_CONTROL], "no-store");
    }

    #[test]
    fn the_redirect_names_a_non_default_https_port() {
        let ctx = plaintext(config("0.0.0.0:8443"), "a.example.com");

        let resp = respond(&get("/"), &ctx);

        assert_eq!(resp.headers()[LOCATION], "https://a.example.com:8443/");
    }

    #[test]
    fn a_host_that_would_redirect_off_site_is_refused() {
        for host in [
            "evil/.example.com",
            "evil#.example.com",
            "evil?.example.com",
        ] {
            let ctx = plaintext(config("0.0.0.0:443"), host);

            let resp = respond(&get("/"), &ctx);

            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{host}");
            assert!(!resp.headers().contains_key(LOCATION));
        }
    }

    #[test]
    fn a_weak_secret_is_refused_outright_instead_of_redirected() {
        let weak = DitchConfig {
            server_secret_key: DitchConfig::default().server_secret_key,
            ..config("0.0.0.0:443")
        };
        let ctx = plaintext(weak, "a.example.com");

        let resp = respond(&get("/"), &ctx);

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(!resp.headers().contains_key(LOCATION));
    }

    #[test]
    fn a_tls_client_without_a_fingerprint_is_refused() {
        let (peer, local) = peer();
        let connection =
            ConnectionMetadata::tls(peer, local, TlsProtocolVersion::Tls13, None, None, None);
        let ctx = context(config("0.0.0.0:443"), "a.example.com", connection);

        assert_eq!(respond(&get("/"), &ctx).status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn only_js_pow_serves_the_page_for_now() {
        let (peer, local) = peer();
        for active_type in [
            ChallengeType::TotalBasic,
            ChallengeType::Math,
            ChallengeType::Color,
            ChallengeType::Balloons,
            ChallengeType::Turnstile,
        ] {
            let connection = ConnectionMetadata::tls(
                peer,
                local,
                TlsProtocolVersion::Tls13,
                None,
                None,
                Some(Ja4Fingerprint::from("t13d0000h2_aa_bb".to_string())),
            );
            let mut config = config("0.0.0.0:443");
            config.domains[0].challenge.active_type = active_type;
            let ctx = context(config, "a.example.com", connection);

            let resp = respond(&get("/"), &ctx);

            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            assert!(
                !resp
                    .headers()
                    .contains_key(http::header::CONTENT_SECURITY_POLICY)
            );
        }
    }
}
