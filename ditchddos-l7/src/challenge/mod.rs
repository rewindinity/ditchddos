mod captcha;
pub(crate) mod clearance;
mod managed;
mod pow;
mod web;

use crate::config::{ChallengeType, TlsCertConfig};
use crate::server::handler::{ReqBody, RespBody, empty_response_body, plain_status_response};
use crate::server::metadata::RequestContext;
use http::header::{CACHE_CONTROL, HeaderValue, LOCATION};
use http::uri::PathAndQuery;
use http::{Request, Response, StatusCode, Uri};
use std::net::SocketAddr;

pub(crate) use captcha::verify_captcha;
pub use captcha::{TurnstileClient, VERIFY_CAPTCHA_PATH};
pub use clearance::{
    CLEARANCE_COOKIE, Clearance, ClearanceCheck, ClearanceKey, Cleared, ClientBinding, Transport,
    Verified, clearance_cookie, unix_now,
};
pub use pow::VERIFY_POW_PATH;
pub(crate) use pow::verify_pow;
pub(crate) use web::{WithoutAltSvc, escape_html, return_path};

#[must_use]
pub fn is_verify_path(path: &str) -> bool {
    path == VERIFY_POW_PATH || path == VERIFY_CAPTCHA_PATH
}

const NO_STORE: HeaderValue = HeaderValue::from_static("no-store");

/// Serves `demand`, or the domain's `active_type` without one. Falls back to a plain refusal
/// whenever a client cannot be given anything to solve: a weak server secret, a TLS client without
/// a fingerprint, or Turnstile without keys.
pub(crate) fn challenge_response(
    key: Option<&ClearanceKey>,
    req: &Request<ReqBody>,
    ctx: &RequestContext,
    demand: Option<ChallengeType>,
) -> Response<RespBody> {
    key.and_then(|key| {
        if !ctx.connection().is_encrypted() {
            // A proxy that terminates TLS would send the redirect straight back to itself, and a
            // domain without a certificate cannot finish a handshake.
            let no_certificate = ctx
                .domain()
                .is_some_and(|domain| matches!(domain.tls, TlsCertConfig::NoCertificate));
            return if ctx.client().proxy.is_some() || no_certificate {
                None
            } else {
                https_redirect(req, ctx)
            };
        }
        if web::cookies_dropped(req.headers()) {
            return Some(cookies_required());
        }
        let challenge = &ctx.domain()?.challenge;
        let kind = demand.unwrap_or(challenge.active_type);
        if kind == ChallengeType::Managed && wants_fallback(req) {
            return captcha::challenge_page(
                key,
                req.headers(),
                ctx,
                web::return_path(req),
                challenge.managed_fallback,
            );
        }
        if matches!(kind, ChallengeType::JsPow | ChallengeType::Managed) || challenge.pow_first_tier
        {
            pow::challenge_page(key, req, ctx, kind)
        } else {
            captcha::challenge_page(key, req.headers(), ctx, web::return_path(req), kind)
        }
    })
    .unwrap_or_else(|| {
        let mut resp = plain_status_response(StatusCode::FORBIDDEN, "Challenge required\n");
        resp.headers_mut().insert(CACHE_CONTROL, NO_STORE);
        resp
    })
}

/// A managed page's `<noscript>` link, for a browser that cannot run the check.
fn wants_fallback(req: &Request<ReqBody>) -> bool {
    req.uri()
        .query()
        .is_some_and(|query| query.split('&').any(|pair| pair == pow::CAPTCHA_QUERY))
}

fn cookies_required() -> Response<RespBody> {
    let mut resp = plain_status_response(
        StatusCode::FORBIDDEN,
        "Your browser did not keep the cookie this check sets. Allow cookies for this site and \
         try again in a couple of minutes.\n",
    );
    resp.headers_mut().insert(CACHE_CONTROL, NO_STORE);
    resp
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
        challenge_response(key.as_ref(), req, ctx, None)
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

    fn tls_context(config: DitchConfig) -> RequestContext {
        let (peer, local) = peer();
        let connection = ConnectionMetadata::tls(
            peer,
            local,
            TlsProtocolVersion::Tls13,
            None,
            None,
            Some(Ja4Fingerprint::from("t13d0000h2_aa_bb".to_string())),
        );
        context(config, "a.example.com", connection)
    }

    fn body_mentions(resp: Response<RespBody>, needle: &str) -> bool {
        use http_body_util::BodyExt;
        let body = futures_util::FutureExt::now_or_never(resp.into_body().collect())
            .expect("a complete body")
            .expect("body")
            .to_bytes();
        String::from_utf8_lossy(&body).contains(needle)
    }

    #[test]
    fn the_first_tier_serves_the_proof_of_work_before_any_captcha() {
        let mut config = config("0.0.0.0:443");
        config.domains[0].challenge.active_type = ChallengeType::Math;
        config.domains[0].challenge.pow_first_tier = true;

        let resp = respond(&get("/"), &tls_context(config));

        assert!(body_mentions(resp, r#"name="challenge_salt""#));
    }

    #[test]
    fn a_turnstile_domain_without_keys_is_refused() {
        let mut config = config("0.0.0.0:443");
        config.domains[0].challenge.active_type = ChallengeType::Turnstile;

        let resp = respond(&get("/"), &tls_context(config));

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(body_mentions(resp, "Challenge required"));
    }

    #[test]
    fn verify_paths_are_exact() {
        assert!(is_verify_path(VERIFY_POW_PATH));
        assert!(is_verify_path(VERIFY_CAPTCHA_PATH));
        for path in [
            "/",
            "/_ditch/verify",
            "/_ditch/verify/pow/",
            "/_ditch/verify/captcha2",
        ] {
            assert!(!is_verify_path(path), "{path}");
        }
    }
}
