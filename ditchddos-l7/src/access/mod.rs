//! The access gate of a domain: only people an OpenID Connect provider or a client certificate
//! vouches for reach what is behind it.

pub mod certificate;
mod oidc;

pub use certificate::ClientIdentity;

use crate::config::{AccessConfig, AccessMode, DomainConfig};
use crate::server::handler::{ReqBody, RespBody, full_response_body};
use crate::server::metadata::RequestContext;
use crate::waf::{RuleId, WafDecision, WafVerdict};
use http::header::{
    ACCEPT, ACCEPT_LANGUAGE, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderMap,
    HeaderName, HeaderValue,
};
use http::{Request, Response, StatusCode};

pub const CALLBACK_PATH: &str = "/_ditch/access/callback";
pub const LOGIN_PATH: &str = "/_ditch/access/login";
pub const LOGOUT_PATH: &str = "/_ditch/access/logout";

const OIDC_RULE: &str = "access:oidc";
const CERTIFICATE_RULE: &str = "access:certificate";

type Refused = Box<(Response<RespBody>, WafDecision)>;

/// Lets a request through with the visitor's name in `user_header`, or answers it.
pub(crate) async fn check(
    req: &mut Request<ReqBody>,
    ctx: &RequestContext,
    domain: &DomainConfig,
) -> Result<(), Refused> {
    let config = &domain.access;
    if config.mode == AccessMode::Off {
        return Ok(());
    }
    let user = match config.mode {
        AccessMode::Off => return Ok(()),
        AccessMode::ClientCertificate => certificate_user(req, ctx, domain),
        AccessMode::Oidc if config.is_public(req.uri().path()) => {
            strip_user_header(req.headers_mut(), config);
            if let Some(user) = oidc::session(req, ctx, domain) {
                set_user_header(req.headers_mut(), config, &user);
            }
            return Ok(());
        }
        AccessMode::Oidc => oidc::user(req, ctx, domain).await,
    };
    strip_user_header(req.headers_mut(), config);
    match user {
        Ok(user) => {
            set_user_header(req.headers_mut(), config, &user);
            Ok(())
        }
        Err(_) if config.is_public(req.uri().path()) => Ok(()),
        Err(refused) => Err(refused),
    }
}

/// What let a visitor open a tunnel, which would otherwise outlive their sign-in.
pub(crate) struct TunnelAccess {
    /// `None` while the gate was off.
    config: Option<Box<AccessConfig>>,
    secret: String,
    expires: Option<u64>,
}

impl TunnelAccess {
    pub(crate) fn of(req: &Request<ReqBody>, ctx: &RequestContext, domain: &DomainConfig) -> Self {
        let config = &domain.access;
        Self {
            config: (config.mode != AccessMode::Off).then(|| Box::new(config.clone())),
            secret: match config.mode {
                AccessMode::Oidc => ctx.config().server_secret_key.clone(),
                _ => String::new(),
            },
            expires: match config.mode {
                AccessMode::Oidc => oidc::session_expiry(req, ctx, domain),
                _ => None,
            },
        }
    }

    pub(crate) fn has_expired(&self) -> bool {
        self.expires
            .is_some_and(|at| at <= crate::challenge::unix_now())
    }

    /// Whether the gate still asks for what it asked for then. After any change of it the client
    /// reconnects through the new one.
    pub(crate) fn still_stands(
        &self,
        config: &crate::config::DitchConfig,
        domain: &DomainConfig,
    ) -> bool {
        match &self.config {
            None => domain.access.mode == AccessMode::Off,
            Some(admitted) => {
                **admitted == domain.access
                    && (admitted.mode != AccessMode::Oidc
                        || self.secret == config.server_secret_key)
            }
        }
    }
}

fn set_user_header(headers: &mut HeaderMap, config: &AccessConfig, user: &str) {
    if let Ok(name) = HeaderName::from_bytes(config.user_header.as_bytes())
        && let Ok(value) = HeaderValue::from_bytes(user.as_bytes())
    {
        headers.insert(name, value);
    }
}

/// Backends that turn headers into environment variables read `X_Access_User` as `X-Access-User`,
/// so every spelling goes.
fn strip_user_header(headers: &mut HeaderMap, config: &AccessConfig) {
    let plain = |name: &str| name.replace('_', "-").to_ascii_lowercase();
    let wanted = plain(&config.user_header);
    let sent: Vec<HeaderName> = headers
        .keys()
        .filter(|name| plain(name.as_str()) == wanted)
        .cloned()
        .collect();
    for name in sent {
        headers.remove(name);
    }
}

fn certificate_user(
    req: &Request<ReqBody>,
    ctx: &RequestContext,
    domain: &DomainConfig,
) -> Result<String, Refused> {
    let config = &domain.access.client_certificate;
    let refuse = |explain: &'static str| {
        let l = locale(req, ctx);
        let response = page(
            req,
            StatusCode::FORBIDDEN,
            l,
            l.tr("Access is limited"),
            l.tr(explain),
            None,
        );
        Err(refusal(CERTIFICATE_RULE, response))
    };
    // A certificate checked for another domain, or by authorities since replaced, proves nothing.
    let identity = ctx
        .connection()
        .client_certificate
        .as_ref()
        .filter(|identity| identity.domain == domain.domain && *identity.ca_pem == *config.ca_pem);
    match identity {
        Some(identity) if identity.is_allowed(config) => Ok(identity.name().to_owned()),
        Some(_) => refuse("Your certificate is not on the list for this site."),
        None => refuse("This site needs a client certificate, and your browser sent none."),
    }
}

fn refusal(rule: &'static str, response: Response<RespBody>) -> Refused {
    let status = response.status();
    let verdict = if status.is_redirection() || status == StatusCode::UNAUTHORIZED {
        // A visitor on the way to signing in is not an attack.
        WafVerdict::Challenge(None)
    } else {
        WafVerdict::Drop { status }
    };
    Box::new((response, WafDecision::new(RuleId::from(rule), verdict)))
}

fn locale(req: &Request<ReqBody>, ctx: &RequestContext) -> &'static crate::i18n::Locale {
    crate::i18n::domain_page_locale(
        ctx.config(),
        ctx.domain(),
        req.headers().get(ACCEPT_LANGUAGE),
    )
}

/// `link` is a path of this site and its text.
fn page(
    req: &Request<ReqBody>,
    status: StatusCode,
    l: &crate::i18n::Locale,
    title: &str,
    text: &str,
    link: Option<(&str, &str)>,
) -> Response<RespBody> {
    use crate::challenge::escape_html;
    let wants_page = req
        .headers()
        .get(ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("text/html"));
    let (content_type, body) = if wants_page {
        let link = link.map_or(String::new(), |(path, text)| {
            format!(
                "<p><a href=\"{}\">{}</a></p>\n",
                escape_html(path),
                escape_html(text)
            )
        });
        let html = format!(
            "<!DOCTYPE html>\n<html lang=\"{lang}\">\n<head>\n<meta charset=\"utf-8\">\n\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
             <meta name=\"robots\" content=\"noindex\">\n<title>{title}</title>\n<style>\n\
             body{{margin:0;min-height:100vh;display:grid;place-items:center;\
             font:16px/1.5 system-ui,sans-serif;background:#f6f7f9;color:#1d2330}}\n\
             main{{max-width:30rem;padding:2rem;text-align:center}}\n\
             h1{{font-size:1.5rem;margin:0 0 .75rem}}\na{{color:inherit}}\n\
             @media (prefers-color-scheme:dark){{body{{background:#14171c;color:#e6e8ec}}}}\n\
             </style>\n</head>\n<body>\n<main>\n<h1>{title}</h1>\n<p>{text}</p>\n{link}</main>\n\
             </body>\n</html>\n",
            lang = l.code(),
            title = escape_html(title),
            text = escape_html(text),
        );
        ("text/html; charset=utf-8", html)
    } else {
        ("text/plain; charset=utf-8", format!("{text}\n"))
    };
    let mut response = Response::new(full_response_body(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; \
             frame-ancestors 'none'",
        ),
    );
    crate::waf::without_body_for_head(response, req)
}
