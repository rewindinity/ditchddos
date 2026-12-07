use crate::config::{CorsConfig, CorsPathRule, RejectedOrigin, matches_domain_pattern};
use crate::waf::PathMatcher;
use http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE,
    ACCESS_CONTROL_REQUEST_METHOD, HOST, HeaderMap, HeaderName, HeaderValue, ORIGIN,
};
use http::{Method, Request};
use std::borrow::Cow;

pub(super) const ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK: HeaderName =
    HeaderName::from_static("access-control-request-private-network");
const ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK: HeaderName =
    HeaderName::from_static("access-control-allow-private-network");
const TRUE: HeaderValue = HeaderValue::from_static("true");
const ANY: HeaderValue = HeaderValue::from_static("*");

#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin<'a> {
    scheme: Cow<'a, str>,
    host: Cow<'a, str>,
    /// `None` for the scheme's default port, which browsers leave out.
    port: Option<u16>,
}

const fn default_port(scheme: &str) -> Option<u16> {
    match scheme.as_bytes() {
        b"http" | b"ws" => Some(80),
        b"https" | b"wss" => Some(443),
        _ => None,
    }
}

/// Browsers send origins in lowercase, so the copy is almost never made.
fn ascii_lowercase(text: &str) -> Cow<'_, str> {
    if text.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(text.to_ascii_lowercase())
    } else {
        Cow::Borrowed(text)
    }
}

impl<'a> Origin<'a> {
    fn parse(raw: &'a str) -> Result<Self, &'static str> {
        let (scheme, authority) = raw.split_once("://").ok_or("an origin needs a scheme")?;
        let scheme_ok = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if !scheme_ok {
            return Err("invalid scheme");
        }
        if authority.contains(['/', '?', '#', '@']) {
            return Err("an origin has no path, query, fragment or user");
        }

        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let (inside, after) = rest.split_once(']').ok_or("unclosed IPv6 address")?;
            let host = &authority[..=inside.len() + 1];
            match after {
                "" => (host, None),
                port => (host, Some(port.strip_prefix(':').ok_or("invalid port")?)),
            }
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        let host_ok = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b',' | b'"' | b'\\'));
        if !host_ok {
            return Err("invalid host");
        }

        let scheme = ascii_lowercase(scheme);
        let port = match port {
            Some(port) => Some(port.parse::<u16>().map_err(|_| "invalid port")?),
            None => None,
        }
        .filter(|port| Some(*port) != default_port(&scheme));
        Ok(Self {
            scheme,
            host: ascii_lowercase(host),
            port,
        })
    }

    fn into_owned(self) -> Origin<'static> {
        Origin {
            scheme: Cow::Owned(self.scheme.into_owned()),
            host: Cow::Owned(self.host.into_owned()),
            port: self.port,
        }
    }
}

#[derive(Debug, Default)]
struct OriginList {
    any: bool,
    null: bool,
    exact: Vec<Origin<'static>>,
    /// Hosts of the form `*.example.com`.
    wildcard: Vec<Origin<'static>>,
}

impl OriginList {
    fn compile(entries: &[String]) -> Result<Self, String> {
        let mut list = Self::default();
        for entry in entries {
            match entry.trim() {
                "*" => list.any = true,
                "null" => list.null = true,
                raw => {
                    let origin = Origin::parse(raw)
                        .map_err(|why| format!("allowed origin `{raw}`: {why}"))?
                        .into_owned();
                    if origin.host.starts_with("*.") {
                        list.wildcard.push(origin);
                    } else if origin.host.contains('*') {
                        return Err(format!(
                            "allowed origin `{raw}`: only a whole leftmost label may be `*`"
                        ));
                    } else {
                        list.exact.push(origin);
                    }
                }
            }
        }
        Ok(list)
    }

    fn admits(&self, origin: &Origin<'_>) -> bool {
        let same_place =
            |listed: &Origin<'_>| listed.scheme == origin.scheme && listed.port == origin.port;
        self.any
            || self
                .exact
                .iter()
                .any(|listed| same_place(listed) && listed.host == origin.host)
            || self.wildcard.iter().any(|listed| {
                same_place(listed) && matches_domain_pattern(&listed.host, &origin.host)
            })
    }
}

#[derive(Debug)]
struct CorsSet {
    origins: OriginList,
    methods: Option<HeaderValue>,
    headers: Option<HeaderValue>,
    expose: Option<HeaderValue>,
    credentials: bool,
    max_age: HeaderValue,
    private_network: bool,
}

fn joined(
    field: &str,
    entries: &[String],
    valid: impl Fn(&str) -> bool,
    credentials: bool,
) -> Result<Option<HeaderValue>, String> {
    let entries: Vec<&str> = entries.iter().map(|entry| entry.trim()).collect();
    for entry in &entries {
        if *entry == "*" {
            if credentials {
                return Err(format!(
                    "{field} cannot hold `*` with allow_credentials, which browsers then read as \
                     a literal name"
                ));
            }
        } else if !valid(entry) {
            return Err(format!("{field}: `{entry}` is not a valid token"));
        }
    }
    if entries.is_empty() {
        return Ok(None);
    }
    HeaderValue::from_str(&entries.join(", "))
        .map(Some)
        .map_err(|_| format!("{field} does not form a valid header value"))
}

impl CorsSet {
    fn compile(config: &CorsConfig, rule: Option<&CorsPathRule>) -> Result<Self, String> {
        let pick = |own: Option<&Vec<String>>, base: &Vec<String>| own.unwrap_or(base).clone();
        let origins = pick(
            rule.and_then(|rule| rule.allowed_origins.as_ref()),
            &config.allowed_origins,
        );
        let methods = pick(
            rule.and_then(|rule| rule.allowed_methods.as_ref()),
            &config.allowed_methods,
        );
        let headers = pick(
            rule.and_then(|rule| rule.allowed_headers.as_ref()),
            &config.allowed_headers,
        );
        let expose = pick(
            rule.and_then(|rule| rule.expose_headers.as_ref()),
            &config.expose_headers,
        );
        let credentials = rule
            .and_then(|rule| rule.allow_credentials)
            .unwrap_or(config.allow_credentials);
        let max_age = rule
            .and_then(|rule| rule.max_age_secs)
            .unwrap_or(config.max_age_secs);
        let private_network = rule
            .and_then(|rule| rule.allow_private_network)
            .unwrap_or(config.allow_private_network);

        let origins = OriginList::compile(&origins)?;
        if origins.any && credentials {
            return Err(
                "allowed_origins cannot hold `*` with allow_credentials; list the origins"
                    .to_string(),
            );
        }
        let is_method = |raw: &str| Method::from_bytes(raw.as_bytes()).is_ok();
        let is_header = |raw: &str| HeaderName::from_bytes(raw.as_bytes()).is_ok();
        Ok(Self {
            origins,
            methods: joined("allowed_methods", &methods, is_method, credentials)?,
            headers: joined("allowed_headers", &headers, is_header, credentials)?,
            expose: joined("expose_headers", &expose, is_header, credentials)?,
            credentials,
            max_age: HeaderValue::from(max_age),
            private_network,
        })
    }

    fn allow_origin(&self, raw: &HeaderValue, origin: Option<&Origin<'_>>) -> Option<HeaderValue> {
        match origin {
            None if raw.as_bytes() == b"null" && self.origins.null => Some(raw.clone()),
            Some(origin) if self.origins.admits(origin) => {
                Some(if self.origins.any { ANY } else { raw.clone() })
            }
            _ => None,
        }
    }
}

pub(super) struct CorsPolicy {
    base: CorsSet,
    paths: Vec<(PathMatcher, CorsSet)>,
    pub(super) on_errors: bool,
    forbid: bool,
}

pub(super) enum CorsRequest {
    /// No `Origin`, or the request's own.
    SameOrigin,
    Allowed {
        set: usize,
        allow_origin: HeaderValue,
        preflight: Option<PrivateNetwork>,
    },
    Refused {
        preflight: bool,
        forbid: bool,
    },
}

#[derive(Clone, Copy)]
pub(super) struct PrivateNetwork(bool);

impl CorsPolicy {
    pub(super) fn compile(config: &CorsConfig) -> Result<Self, String> {
        let mut paths = Vec::with_capacity(config.paths.len());
        for (index, rule) in config.paths.iter().enumerate() {
            let matcher = PathMatcher::compile(&rule.match_type, &rule.pattern)
                .map_err(|err| format!("cors.paths[{index}] `{}`: {err}", rule.pattern))?;
            let set = CorsSet::compile(config, Some(rule))
                .map_err(|err| format!("cors.paths[{index}] `{}`: {err}", rule.pattern))?;
            paths.push((matcher, set));
        }
        Ok(Self {
            base: CorsSet::compile(config, None).map_err(|err| format!("cors: {err}"))?,
            paths,
            on_errors: config.cors_on_errors,
            forbid: config.rejected_origin == RejectedOrigin::Forbid,
        })
    }

    fn set(&self, index: usize) -> &CorsSet {
        index
            .checked_sub(1)
            .and_then(|path| self.paths.get(path))
            .map_or(&self.base, |(_, set)| set)
    }

    pub(super) fn needs_path(&self) -> bool {
        !self.paths.is_empty()
    }

    pub(super) fn classify<B>(&self, req: &Request<B>, host: &str, path: &str) -> CorsRequest {
        let headers = req.headers();
        let Some(raw) = headers.get(ORIGIN) else {
            return CorsRequest::SameOrigin;
        };
        let origin = raw.to_str().ok().and_then(|raw| Origin::parse(raw).ok());
        if origin
            .as_ref()
            .is_some_and(|origin| is_own_origin(origin, host, request_port(req)))
        {
            return CorsRequest::SameOrigin;
        }

        let preflight =
            *req.method() == Method::OPTIONS && headers.contains_key(ACCESS_CONTROL_REQUEST_METHOD);
        let set = self
            .paths
            .iter()
            .position(|(matcher, _)| matcher.matches(path))
            .map_or(0, |index| index + 1);
        match self.set(set).allow_origin(raw, origin.as_ref()) {
            Some(allow_origin) => CorsRequest::Allowed {
                set,
                allow_origin,
                preflight: preflight.then(|| {
                    PrivateNetwork(
                        headers
                            .get(ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK)
                            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"true")),
                    )
                }),
            },
            None => CorsRequest::Refused {
                preflight,
                forbid: self.forbid,
            },
        }
    }

    pub(super) fn write_actual(&self, set: usize, allow_origin: &HeaderValue, out: &mut HeaderMap) {
        let set = self.set(set);
        out.insert(ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin.clone());
        if set.credentials {
            out.insert(ACCESS_CONTROL_ALLOW_CREDENTIALS, TRUE);
        }
        if let Some(expose) = &set.expose {
            out.insert(ACCESS_CONTROL_EXPOSE_HEADERS, expose.clone());
        }
    }

    /// The whole answer, `Vary: Origin` included, for the edge and the panel's preview alike.
    pub(super) fn write_preflight(
        &self,
        set: usize,
        allow_origin: &HeaderValue,
        private_network: PrivateNetwork,
        out: &mut HeaderMap,
    ) {
        let compiled = self.set(set);
        out.insert(ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin.clone());
        if compiled.credentials {
            out.insert(ACCESS_CONTROL_ALLOW_CREDENTIALS, TRUE);
        }
        if let Some(methods) = &compiled.methods {
            out.insert(ACCESS_CONTROL_ALLOW_METHODS, methods.clone());
        }
        if let Some(headers) = &compiled.headers {
            out.insert(ACCESS_CONTROL_ALLOW_HEADERS, headers.clone());
        }
        out.insert(ACCESS_CONTROL_MAX_AGE, compiled.max_age.clone());
        if compiled.private_network && private_network.0 {
            out.insert(ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK, TRUE);
        }
        super::ensure_vary_origin(out);
    }
}

fn request_port<B>(req: &Request<B>) -> Option<u16> {
    if let Some(authority) = req.uri().authority() {
        return authority.port_u16();
    }
    let host = req.headers().get(HOST)?.to_str().ok()?.trim();
    let after_host = match host.strip_prefix('[') {
        Some(rest) => rest.split_once(']')?.1,
        None => host.rsplit_once(':').map_or("", |(_, port)| port),
    };
    after_host.trim_start_matches(':').parse().ok()
}

/// Browsers send `Origin` on their own site's `POST` too, which `forbid` must not refuse. The
/// scheme is not compared, because TLS may end in front of DitchDDoS.
fn is_own_origin(origin: &Origin<'_>, host: &str, port: Option<u16>) -> bool {
    let default = default_port(&origin.scheme);
    let origin_host = origin.host.trim_start_matches('[').trim_end_matches(']');
    let host = host.trim_start_matches('[').trim_end_matches(']');
    origin_host == host && origin.port.or(default) == port.or(default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CorsMode, PathMatchType};

    fn policy(change: impl FnOnce(&mut CorsConfig)) -> CorsPolicy {
        let mut config = CorsConfig {
            mode: CorsMode::Edge,
            allowed_origins: vec![
                "https://app.example.com".into(),
                "https://*.example.com".into(),
                "http://localhost:3000".into(),
            ],
            ..CorsConfig::default()
        };
        change(&mut config);
        CorsPolicy::compile(&config).expect("valid cors")
    }

    fn request(method: Method, origin: Option<&str>, extra: &[(&str, &str)]) -> Request<()> {
        let mut builder = Request::builder()
            .method(method)
            .uri("/data")
            .header(HOST, "api.example.net");
        if let Some(origin) = origin {
            builder = builder.header(ORIGIN, origin);
        }
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        builder.body(()).expect("request")
    }

    fn allowed(cors: &CorsPolicy, origin: &str) -> Option<String> {
        let req = request(Method::GET, Some(origin), &[]);
        match cors.classify(&req, "api.example.net", "/data") {
            CorsRequest::Allowed { allow_origin, .. } => {
                Some(allow_origin.to_str().expect("ascii").to_owned())
            }
            CorsRequest::Refused { .. } => None,
            CorsRequest::SameOrigin => Some("same-origin".to_owned()),
        }
    }

    #[test]
    fn origins_match_exactly_or_by_one_wildcard_label_and_are_reflected() {
        let cors = policy(|_| {});

        for origin in [
            "https://app.example.com",
            "https://APP.example.com",
            "HTTPS://app.example.com",
            "https://CDN.Example.COM",
            "https://app.example.com:443",
            "https://cdn.example.com",
            "http://localhost:3000",
        ] {
            assert_eq!(allowed(&cors, origin).as_deref(), Some(origin), "{origin}");
        }
        for origin in [
            "http://app.example.com",
            "https://app.example.com:8443",
            "https://example.com",
            "https://a.b.example.com",
            "https://app.example.com.evil.net",
            "https://evilexample.com",
            "http://localhost:3001",
            "null",
            "not an origin",
        ] {
            assert_eq!(allowed(&cors, origin), None, "{origin}");
        }
    }

    #[test]
    fn null_needs_its_own_entry_even_beside_a_star() {
        let star = policy(|config| config.allowed_origins = vec!["*".into()]);
        assert_eq!(allowed(&star, "https://anyone.test").as_deref(), Some("*"));
        assert_eq!(allowed(&star, "null"), None);

        let listed = policy(|config| config.allowed_origins = vec!["null".into()]);
        assert_eq!(allowed(&listed, "null").as_deref(), Some("null"));
    }

    #[test]
    fn the_sites_own_origin_is_not_cross_origin() {
        let cors = policy(|config| config.rejected_origin = RejectedOrigin::Forbid);
        for origin in [
            "https://api.example.net",
            "http://api.example.net",
            "https://api.example.net:443",
            "HTTPS://API.Example.net",
        ] {
            assert_eq!(
                allowed(&cors, origin).as_deref(),
                Some("same-origin"),
                "{origin}"
            );
        }
        assert_eq!(allowed(&cors, "https://api.example.net:8443"), None);

        let req = Request::builder()
            .uri("/")
            .header(HOST, "api.example.net:8443")
            .header(ORIGIN, "https://api.example.net:8443")
            .body(())
            .expect("request");
        assert!(matches!(
            cors.classify(&req, "api.example.net", "/"),
            CorsRequest::SameOrigin
        ));
    }

    #[test]
    fn preflights_are_recognised_and_paths_override_the_domain() {
        let cors = policy(|config| {
            config.allow_credentials = true;
            config.allow_private_network = true;
            config.paths = vec![CorsPathRule {
                match_type: PathMatchType::Prefix,
                pattern: "/public/".into(),
                allowed_origins: Some(vec!["*".into()]),
                allowed_methods: None,
                allowed_headers: None,
                expose_headers: None,
                allow_credentials: Some(false),
                max_age_secs: Some(60),
                allow_private_network: None,
            }];
        });

        let preflight = request(
            Method::OPTIONS,
            Some("https://app.example.com"),
            &[
                ("access-control-request-method", "PUT"),
                ("access-control-request-private-network", "true"),
            ],
        );
        let CorsRequest::Allowed {
            set,
            allow_origin,
            preflight: Some(private_network),
        } = cors.classify(&preflight, "api.example.net", "/data")
        else {
            panic!("an allowed preflight");
        };
        let mut out = HeaderMap::new();
        cors.write_preflight(set, &allow_origin, private_network, &mut out);
        assert_eq!(out[ACCESS_CONTROL_ALLOW_ORIGIN], "https://app.example.com");
        assert_eq!(out[ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
        assert_eq!(out[ACCESS_CONTROL_ALLOW_METHODS], "GET, HEAD, POST");
        assert_eq!(out[ACCESS_CONTROL_MAX_AGE], "600");
        assert_eq!(out[ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK], "true");
        assert_eq!(out[http::header::VARY], "Origin");
        assert!(!out.contains_key(ACCESS_CONTROL_ALLOW_HEADERS));

        let options = request(Method::OPTIONS, Some("https://elsewhere.test"), &[]);
        let CorsRequest::Allowed {
            set,
            allow_origin,
            preflight: None,
        } = cors.classify(&options, "api.example.net", "/public/feed")
        else {
            panic!("a plain OPTIONS on the public path");
        };
        assert_eq!(allow_origin, "*");
        let mut out = HeaderMap::new();
        cors.write_actual(set, &allow_origin, &mut out);
        assert!(!out.contains_key(ACCESS_CONTROL_ALLOW_CREDENTIALS));
    }

    #[test]
    fn a_star_with_credentials_or_a_malformed_origin_is_refused() {
        let compile = |change: fn(&mut CorsConfig)| {
            let mut config = CorsConfig {
                mode: CorsMode::Edge,
                ..CorsConfig::default()
            };
            change(&mut config);
            CorsPolicy::compile(&config).err()
        };

        for (change, needle) in [
            (
                (|config: &mut CorsConfig| {
                    config.allowed_origins = vec!["*".into()];
                    config.allow_credentials = true;
                }) as fn(&mut CorsConfig),
                "allowed_origins",
            ),
            (
                |config| {
                    config.allowed_headers = vec!["*".into()];
                    config.allow_credentials = true;
                },
                "allowed_headers",
            ),
            (
                |config| config.allowed_origins = vec!["https://app.example.com/".into()],
                "no path",
            ),
            (
                |config| config.allowed_origins = vec!["app.example.com".into()],
                "scheme",
            ),
            (
                |config| config.allowed_origins = vec!["https://a*.example.com".into()],
                "leftmost",
            ),
            (
                |config| config.allowed_methods = vec!["GE T".into()],
                "allowed_methods",
            ),
            (
                |config| {
                    config.paths = vec![CorsPathRule {
                        match_type: PathMatchType::Regex,
                        pattern: "(".into(),
                        allowed_origins: None,
                        allowed_methods: None,
                        allowed_headers: None,
                        expose_headers: None,
                        allow_credentials: None,
                        max_age_secs: None,
                        allow_private_network: None,
                    }];
                },
                "cors.paths[0]",
            ),
        ] {
            let err = compile(change).expect(needle);
            assert!(err.contains(needle), "{err}");
        }
    }
}
