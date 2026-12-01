use crate::config::{
    CorsMode, DomainConfig, HeaderCondition, HeaderOp, HeaderRule, HeadersConfig, SecurityPreset,
    StatusRange,
};
use crate::waf::PathMatcher;
use http::header::{
    HeaderMap, HeaderName, HeaderValue, REFERRER_POLICY, SET_COOKIE, STRICT_TRANSPORT_SECURITY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use http::{Method, StatusCode};

/// What DitchDDoS frames, routes or signs itself.
const PROTECTED: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "content-encoding",
    "host",
];

/// Only `trusted_proxies` decides what these say.
const FORWARDING: &[&str] = &[
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-real-ip",
    "forwarded",
];

const ACCESS_CONTROL: &str = "access-control-";
const CROSS_ORIGIN_OPENER_POLICY: HeaderName =
    HeaderName::from_static("cross-origin-opener-policy");

const DITCH_COOKIE_PREFIX: &str = "__ditch_";

fn is_ditch_cookie(value: &HeaderValue) -> bool {
    value
        .as_bytes()
        .trim_ascii_start()
        .starts_with(DITCH_COOKIE_PREFIX.as_bytes())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Var {
    ClientIp,
    Country,
    RayId,
    Ja4,
    Scheme,
    Host,
    Domain,
}

impl Var {
    pub(super) const ALL: [Self; 7] = [
        Self::ClientIp,
        Self::Country,
        Self::RayId,
        Self::Ja4,
        Self::Scheme,
        Self::Host,
        Self::Domain,
    ];

    const fn bit(self) -> u8 {
        1 << self as u8
    }

    fn named(name: &str) -> Option<Self> {
        Some(match name {
            "client_ip" => Self::ClientIp,
            "country" => Self::Country,
            "ray_id" => Self::RayId,
            "ja4" => Self::Ja4,
            "scheme" => Self::Scheme,
            "host" => Self::Host,
            "domain" => Self::Domain,
            _ => return None,
        })
    }
}

pub(super) trait Vars {
    fn get(&self, var: Var) -> &str;
}

enum Piece {
    Text(String),
    Var(Var),
}

impl Piece {
    fn text<'a>(&'a self, vars: &'a dyn Vars) -> &'a str {
        match self {
            Self::Text(text) => text,
            Self::Var(var) => vars.get(*var),
        }
    }
}

enum Template {
    Fixed(HeaderValue),
    Filled(Vec<Piece>),
}

impl Template {
    /// `{name}` must name a [`Var`]. Anything else in braces stays literal text.
    fn compile(raw: &str) -> Result<Self, String> {
        let mut pieces = Vec::new();
        let mut text = String::new();
        let mut rest = raw;
        while let Some(open) = rest.find('{') {
            text.push_str(&rest[..open]);
            let after = &rest[open + 1..];
            let name_len = after
                .bytes()
                .take_while(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
                .count();
            if name_len > 0 && after.as_bytes().get(name_len) == Some(&b'}') {
                let name = &after[..name_len];
                let var =
                    Var::named(name).ok_or_else(|| format!("unknown variable `{{{name}}}`"))?;
                if !text.is_empty() {
                    pieces.push(Piece::Text(std::mem::take(&mut text)));
                }
                pieces.push(Piece::Var(var));
                rest = &after[name_len + 1..];
            } else {
                text.push('{');
                rest = after;
            }
        }
        text.push_str(rest);
        if !text.is_empty() {
            pieces.push(Piece::Text(text));
        }

        let invalid = || "not a valid header value".to_string();
        for piece in &pieces {
            if let Piece::Text(text) = piece {
                HeaderValue::from_str(text).map_err(|_| invalid())?;
            }
        }
        match pieces.as_slice() {
            [] => Ok(Self::Fixed(HeaderValue::from_static(""))),
            [Piece::Text(text)] => Ok(Self::Fixed(
                HeaderValue::from_str(text).map_err(|_| invalid())?,
            )),
            _ => Ok(Self::Filled(pieces)),
        }
    }

    fn uses(&self, wanted: Var) -> bool {
        matches!(self, Self::Filled(pieces) if pieces.iter().any(|piece| matches!(piece, Piece::Var(var) if *var == wanted)))
    }

    /// `None` when a substituted value is not a valid header value.
    fn render(&self, vars: &dyn Vars) -> Option<HeaderValue> {
        match self {
            Self::Fixed(value) => Some(value.clone()),
            Self::Filled(pieces) if pieces.len() == 1 => {
                HeaderValue::from_str(pieces[0].text(vars)).ok()
            }
            Self::Filled(pieces) => {
                let len = pieces.iter().map(|piece| piece.text(vars).len()).sum();
                let mut out = String::with_capacity(len);
                for piece in pieces {
                    out.push_str(piece.text(vars));
                }
                HeaderValue::from_str(&out).ok()
            }
        }
    }
}

enum NameMatch {
    Exact(HeaderName),
    /// Lower case, without the `*`.
    Prefix(String),
}

impl NameMatch {
    fn matches(&self, name: &HeaderName) -> bool {
        match self {
            Self::Exact(exact) => exact == name,
            Self::Prefix(prefix) => name.as_str().starts_with(prefix.as_str()),
        }
    }
}

#[derive(Default)]
struct Condition {
    path: Option<PathMatcher>,
    methods: Vec<Method>,
    status: Option<StatusRange>,
}

impl Condition {
    fn compile(when: Option<&HeaderCondition>, response: bool) -> Result<Self, String> {
        let Some(when) = when else {
            return Ok(Self::default());
        };
        let path = match (&when.match_type, &when.pattern) {
            (Some(match_type), Some(pattern)) => Some(
                PathMatcher::compile(match_type, pattern)
                    .map_err(|err| format!("when.pattern `{pattern}`: {err}"))?,
            ),
            (None, None) => None,
            _ => return Err("when needs both match_type and pattern".to_string()),
        };
        let methods = when
            .methods
            .iter()
            .map(|method| {
                Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes())
                    .map_err(|_| format!("when.methods: `{method}` is not a method"))
            })
            .collect::<Result<_, _>>()?;
        if when.status.is_some() && !response {
            return Err("when.status applies to response rules only".to_string());
        }
        Ok(Self {
            path,
            methods,
            status: when.status,
        })
    }

    fn holds(&self, path: &str, method: &Method, status: Option<StatusCode>) -> bool {
        self.path
            .as_ref()
            .is_none_or(|matcher| matcher.matches(path))
            && (self.methods.is_empty() || self.methods.contains(method))
            && self
                .status
                .is_none_or(|range| status.is_some_and(|status| range.contains(status.as_u16())))
    }
}

struct CompiledRule {
    op: HeaderOp,
    name: NameMatch,
    value: Option<Template>,
    when: Condition,
}

/// Where a set of rules applies, which decides what they may not touch.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Request,
    Response,
}

impl Side {
    const fn list(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }

    fn untouchable(self, name: &str, cors_edge: bool) -> bool {
        PROTECTED.contains(&name)
            || (self == Self::Request && FORWARDING.contains(&name))
            || (self == Self::Response && cors_edge && name.starts_with(ACCESS_CONTROL))
    }
}

impl CompiledRule {
    fn compile(rule: &HeaderRule, side: Side, cors_edge: bool) -> Result<Self, String> {
        let raw = rule.name.trim();
        let name = match raw.strip_suffix('*') {
            Some(prefix) if rule.op == HeaderOp::Remove => {
                let prefix = prefix.to_ascii_lowercase();
                if !prefix.is_empty() && HeaderName::from_bytes(prefix.as_bytes()).is_err() {
                    return Err("not a valid header name prefix".to_string());
                }
                NameMatch::Prefix(prefix)
            }
            Some(_) => return Err("only `remove` takes a name ending in `*`".to_string()),
            None => {
                let name = HeaderName::from_bytes(raw.as_bytes())
                    .map_err(|_| "not a valid header name".to_string())?;
                if side.untouchable(name.as_str(), cors_edge) {
                    return Err(match side {
                        Side::Response if name.as_str().starts_with(ACCESS_CONTROL) => {
                            "CORS mode `edge` writes this header itself".to_string()
                        }
                        _ => "DitchDDoS manages this header".to_string(),
                    });
                }
                NameMatch::Exact(name)
            }
        };

        let value = match (rule.op, &rule.value) {
            (HeaderOp::Remove, None) => None,
            (HeaderOp::Remove, Some(_)) => return Err("`remove` takes no value".to_string()),
            (_, None) => return Err("needs a value".to_string()),
            (_, Some(value)) => {
                let template = Template::compile(value)?;
                if matches!(&name, NameMatch::Exact(name) if *name == SET_COOKIE)
                    && value.trim_start().starts_with(DITCH_COOKIE_PREFIX)
                {
                    return Err(format!(
                        "cookies named `{DITCH_COOKIE_PREFIX}*` belong to DitchDDoS"
                    ));
                }
                Some(template)
            }
        };

        Ok(Self {
            op: rule.op,
            name,
            value,
            when: Condition::compile(rule.when.as_ref(), side == Side::Response)?,
        })
    }

    fn uses(&self, var: Var) -> bool {
        self.value.as_ref().is_some_and(|value| value.uses(var))
    }

    /// Returns `false` for a value that could not be rendered, which is skipped.
    fn apply(&self, headers: &mut HeaderMap, side: Side, cors_edge: bool, vars: &dyn Vars) -> bool {
        let name = match &self.name {
            NameMatch::Exact(name) => name,
            NameMatch::Prefix(_) => {
                let doomed: Vec<HeaderName> = headers
                    .keys()
                    .filter(|name| {
                        self.name.matches(name) && !side.untouchable(name.as_str(), cors_edge)
                    })
                    .cloned()
                    .collect();
                for name in &doomed {
                    remove(headers, name);
                }
                return true;
            }
        };

        let value = match &self.value {
            Some(template) => match template.render(vars) {
                Some(value) => Some(value),
                None => return false,
            },
            None => None,
        };
        match (self.op, value) {
            (HeaderOp::Remove, _) => remove(headers, name),
            (HeaderOp::Set, Some(value)) => {
                remove(headers, name);
                headers.append(name.clone(), value);
            }
            (HeaderOp::Append, Some(value)) => {
                headers.append(name.clone(), value);
            }
            (HeaderOp::SetIfAbsent, Some(value)) => {
                if !headers.contains_key(name) {
                    headers.insert(name.clone(), value);
                }
            }
            (_, None) => {}
        }
        true
    }
}

/// Keeps DitchDDoS's own cookies, such as a refreshed clearance.
fn remove(headers: &mut HeaderMap, name: &HeaderName) {
    if *name != SET_COOKIE {
        headers.remove(name);
        return;
    }
    let kept: Vec<HeaderValue> = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter(|value| is_ditch_cookie(value))
        .cloned()
        .collect();
    headers.remove(SET_COOKIE);
    for value in kept {
        headers.append(SET_COOKIE, value);
    }
}

struct PresetHeader {
    name: HeaderName,
    value: HeaderValue,
    tls_only: bool,
}

fn preset_headers(preset: SecurityPreset) -> Vec<PresetHeader> {
    let header = |name, value, tls_only| PresetHeader {
        name,
        value: HeaderValue::from_static(value),
        tls_only,
    };
    let basic = || {
        vec![
            header(X_CONTENT_TYPE_OPTIONS, "nosniff", false),
            header(REFERRER_POLICY, "strict-origin-when-cross-origin", false),
            header(X_FRAME_OPTIONS, "SAMEORIGIN", false),
        ]
    };
    match preset {
        SecurityPreset::Off => Vec::new(),
        SecurityPreset::Basic => basic(),
        SecurityPreset::Strict => {
            let mut headers = basic();
            headers.push(header(STRICT_TRANSPORT_SECURITY, "max-age=31536000", true));
            headers.push(header(CROSS_ORIGIN_OPENER_POLICY, "same-origin", false));
            headers
        }
    }
}

pub(super) struct HeaderPolicy {
    request: Vec<CompiledRule>,
    response: Vec<CompiledRule>,
    preset: Vec<PresetHeader>,
    pub(super) apply_to_errors: bool,
    cors_edge: bool,
    /// One bit per [`Var`] a rule's value names.
    used: u8,
    /// Whether a rule's condition names a path.
    needs_path: bool,
}

pub(super) struct Matched<'a> {
    pub(super) path: &'a str,
    pub(super) method: &'a Method,
    pub(super) encrypted: bool,
}

impl HeaderPolicy {
    /// Invalid rules are left out and reported, so one bad rule cannot disable the others.
    pub(super) fn compile(domain: &DomainConfig) -> (Self, Vec<String>) {
        let config: &HeadersConfig = &domain.headers;
        let cors_edge = domain.cors.mode == CorsMode::Edge;
        let mut errors = Vec::new();
        let mut compile = |rules: &[HeaderRule], side: Side| {
            rules
                .iter()
                .enumerate()
                .filter_map(|(index, rule)| {
                    CompiledRule::compile(rule, side, cors_edge)
                        .map_err(|err| {
                            errors.push(format!(
                                "headers.{}[{index}] `{}`: {err}",
                                side.list(),
                                rule.name
                            ));
                        })
                        .ok()
                })
                .collect::<Vec<_>>()
        };
        let request = compile(&config.request, Side::Request);
        let response = compile(&config.response, Side::Response);

        let mut preset = preset_headers(config.security_preset);
        preset.retain(|header| !response.iter().any(|rule| rule.name.matches(&header.name)));
        let rules = || request.iter().chain(&response);
        let used = Var::ALL
            .into_iter()
            .filter(|var| rules().any(|rule| rule.uses(*var)))
            .fold(0, |used, var| used | var.bit());
        let needs_path = rules().any(|rule| rule.when.path.is_some());

        (
            Self {
                request,
                response,
                preset,
                apply_to_errors: config.apply_to_errors,
                cors_edge,
                used,
                needs_path,
            },
            errors,
        )
    }

    pub(super) fn is_empty(&self) -> bool {
        self.request.is_empty() && self.response.is_empty() && self.preset.is_empty()
    }

    pub(super) const fn has_request_rules(&self) -> bool {
        !self.request.is_empty()
    }

    pub(super) const fn uses(&self, var: Var) -> bool {
        self.used & var.bit() != 0
    }

    pub(super) const fn uses_any(&self) -> bool {
        self.used != 0
    }

    pub(super) const fn needs_path(&self) -> bool {
        self.needs_path
    }

    /// Returns how many rules were skipped.
    pub(super) fn apply_request(
        &self,
        headers: &mut HeaderMap,
        request: &Matched<'_>,
        vars: &dyn Vars,
    ) -> u64 {
        Self::apply(
            &self.request,
            headers,
            request,
            None,
            Side::Request,
            self.cors_edge,
            vars,
        )
    }

    /// Returns how many rules were skipped.
    pub(super) fn apply_response(
        &self,
        headers: &mut HeaderMap,
        request: &Matched<'_>,
        status: StatusCode,
        vars: &dyn Vars,
    ) -> u64 {
        let skipped = Self::apply(
            &self.response,
            headers,
            request,
            Some(status),
            Side::Response,
            self.cors_edge,
            vars,
        );
        for header in &self.preset {
            if (request.encrypted || !header.tls_only) && !headers.contains_key(&header.name) {
                headers.insert(header.name.clone(), header.value.clone());
            }
        }
        skipped
    }

    fn apply(
        rules: &[CompiledRule],
        headers: &mut HeaderMap,
        request: &Matched<'_>,
        status: Option<StatusCode>,
        side: Side,
        cors_edge: bool,
        vars: &dyn Vars,
    ) -> u64 {
        rules
            .iter()
            .filter(|rule| rule.when.holds(request.path, request.method, status))
            .filter(|rule| !rule.apply(headers, side, cors_edge, vars))
            .count() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CorsConfig;

    struct Fixed;

    impl Vars for Fixed {
        fn get(&self, var: Var) -> &str {
            match var {
                Var::ClientIp => "203.0.113.7",
                Var::Country => "PL",
                Var::RayId => "00000000000000ab",
                Var::Ja4 => "t13d1516h2_8daaf6152771_02713d6af862",
                Var::Scheme => "https",
                Var::Host => "www.example.com",
                Var::Domain => "line\nbreak",
            }
        }
    }

    fn domain(headers: serde_json::Value, cors_edge: bool) -> DomainConfig {
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
            "headers": headers,
        }))
        .expect("domain");
        if cors_edge {
            domain.cors = CorsConfig {
                mode: CorsMode::Edge,
                ..CorsConfig::default()
            };
        }
        domain
    }

    fn compiled(headers: serde_json::Value) -> HeaderPolicy {
        let (policy, errors) = HeaderPolicy::compile(&domain(headers, false));
        assert_eq!(errors, Vec::<String>::new());
        policy
    }

    fn errors(headers: serde_json::Value, cors_edge: bool) -> Vec<String> {
        HeaderPolicy::compile(&domain(headers, cors_edge)).1
    }

    const GET: Matched<'static> = Matched {
        path: "/api/users",
        method: &Method::GET,
        encrypted: true,
    };

    fn map(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, HeaderValue::from_static(value));
        }
        headers
    }

    #[test]
    fn every_operation_does_what_it_says() {
        let policy = compiled(serde_json::json!({
            "response": [
                { "op": "set", "name": "X-Set", "value": "new" },
                { "op": "append", "name": "X-Append", "value": "second" },
                { "op": "set_if_absent", "name": "X-Kept", "value": "ignored" },
                { "op": "set_if_absent", "name": "X-Added", "value": "added" },
                { "op": "remove", "name": "Server" },
                { "op": "remove", "name": "X-Debug-*" }
            ]
        }));
        let mut headers = map(&[
            ("x-set", "old"),
            ("x-set", "older"),
            ("x-append", "first"),
            ("x-kept", "backend"),
            ("server", "nginx"),
            ("x-debug-sql", "select"),
            ("x-debug-time", "3ms"),
            ("x-debugger", "stays"),
        ]);

        let skipped = policy.apply_response(&mut headers, &GET, StatusCode::OK, &Fixed);

        assert_eq!(skipped, 0);
        let all = |name: &str| -> Vec<&str> {
            headers
                .get_all(name)
                .iter()
                .map(|value| value.to_str().expect("ascii"))
                .collect()
        };
        assert_eq!(all("x-set"), ["new"]);
        assert_eq!(all("x-append"), ["first", "second"]);
        assert_eq!(all("x-kept"), ["backend"]);
        assert_eq!(all("x-added"), ["added"]);
        assert!(all("server").is_empty());
        assert!(all("x-debug-sql").is_empty() && all("x-debug-time").is_empty());
        assert_eq!(all("x-debugger"), ["stays"]);
    }

    #[test]
    fn variables_are_filled_in_and_an_invalid_result_is_skipped() {
        let policy = compiled(serde_json::json!({
            "request": [
                { "op": "set", "name": "X-Client", "value": "{client_ip} from {country}, ray {ray_id}" },
                { "op": "set", "name": "X-Tls", "value": "{scheme}://{host} {ja4} {not a var}" },
                { "op": "set", "name": "X-Domain", "value": "{domain}" }
            ]
        }));
        assert!(policy.uses(Var::Country));

        let mut headers = HeaderMap::new();
        let skipped = policy.apply_request(&mut headers, &GET, &Fixed);

        assert_eq!(skipped, 1, "the domain renders a line break");
        assert_eq!(
            headers["x-client"],
            "203.0.113.7 from PL, ray 00000000000000ab"
        );
        assert_eq!(
            headers["x-tls"],
            "https://www.example.com t13d1516h2_8daaf6152771_02713d6af862 {not a var}"
        );
        assert!(!headers.contains_key("x-domain"));
    }

    #[test]
    fn conditions_check_path_method_and_status() {
        let policy = compiled(serde_json::json!({
            "response": [
                { "op": "set", "name": "Cache-Control", "value": "no-store",
                  "when": { "match_type": "prefix", "pattern": "/api/" } },
                { "op": "set", "name": "X-Writes", "value": "1", "when": { "methods": ["post", "PUT"] } },
                { "op": "set", "name": "X-Failed", "value": "1", "when": { "status": "5xx" } }
            ]
        }));

        let mut get_ok = HeaderMap::new();
        policy.apply_response(&mut get_ok, &GET, StatusCode::OK, &Fixed);
        assert_eq!(get_ok["cache-control"], "no-store");
        assert!(!get_ok.contains_key("x-writes") && !get_ok.contains_key("x-failed"));

        let post = Matched {
            path: "/static/app.js",
            method: &Method::POST,
            encrypted: true,
        };
        let mut post_failed = HeaderMap::new();
        policy.apply_response(&mut post_failed, &post, StatusCode::BAD_GATEWAY, &Fixed);
        assert!(!post_failed.contains_key("cache-control"));
        assert_eq!(post_failed["x-writes"], "1");
        assert_eq!(post_failed["x-failed"], "1");
    }

    #[test]
    fn a_preset_fills_only_what_rules_and_the_backend_leave_alone() {
        let policy = compiled(serde_json::json!({
            "security_preset": "strict",
            "response": [{ "op": "remove", "name": "X-Frame-Options" }]
        }));

        let mut headers = map(&[("referrer-policy", "no-referrer")]);
        policy.apply_response(&mut headers, &GET, StatusCode::OK, &Fixed);
        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert_eq!(headers["referrer-policy"], "no-referrer");
        assert!(!headers.contains_key("x-frame-options"));
        assert_eq!(headers["strict-transport-security"], "max-age=31536000");
        assert_eq!(headers["cross-origin-opener-policy"], "same-origin");

        let plaintext = Matched {
            encrypted: false,
            ..GET
        };
        let mut headers = HeaderMap::new();
        policy.apply_response(&mut headers, &plaintext, StatusCode::OK, &Fixed);
        assert!(!headers.contains_key("strict-transport-security"));
    }

    #[test]
    fn wildcards_and_set_cookie_leave_what_ditchddos_owns() {
        let policy = compiled(serde_json::json!({
            "request": [{ "op": "remove", "name": "X-*" }],
            "response": [
                { "op": "set", "name": "Set-Cookie", "value": "theme=dark" },
                { "op": "remove", "name": "*" }
            ]
        }));

        let mut request = map(&[
            ("x-forwarded-for", "203.0.113.7"),
            ("x-real-ip", "203.0.113.7"),
            ("x-custom", "gone"),
        ]);
        policy.apply_request(&mut request, &GET, &Fixed);
        assert_eq!(request.len(), 2);
        assert!(!request.contains_key("x-custom"));

        let mut response = map(&[
            ("set-cookie", "__ditch_clearance=abc; Secure"),
            ("set-cookie", "session=1"),
            ("content-length", "5"),
            ("content-type", "text/plain"),
        ]);
        policy.apply_response(&mut response, &GET, StatusCode::OK, &Fixed);
        let cookies: Vec<_> = response.get_all(SET_COOKIE).iter().collect();
        assert_eq!(cookies, ["__ditch_clearance=abc; Secure"]);
        assert_eq!(response["content-length"], "5");
        assert!(!response.contains_key("content-type"));
    }

    #[test]
    fn protected_and_malformed_rules_are_refused_with_their_place() {
        let cases = [
            (
                serde_json::json!({ "request": [{ "op": "set", "name": "X-Forwarded-For", "value": "1.2.3.4" }] }),
                false,
                "headers.request[0] `X-Forwarded-For`",
            ),
            (
                serde_json::json!({ "response": [{ "op": "set", "name": "X-Forwarded-For", "value": "ok" }, { "op": "remove", "name": "Transfer-Encoding" }] }),
                false,
                "headers.response[1] `Transfer-Encoding`",
            ),
            (
                serde_json::json!({ "response": [{ "op": "set", "name": "Host", "value": "x" }] }),
                false,
                "manages",
            ),
            (
                serde_json::json!({ "response": [{ "op": "set", "name": "Access-Control-Allow-Origin", "value": "*" }] }),
                true,
                "CORS mode",
            ),
            (
                serde_json::json!({ "response": [{ "op": "set", "name": "Set-Cookie", "value": "__ditch_clearance=forged" }] }),
                false,
                "belong to DitchDDoS",
            ),
            (
                serde_json::json!({ "response": [{ "op": "set", "name": "X-A", "value": "{nope}" }] }),
                false,
                "unknown variable `{nope}`",
            ),
            (
                serde_json::json!({ "response": [{ "op": "set", "name": "X-A", "value": "a\u{7f}" }] }),
                false,
                "valid header value",
            ),
            (
                serde_json::json!({ "response": [{ "op": "set", "name": "X-A*", "value": "a" }] }),
                false,
                "only `remove`",
            ),
            (
                serde_json::json!({ "response": [{ "op": "remove", "name": "X-A", "value": "a" }] }),
                false,
                "takes no value",
            ),
            (
                serde_json::json!({ "response": [{ "op": "append", "name": "X-A" }] }),
                false,
                "needs a value",
            ),
            (
                serde_json::json!({ "response": [{ "op": "set", "name": "Bad Name", "value": "a" }] }),
                false,
                "header name",
            ),
            (
                serde_json::json!({ "request": [{ "op": "set", "name": "X-A", "value": "a", "when": { "status": "4xx" } }] }),
                false,
                "response rules only",
            ),
            (
                serde_json::json!({ "response": [{ "op": "set", "name": "X-A", "value": "a", "when": { "pattern": "/a" } }] }),
                false,
                "both match_type",
            ),
            (
                serde_json::json!({ "response": [{ "op": "set", "name": "X-A", "value": "a", "when": { "match_type": "regex", "pattern": "(" } }] }),
                false,
                "when.pattern",
            ),
        ];
        for (headers, cors_edge, needle) in cases {
            let errors = errors(headers, cors_edge);
            assert_eq!(errors.len(), 1, "{needle}: {errors:?}");
            assert!(errors[0].contains(needle), "{}", errors[0]);
        }

        assert_eq!(
            errors(
                serde_json::json!({ "response": [{ "op": "set", "name": "Access-Control-Allow-Origin", "value": "*" }] }),
                false
            ),
            Vec::<String>::new(),
            "with CORS off the backend's own CORS headers may be edited"
        );
    }

    #[test]
    fn what_a_policy_uses_is_what_its_rules_name() {
        for headers in [
            serde_json::json!({}),
            serde_json::json!({ "security_preset": "strict" }),
            serde_json::json!({ "request": [{ "op": "set", "name": "X-A", "value": "{client_ip} {country}" }] }),
            serde_json::json!({ "response": [{ "op": "set", "name": "X-Ray", "value": "{ray_id}" }] }),
            serde_json::json!({
                "request": [{ "op": "set", "name": "X-B", "value": "{scheme}://{host}", "when": { "match_type": "prefix", "pattern": "/api/" } }],
                "response": [{ "op": "set", "name": "X-C", "value": "{domain} {ja4}" }, { "op": "remove", "name": "Server" }],
            }),
            serde_json::json!({ "response": [{ "op": "set", "name": "X-D", "value": "plain", "when": { "status": "4xx" } }] }),
            serde_json::json!({ "response": [{ "op": "remove", "name": "X-E", "when": { "match_type": "exact", "pattern": "/x" } }] }),
        ] {
            let policy = compiled(headers.clone());
            let rules = || policy.request.iter().chain(&policy.response);
            let mut any = false;
            for var in Var::ALL {
                let named = rules().any(|rule| rule.uses(var));
                any |= named;
                assert_eq!(policy.uses(var), named, "{var:?} {headers}");
            }
            assert_eq!(policy.uses_any(), any, "{headers}");
            assert_eq!(
                policy.needs_path(),
                rules().any(|rule| rule.when.path.is_some()),
                "{headers}"
            );
        }
    }
}
