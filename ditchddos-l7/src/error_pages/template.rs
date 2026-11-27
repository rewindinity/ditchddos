use super::ray::RayId;
use crate::i18n::{Locale, PerLocale};
use http::StatusCode;
use std::fmt::Write;
use std::net::IpAddr;
use std::sync::LazyLock;

const DEFAULT_PAGE: &str = include_str!("default.html");
const CLIENT_IP_SLOT: &str = "{{client_ip_meta}}";

/// Generous upper bound for one value, so rendering rarely reallocates.
const FIELD_CAPACITY: usize = 64;

/// With and without the client's address.
static DEFAULT_PAGES: LazyLock<PerLocale<[Template; 2]>> = LazyLock::new(|| {
    PerLocale::new(|l| {
        [
            Template::parse(&page_source(l, true)),
            Template::parse(&page_source(l, false)),
        ]
    })
});

fn page_source(l: &Locale, show_client_ip: bool) -> String {
    let meta = if show_client_ip {
        format!(" &bull; {}: {{{{client_ip}}}}", escape(l.tr("Client IP")))
    } else {
        String::new()
    };
    DEFAULT_PAGE
        .replace("{{lang}}", l.code())
        .replace(CLIENT_IP_SLOT, &meta)
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub(super) fn default_page(show_client_ip: bool, l: &Locale) -> &'static Template {
    let [with_ip, without_ip] = DEFAULT_PAGES.get(l);
    if show_client_ip { with_ip } else { without_ip }
}

/// What a visitor would see, with sample values: `source` is a custom page, `None` the built-in one.
#[must_use]
pub(crate) fn preview(source: Option<&str>, show_client_ip: bool, status: StatusCode) -> String {
    let values = PageValues {
        status,
        ray_id: RayId::generate(),
        client_ip: IpAddr::from([203, 0, 113, 7]),
        locale: crate::i18n::source(),
    };
    match source {
        Some(source) => Template::parse(source).render(&values),
        None => default_page(show_client_ip, values.locale).render(&values),
    }
}

/// Starting point for an operator's `custom_html` page. Keeps the placeholders that vary per request.
#[must_use]
pub(crate) fn seed_template(status: StatusCode) -> String {
    let l = crate::i18n::source();
    page_source(l, true)
        .replace("{{status}}", status.as_str())
        .replace("{{reason}}", reason(status, l))
        .replace("{{description}}", description(status, l))
}

fn reason(status: StatusCode, l: &'static Locale) -> &'static str {
    match status {
        StatusCode::FORBIDDEN => l.tr("Forbidden"),
        StatusCode::TOO_MANY_REQUESTS => l.tr("Too Many Requests"),
        StatusCode::BAD_GATEWAY => l.tr("Bad Gateway"),
        StatusCode::GATEWAY_TIMEOUT => l.tr("Gateway Timeout"),
        _ => status.canonical_reason().unwrap_or("Error"),
    }
}

fn description(status: StatusCode, l: &'static Locale) -> &'static str {
    match status {
        StatusCode::FORBIDDEN => l.tr("Access to this resource has been denied by DitchDDoS WAF."),
        StatusCode::TOO_MANY_REQUESTS => {
            l.tr("You have sent too many requests in a given amount of time.")
        }
        StatusCode::BAD_GATEWAY => l.tr("The upstream origin server is currently unreachable."),
        StatusCode::GATEWAY_TIMEOUT => l.tr("The upstream origin server took too long to respond."),
        _ => l.tr("The request could not be completed."),
    }
}

/// Every value is produced by DitchDDoS, never copied from the request, so none needs HTML escaping.
#[derive(Debug, Clone, Copy)]
pub(super) struct PageValues {
    pub(super) status: StatusCode,
    pub(super) ray_id: RayId,
    pub(super) client_ip: IpAddr,
    pub(super) locale: &'static Locale,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Status,
    Reason,
    Description,
    RayId,
    ClientIp,
}

impl Field {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "status" => Some(Self::Status),
            "reason" => Some(Self::Reason),
            "description" => Some(Self::Description),
            "ray_id" => Some(Self::RayId),
            "client_ip" => Some(Self::ClientIp),
            _ => None,
        }
    }

    fn write_to(self, out: &mut String, page: &PageValues) {
        // Writing to a `String` cannot fail.
        let _ = match self {
            Self::Status => out.write_str(page.status.as_str()),
            Self::Reason => out.write_str(reason(page.status, page.locale)),
            Self::Description => out.write_str(description(page.status, page.locale)),
            Self::RayId => write!(out, "{}", page.ray_id),
            Self::ClientIp => write!(out, "{}", page.client_ip),
        };
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Segment {
    Literal(Box<str>),
    Field(Field),
}

/// Pre-split so a rejection never rescans the page: rendering is the one cost an attacker can
/// trigger at will, and a custom page may be far larger than the built-in one.
#[derive(Debug)]
pub(super) struct Template {
    segments: Box<[Segment]>,
    capacity: usize,
}

impl Template {
    /// Unknown `{{names}}` stay in the output, because custom pages may embed other template syntax.
    pub(super) fn parse(source: &str) -> Self {
        let mut segments = Vec::new();
        let mut literal_start = 0;
        let mut cursor = 0;

        while let Some(offset) = source[cursor..].find("{{") {
            let open = cursor + offset;
            let name_start = open + 2;
            let Some(name_len) = source[name_start..].find("}}") else {
                break;
            };
            let name_end = name_start + name_len;

            if let Some(field) = Field::from_name(source[name_start..name_end].trim()) {
                push_literal(&mut segments, &source[literal_start..open]);
                segments.push(Segment::Field(field));
                cursor = name_end + 2;
                literal_start = cursor;
            } else {
                cursor = open + 1;
            }
        }
        push_literal(&mut segments, &source[literal_start..]);

        let capacity = segments
            .iter()
            .map(|segment| match segment {
                Segment::Literal(text) => text.len(),
                Segment::Field(_) => FIELD_CAPACITY,
            })
            .sum();

        Self {
            segments: segments.into_boxed_slice(),
            capacity,
        }
    }

    pub(super) fn render(&self, page: &PageValues) -> String {
        let mut out = String::with_capacity(self.capacity);
        for segment in &self.segments {
            match segment {
                Segment::Literal(text) => out.push_str(text),
                Segment::Field(field) => field.write_to(&mut out, page),
            }
        }
        out
    }
}

fn push_literal(segments: &mut Vec<Segment>, text: &str) {
    if !text.is_empty() {
        segments.push(Segment::Literal(text.into()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(status: StatusCode) -> PageValues {
        PageValues {
            status,
            ray_id: RayId::generate(),
            client_ip: "2001:db8::7".parse().expect("ip"),
            locale: crate::i18n::source(),
        }
    }

    fn render(source: &str) -> String {
        Template::parse(source).render(&PageValues {
            status: StatusCode::TOO_MANY_REQUESTS,
            ray_id: RayId::generate(),
            client_ip: "192.0.2.9".parse().expect("ip"),
            locale: crate::i18n::source(),
        })
    }

    #[test]
    fn every_placeholder_is_replaced_wherever_it_appears() {
        assert_eq!(
            render("{{status}}|{{ reason }}|{{client_ip}}{{client_ip}}"),
            "429|Too Many Requests|192.0.2.9192.0.2.9"
        );
        assert_eq!(
            render("{{description}}"),
            "You have sent too many requests in a given amount of time."
        );
        assert_eq!(render("{{ray_id}}").len(), 16);
    }

    #[test]
    fn text_without_placeholders_is_returned_unchanged() {
        for source in [
            "",
            "plain",
            "<style>a { color: red }</style>",
            "{ single } } {",
            "zażółć gęślą jaźń 🙂",
        ] {
            assert_eq!(render(source), source);
        }
    }

    #[test]
    fn unknown_or_unterminated_placeholders_stay_literal() {
        for source in [
            "{{unknown}}",
            "{{ user.name }}",
            "{{}}",
            "{{status",
            "before {{ray_id",
            "}}status{{",
        ] {
            assert_eq!(render(source), source);
        }
    }

    #[test]
    fn a_known_placeholder_is_found_after_an_unknown_one() {
        assert_eq!(render("{{x}} {{status}}"), "{{x}} 429");
        assert_eq!(render("{{{status}}}"), "{429}");
        assert_eq!(render("🙂{{status}}🙂"), "🙂429🙂");
    }

    #[test]
    fn adjacent_placeholders_leave_no_empty_literals() {
        let parsed = Template::parse("{{status}}{{status}}");

        assert_eq!(
            parsed.segments.as_ref(),
            [Segment::Field(Field::Status), Segment::Field(Field::Status)]
        );
    }

    #[test]
    fn the_default_page_shows_the_status_and_ray_id_with_the_ip_only_on_request() {
        let page = values(StatusCode::BAD_GATEWAY);
        let hidden = default_page(false, crate::i18n::source()).render(&page);
        let shown = default_page(true, crate::i18n::source()).render(&page);

        for html in [&hidden, &shown] {
            assert!(html.contains("<title>502 Bad Gateway | DitchDDoS</title>"));
            assert!(html.contains(&format!("Ray ID: {}", page.ray_id)));
            assert!(html.contains("currently unreachable"));
            assert!(!html.contains("{{"), "{html}");
        }
        assert!(!hidden.contains("Client IP"));
        assert!(!hidden.contains("2001:db8::7"));
        assert!(shown.contains("Client IP: 2001:db8::7"));
    }

    #[test]
    fn statuses_without_their_own_text_get_a_generic_description() {
        let html =
            default_page(false, crate::i18n::source()).render(&values(StatusCode::IM_A_TEAPOT));

        assert!(html.contains("<h1>418 I'm a teapot</h1>"));
        assert!(html.contains("could not be completed"));
    }

    #[test]
    fn an_unassigned_status_still_renders() {
        let status = StatusCode::from_u16(599).expect("status");

        assert!(
            default_page(false, crate::i18n::source())
                .render(&values(status))
                .contains("599 Error")
        );
    }

    #[test]
    fn seeds_keep_only_the_per_request_placeholders() {
        let seed = seed_template(StatusCode::FORBIDDEN);

        assert!(seed.contains("<title>403 Forbidden | DitchDDoS</title>"));
        assert!(seed.contains("denied by DitchDDoS WAF"));
        assert!(seed.contains("Ray ID: {{ray_id}} &bull; Client IP: {{client_ip}}"));
        assert!(!seed.contains(CLIENT_IP_SLOT));
        assert!(!seed.contains("{{status}}"));
    }
}
