use serde::Deserialize;
use std::collections::HashMap;
use std::fmt::{Display, Write as _};
use std::sync::LazyLock;

/// Adding a language is a file in `locales/` and a line here; tests refuse a file that misses a
/// string the code uses.
pub const LOCALE_FILES: &[(&str, &str)] = &[
    ("en", include_str!("../locales/en.json")),
    ("cs", include_str!("../locales/cs.json")),
    ("da", include_str!("../locales/da.json")),
    ("de", include_str!("../locales/de.json")),
    ("es", include_str!("../locales/es.json")),
    ("fr", include_str!("../locales/fr.json")),
    ("it", include_str!("../locales/it.json")),
    ("nl", include_str!("../locales/nl.json")),
    ("pl", include_str!("../locales/pl.json")),
    ("ru", include_str!("../locales/ru.json")),
    ("sk", include_str!("../locales/sk.json")),
    ("sv", include_str!("../locales/sv.json")),
];

pub const SOURCE: &str = "en";
/// A page language that follows the visitor's `Accept-Language`.
pub const AUTO: &str = "auto";

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Text {
    One(String),
    Plural(HashMap<String, String>),
}

#[derive(Debug, Deserialize)]
struct LocaleFile {
    language: String,
    name: String,
    #[serde(default)]
    server: HashMap<String, Text>,
}

#[derive(Debug)]
pub struct Locale {
    code: String,
    name: String,
    server: HashMap<String, Text>,
    source: &'static str,
}

static LOCALES: LazyLock<Vec<Locale>> = LazyLock::new(|| {
    LOCALE_FILES
        .iter()
        .map(|(code, source)| {
            let file: LocaleFile = serde_json::from_str(source)
                .unwrap_or_else(|err| panic!("locales/{code}.json: {err}"));
            assert_eq!(
                file.language, *code,
                "locales/{code}.json names another language"
            );
            Locale {
                code: file.language,
                name: file.name,
                server: file.server,
                source,
            }
        })
        .collect()
});

static INDEX: LazyLock<String> = LazyLock::new(|| {
    let entries: Vec<serde_json::Value> = LOCALES
        .iter()
        .map(|locale| serde_json::json!({ "code": locale.code, "name": locale.name }))
        .collect();
    serde_json::Value::Array(entries).to_string()
});

#[must_use]
pub fn locales() -> &'static [Locale] {
    &LOCALES
}

/// What the panel offers in its language menus.
#[must_use]
pub fn index_json() -> &'static str {
    &INDEX
}

#[must_use]
pub fn find(code: &str) -> Option<&'static Locale> {
    LOCALES.iter().find(|locale| locale.code == code)
}

/// English for a code no file provides, so a config naming a removed language keeps working.
#[must_use]
pub fn locale(code: &str) -> &'static Locale {
    find(code).unwrap_or_else(source)
}

#[must_use]
pub fn source() -> &'static Locale {
    find(SOURCE).expect("the source locale is embedded")
}

pub fn check_code(code: &str, field: &str) -> Result<(), String> {
    if find(code).is_some() {
        return Ok(());
    }
    let known: Vec<&str> = LOCALES.iter().map(|locale| locale.code.as_str()).collect();
    Err(format!(
        "{field}: `{}` is not one of the languages {}",
        code.chars()
            .filter(|ch| !ch.is_control())
            .take(16)
            .collect::<String>(),
        known.join(", ")
    ))
}

/// For challenge and error pages, which also take `auto`.
pub fn check_page_language(code: &str, field: &str) -> Result<(), String> {
    if code == AUTO {
        Ok(())
    } else {
        check_code(code, field)
    }
}

/// The first language of `Accept-Language` there is a file for, by weight; ties keep the order
/// the browser sent. Malformed parts are skipped.
#[must_use]
pub fn negotiate(accept_language: &str) -> Option<&'static Locale> {
    let mut wanted: Vec<(u16, usize, &str)> = Vec::new();
    for (position, part) in accept_language.split(',').take(32).enumerate() {
        let mut fields = part.split(';');
        let tag = fields.next().unwrap_or_default().trim();
        if tag.is_empty() || tag == "*" {
            continue;
        }
        let weight = fields
            .find_map(|field| field.trim().strip_prefix("q="))
            .map_or(Some(1000), parse_weight);
        match weight {
            Some(weight) if weight > 0 => wanted.push((weight, position, tag)),
            _ => {}
        }
    }
    wanted.sort_by(|left, right| right.0.cmp(&left.0).then(left.1.cmp(&right.1)));
    wanted.into_iter().find_map(|(_, _, tag)| {
        let primary = tag.split('-').next().unwrap_or(tag);
        LOCALES
            .iter()
            .find(|locale| locale.code.eq_ignore_ascii_case(tag))
            .or_else(|| {
                LOCALES
                    .iter()
                    .find(|locale| locale.code.eq_ignore_ascii_case(primary))
            })
    })
}

/// Thousandths, as `q` has at most three decimals.
fn parse_weight(raw: &str) -> Option<u16> {
    let (whole, fraction) = raw.split_once('.').unwrap_or((raw, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let thousandths = fraction
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(3)
        .fold(0, |value, digit| value * 10 + u16::from(digit - b'0'));
    match whole {
        "0" => Some(thousandths),
        "1" if thousandths == 0 => Some(1000),
        _ => None,
    }
}

/// The CLDR categories of whole numbers, by language family.
fn plural_category(code: &str, n: u64) -> &'static str {
    let (tens, units) = (n % 100, n % 10);
    match code.split('-').next().unwrap_or(code) {
        "pl" => match () {
            () if n == 1 => "one",
            () if (2..=4).contains(&units) && !(12..=14).contains(&tens) => "few",
            () => "many",
        },
        "ru" | "uk" | "be" => match () {
            () if units == 1 && tens != 11 => "one",
            () if (2..=4).contains(&units) && !(12..=14).contains(&tens) => "few",
            () => "many",
        },
        "cs" | "sk" => match n {
            1 => "one",
            2..=4 => "few",
            _ => "other",
        },
        "fr" => match n {
            0 | 1 => "one",
            _ => "other",
        },
        "ja" | "zh" | "ko" | "vi" | "th" | "id" => "other",
        _ => {
            if n == 1 {
                "one"
            } else {
                "other"
            }
        }
    }
}

/// Built once per language, for pages an attacker can make a node render at will.
pub struct PerLocale<T> {
    items: Vec<T>,
}

impl<T> PerLocale<T> {
    pub fn new(build: impl Fn(&'static Locale) -> T) -> Self {
        Self {
            items: locales().iter().map(build).collect(),
        }
    }

    #[must_use]
    pub fn get(&self, locale: &Locale) -> &T {
        let index = locales()
            .iter()
            .position(|known| std::ptr::eq(known, locale))
            .unwrap_or_default();
        &self.items[index]
    }
}

/// `chosen` is a page language setting: a code, or `auto` to follow `Accept-Language`.
#[must_use]
pub fn page_locale(chosen: &str, accept_language: Option<&str>) -> &'static Locale {
    if chosen == AUTO {
        accept_language.and_then(negotiate).unwrap_or_else(source)
    } else {
        locale(chosen)
    }
}

/// The domain's page language, else the global one; `auto` follows `Accept-Language`.
#[must_use]
pub fn domain_page_locale(
    config: &crate::config::DitchConfig,
    domain: Option<&crate::config::DomainConfig>,
    accept_language: Option<&http::HeaderValue>,
) -> &'static Locale {
    let chosen = domain
        .and_then(|domain| domain.challenge.page_language.as_deref())
        .unwrap_or(&config.page_language);
    page_locale(
        chosen,
        accept_language.and_then(|value| value.to_str().ok()),
    )
}

/// Digits in threes, split by a narrow no-break space, which reads right in every language here.
#[must_use]
pub fn grouped(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 * 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push('\u{202F}');
        }
        out.push(digit);
    }
    out
}

fn fill(text: &str, args: &[(&str, &dyn Display)]) -> String {
    let mut out = String::with_capacity(text.len() + 32);
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let named = after.find('}').and_then(|close| {
            let name = &after[..close];
            args.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (close, *value))
        });
        match named {
            Some((close, value)) => {
                let _ = write!(out, "{value}");
                rest = &after[close + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

impl Locale {
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The file as written, which the panel loads for its own strings.
    #[must_use]
    pub fn source(&self) -> &'static str {
        self.source
    }

    /// `english` is the key, and also the text where the file has none.
    #[must_use]
    pub fn tr<'a>(&'a self, english: &'a str) -> &'a str {
        match self.server.get(english) {
            Some(Text::One(text)) => text,
            _ => english,
        }
    }

    /// Fills `{name}` placeholders; values are inserted as given, so escape them first.
    #[must_use]
    pub fn trf(&self, english: &str, args: &[(&str, &dyn Display)]) -> String {
        fill(self.tr(english), args)
    }

    /// `other` is the key; `{n}` is the count.
    #[must_use]
    pub fn trn(&self, n: u64, one: &str, other: &str, args: &[(&str, &dyn Display)]) -> String {
        let text = match self.server.get(other) {
            Some(Text::Plural(forms)) => forms
                .get(plural_category(&self.code, n))
                .or_else(|| forms.get("other"))
                .map_or(other, String::as_str),
            Some(Text::One(text)) => text,
            None if n == 1 => one,
            None => other,
        };
        let shown = grouped(n);
        let mut all: Vec<(&str, &dyn Display)> = vec![("n", &shown)];
        all.extend_from_slice(args);
        fill(text, &all)
    }
}

#[cfg(test)]
mod tests;
