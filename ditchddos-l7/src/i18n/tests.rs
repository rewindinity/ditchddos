use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Key {
    One,
    Plural,
}

fn files(dir: &Path, extension: &str, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            files(&path, extension, out);
        } else if path.extension().is_some_and(|ext| ext == extension) {
            out.push(path);
        }
    }
}

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Reads a JS or Rust string literal at the start of `text`; returns it and what follows.
fn literal(text: &str) -> Option<(String, &str)> {
    let mut chars = text.strip_prefix('"')?.char_indices();
    let mut out = String::new();
    while let Some((index, ch)) = chars.next() {
        match ch {
            '"' => return Some((out, &text[index + 2..])),
            '\\' => match chars.next()?.1 {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'u' => {
                    let rest = &text[index + 3..];
                    let (hex, skip) = match rest.strip_prefix('{') {
                        Some(braced) => {
                            let end = braced.find('}')?;
                            (&braced[..end], end + 2)
                        }
                        None => (rest.get(..4)?, 4),
                    };
                    out.push(char::from_u32(u32::from_str_radix(hex, 16).ok()?)?);
                    for _ in 0..skip {
                        chars.next();
                    }
                }
                '\n' => {
                    while chars
                        .clone()
                        .next()
                        .is_some_and(|(_, next)| next.is_whitespace())
                    {
                        chars.next();
                    }
                }
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

/// Every `call` whose arguments, after `skip_first` plain ones, start with string literals.
fn calls(
    source: &str,
    call: &str,
    strings: usize,
    skip_first: bool,
    keys: &mut BTreeMap<String, Key>,
) {
    let mut rest = source;
    while let Some(at) = rest.find(call) {
        let before = rest[..at].chars().next_back();
        rest = &rest[at + call.len()..];
        let method = call.starts_with('.');
        if !method && before.is_some_and(|ch| ch.is_alphanumeric() || ch == '_' || ch == '$') {
            continue;
        }
        let mut args = rest.trim_start();
        if skip_first {
            let Some(comma) = args.find(',') else {
                continue;
            };
            if args[..comma].contains('"') {
                continue;
            }
            args = args[comma + 1..].trim_start();
        }
        let mut found = Vec::new();
        for index in 0..strings {
            let Some((text, after)) = literal(args) else {
                break;
            };
            found.push(text);
            args = after.trim_start();
            if index + 1 < strings {
                let Some(next) = args.strip_prefix(',') else {
                    break;
                };
                args = next.trim_start();
            }
        }
        if found.len() == strings {
            let key = found.pop().expect("one string");
            keys.insert(key, if strings == 1 { Key::One } else { Key::Plural });
        }
    }
}

fn panel_keys() -> BTreeMap<String, Key> {
    let mut sources = Vec::new();
    files(&crate_dir().join("src/panel/assets/js"), "js", &mut sources);
    sources.push(crate_dir().join("src/setup/assets/setup.js"));
    let mut keys = BTreeMap::new();
    for path in sources {
        let source = std::fs::read_to_string(&path).expect("js");
        calls(&source, "t(", 1, false, &mut keys);
        calls(&source, "tn(", 2, true, &mut keys);
    }
    keys
}

fn server_keys() -> BTreeMap<String, Key> {
    let mut sources = Vec::new();
    files(&crate_dir().join("src"), "rs", &mut sources);
    let mut keys = BTreeMap::new();
    for path in sources
        .iter()
        .filter(|path| !path.ends_with("i18n/tests.rs"))
    {
        let source = std::fs::read_to_string(path).expect("rs");
        calls(&source, ".tr(", 1, false, &mut keys);
        calls(&source, ".trf(", 1, false, &mut keys);
        calls(&source, "html(l,", 1, false, &mut keys);
        calls(&source, ".trn(", 2, true, &mut keys);
    }
    keys
}

fn placeholders(text: &str) -> BTreeSet<&str> {
    let mut names = BTreeSet::new();
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        rest = &rest[open + 1..];
        if let Some(close) = rest.find('}') {
            let name = &rest[..close];
            if !name.is_empty() && name.chars().all(|ch| ch.is_alphanumeric() || ch == '_') {
                names.insert(name);
            }
        }
    }
    names
}

fn categories(code: &str) -> BTreeSet<&'static str> {
    let mut needed: BTreeSet<&str> = (0..1000).map(|n| plural_category(code, n)).collect();
    needed.insert("other");
    needed
}

/// What a locale section must hold for `keys`, as a list of problems.
fn check_section(
    code: &str,
    section: &serde_json::Map<String, serde_json::Value>,
    keys: &BTreeMap<String, Key>,
) -> Vec<String> {
    let mut problems = Vec::new();
    for (key, kind) in keys {
        let Some(value) = section.get(key) else {
            problems.push(format!("missing {key:?}"));
            continue;
        };
        let wanted = placeholders(key);
        let mut texts = Vec::new();
        match (kind, value) {
            (Key::One, serde_json::Value::String(text)) => texts.push(text.as_str()),
            (Key::Plural, serde_json::Value::Object(forms)) => {
                let have: BTreeSet<&str> = forms.keys().map(String::as_str).collect();
                if have != categories(code) {
                    problems.push(format!("{key:?} has forms {have:?}"));
                }
                texts.extend(forms.values().filter_map(serde_json::Value::as_str));
            }
            _ => problems.push(format!("{key:?} has the wrong shape")),
        }
        for text in texts {
            let got = placeholders(text);
            let named: BTreeSet<&str> =
                wanted.iter().copied().filter(|name| *name != "n").collect();
            if !got.is_subset(&wanted) || !named.is_subset(&got) {
                problems.push(format!("{key:?} => {text:?} changes the placeholders"));
            }
        }
    }
    for key in section.keys() {
        if !keys.contains_key(key) {
            problems.push(format!("stale {key:?}"));
        }
    }
    problems
}

fn file(code: &str) -> serde_json::Value {
    let source = LOCALE_FILES
        .iter()
        .find(|(file_code, _)| *file_code == code)
        .expect("file")
        .1;
    serde_json::from_str(source).expect("json")
}

#[test]
fn the_source_language_needs_no_translations() {
    let english = file(SOURCE);
    for section in ["panel", "server"] {
        assert!(
            english[section]
                .as_object()
                .is_some_and(serde_json::Map::is_empty),
            "{section}"
        );
    }
    assert_eq!(source().code(), "en");
}

#[test]
fn every_language_translates_every_string_the_panel_shows() {
    let keys = panel_keys();
    assert!(keys.len() > 1000, "{}", keys.len());
    assert!(keys.contains_key("Overview"));
    assert_eq!(keys.get("Under Attack: {n} domains"), Some(&Key::Plural));
    for (code, _) in LOCALE_FILES.iter().filter(|(code, _)| *code != SOURCE) {
        let parsed = file(code);
        let section = parsed["panel"].as_object().expect("panel section");
        let problems = check_section(code, section, &keys);
        assert!(
            problems.is_empty(),
            "locales/{code}.json panel: {problems:#?}"
        );
    }
}

#[test]
fn every_language_translates_every_alert_and_page() {
    let keys = server_keys();
    for expected in [
        "Attack on {domain}",
        "Checking your browser",
        "Click the {color} button",
        "Access to this resource has been denied by DitchDDoS WAF.",
    ] {
        assert!(keys.contains_key(expected), "{expected}");
    }
    assert_eq!(keys.get("failed {n} times in a row"), Some(&Key::Plural));
    for (code, _) in LOCALE_FILES.iter().filter(|(code, _)| *code != SOURCE) {
        let parsed = file(code);
        let section = parsed["server"].as_object().expect("server section");
        let problems = check_section(code, section, &keys);
        assert!(
            problems.is_empty(),
            "locales/{code}.json server: {problems:#?}"
        );
    }
}

#[test]
fn the_index_lists_every_language_once() {
    let index: Vec<serde_json::Value> = serde_json::from_str(index_json()).expect("index");
    let codes: Vec<&str> = index
        .iter()
        .filter_map(|entry| entry["code"].as_str())
        .collect();
    assert_eq!(
        codes,
        [
            "en", "cs", "da", "de", "es", "fr", "it", "nl", "pl", "ru", "sk", "sv"
        ]
    );
    assert_eq!(index[0]["name"], "English");
    let names: BTreeSet<&str> = index
        .iter()
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    assert_eq!(names.len(), index.len());
    assert!(names.contains("Polski") && names.contains("Русский"));
}

#[test]
fn accept_language_picks_the_best_language_there_is() {
    let code = |header: &str| negotiate(header).map(Locale::code);
    assert_eq!(code("pl-PL,pl;q=0.9,en-US;q=0.8,en;q=0.7"), Some("pl"));
    assert_eq!(code("de-DE,de;q=0.9,en;q=0.5,pl;q=0.4"), Some("de"));
    assert_eq!(code("pt-BR, ru;q=0.5"), Some("ru"));
    assert_eq!(code("fr-CA"), Some("fr"));
    assert_eq!(code("en;q=0.5, pl;q=0.8"), Some("pl"));
    assert_eq!(code("PL"), Some("pl"));
    assert_eq!(code("pl;q=0, en;q=0.1"), Some("en"));
    assert_eq!(code("ja, zh"), None);
    assert_eq!(code("*"), None);
    assert_eq!(code("pl;q=1.5, en"), Some("en"));
    assert_eq!(code(""), None);
    assert_eq!(page_locale(AUTO, Some("ja, pl")).code(), "pl");
    assert_eq!(page_locale(AUTO, None).code(), "en");
    assert_eq!(page_locale("pl", Some("en")).code(), "pl");
    assert_eq!(page_locale("xx", None).code(), "en");
    assert_eq!(code("xx;q=1, pl;q=0.5"), Some("pl"));
    assert_eq!(code("pl;q=0.5, de;q=0.5"), Some("pl"));
}

#[test]
fn quality_values_parse_as_http_defines_them() {
    let cases = [
        ("0", Some(0)),
        ("0.", Some(0)),
        ("0.5", Some(500)),
        ("0.05", Some(50)),
        ("0.123", Some(123)),
        ("0.999", Some(999)),
        ("1", Some(1000)),
        ("1.", Some(1000)),
        ("1.000", Some(1000)),
        ("0.1234", None),
        ("1.001", None),
        ("1.5", None),
        ("2", None),
        ("00.5", None),
        (".5", None),
        ("", None),
        ("0.a", None),
        ("0.-1", None),
        ("0.+1", None),
        ("-0", None),
        ("+1", None),
        ("0.5 ", None),
        ("0. 5", None),
    ];
    for (raw, expected) in cases {
        assert_eq!(parse_weight(raw), expected, "{raw:?}");
    }
}

#[test]
fn a_domain_language_wins_over_the_global_one_and_auto_reads_the_header() {
    let mut config = crate::config::DitchConfig {
        page_language: "de".to_string(),
        ..crate::config::DitchConfig::default()
    };
    let mut domain: crate::config::DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": "example.com",
        "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" }
    }))
    .expect("domain");
    let polish = http::HeaderValue::from_static("pl-PL,pl;q=0.9");
    let unreadable = http::HeaderValue::from_bytes(b"pl\xff").expect("value");
    let code = |config: &crate::config::DitchConfig,
                domain: Option<&crate::config::DomainConfig>,
                accept: Option<&http::HeaderValue>| {
        domain_page_locale(config, domain, accept).code()
    };

    assert_eq!(code(&config, None, Some(&polish)), "de");
    assert_eq!(code(&config, Some(&domain), Some(&polish)), "de");
    domain.challenge.page_language = Some("fr".to_string());
    assert_eq!(code(&config, Some(&domain), Some(&polish)), "fr");
    domain.challenge.page_language = Some(AUTO.to_string());
    assert_eq!(code(&config, Some(&domain), Some(&polish)), "pl");
    assert_eq!(code(&config, Some(&domain), Some(&unreadable)), "en");
    assert_eq!(code(&config, Some(&domain), None), "en");
    config.page_language = AUTO.to_string();
    assert_eq!(code(&config, None, Some(&polish)), "pl");
}

#[test]
fn polish_counts_take_three_forms() {
    let forms: Vec<&str> = [1, 2, 4, 5, 11, 12, 14, 21, 22, 25, 101, 102, 112]
        .into_iter()
        .map(|n| plural_category("pl", n))
        .collect();
    assert_eq!(
        forms,
        [
            "one", "few", "few", "many", "many", "many", "many", "many", "few", "many", "many",
            "few", "many"
        ]
    );
    assert_eq!(plural_category("en", 1), "one");
    assert_eq!(plural_category("en", 0), "other");
}

#[test]
fn slavic_and_french_counts_follow_their_rules() {
    let of = |code: &str, numbers: &[u64]| -> Vec<&'static str> {
        numbers.iter().map(|n| plural_category(code, *n)).collect()
    };
    assert_eq!(
        of("ru", &[1, 2, 5, 11, 21, 22, 25, 111]),
        ["one", "few", "many", "many", "one", "few", "many", "many"]
    );
    assert_eq!(
        of("cs", &[1, 2, 4, 5, 22]),
        ["one", "few", "few", "other", "other"]
    );
    assert_eq!(of("sk", &[1, 3, 5]), ["one", "few", "other"]);
    assert_eq!(of("fr", &[0, 1, 2]), ["one", "one", "other"]);
    assert_eq!(of("de", &[0, 1, 2]), ["other", "one", "other"]);
}

#[test]
fn translations_fill_placeholders_and_counts() {
    let polish = locale("pl");
    assert_eq!(polish.tr("Nodes"), "Węzły");
    assert_eq!(polish.tr("not a key"), "not a key");
    assert_eq!(
        polish.trn(
            3,
            "failed {n} time in a row",
            "failed {n} times in a row",
            &[]
        ),
        "zawiodło 3 razy z rzędu"
    );
    let failed = |code: &str, n: u64| {
        locale(code).trn(
            n,
            "failed {n} time in a row",
            "failed {n} times in a row",
            &[],
        )
    };
    assert_eq!(failed("ru", 3), "не удалось 3 раза подряд");
    assert_eq!(failed("ru", 5), "не удалось 5 раз подряд");
    assert_eq!(failed("cs", 1), "selhalo 1krát za sebou");
    assert_eq!(failed("de", 2), "2-mal in Folge fehlgeschlagen");
    assert_eq!(
        source().trn(
            1,
            "failed {n} time in a row",
            "failed {n} times in a row",
            &[]
        ),
        "failed 1 time in a row"
    );
    assert_eq!(
        source().trn(12_345, "{n} entry", "{n} entries", &[]),
        "12\u{202F}345 entries"
    );
    assert_eq!(
        polish.trf("Attack on {domain}", &[("domain", &"a.example")]),
        "Atak na a.example"
    );
    assert_eq!(fill("{a} {b} {{c}} {", &[("a", &1)]), "1 {b} {{c}} {");
}

#[test]
fn codes_are_checked_against_the_files() {
    assert!(check_code("pl", "x").is_ok());
    assert!(check_code("auto", "x").is_err());
    assert!(check_page_language("auto", "x").is_ok());
    let refused = check_code("klingon", "notifications.language").expect_err("unknown");
    assert!(refused.contains("en, cs, da, de"), "{refused}");
}

#[test]
fn per_locale_values_follow_the_locale_asked_for() {
    let names = PerLocale::new(|l| l.name().to_owned());
    assert_eq!(names.get(locale("pl")), "Polski");
    assert_eq!(names.get(source()), "English");
}
