//! Turns a list in any of the accepted formats into set file lines, whether it was uploaded in the
//! panel or downloaded by a source, so that the loader only ever reads one grammar.

use super::pattern::{Pattern, REGEX_PREFIX};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const MAX_PATTERNS_PER_SET: usize = 100_000;
const MAX_SAMPLE_CHARS: usize = 120;
const MAX_JSON_DEPTH: usize = 4;

/// Header and field names that hold the User-Agent, in order of preference.
const AGENT_COLUMNS: [&str; 10] = [
    "user_agent",
    "http_user_agent",
    "useragent",
    "user-agent",
    "pattern",
    "agent",
    "ua",
    "bot",
    "name",
    "value",
];
/// Keys under which a JSON document keeps its list.
const LIST_KEYS: [&str; 6] = ["patterns", "user_agents", "agents", "bots", "items", "data"];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentFormat {
    /// One entry per line, `#` comments.
    #[default]
    Txt,
    /// A table with a header row, or a single column without one.
    Csv,
    /// An array of strings or objects, or an object whose keys are the agents.
    Json,
}

impl AgentFormat {
    /// From the file name, then from the first bytes.
    #[must_use]
    pub fn guess(file_name: &str, bytes: &[u8]) -> Self {
        let lower = file_name.to_ascii_lowercase();
        if lower.ends_with(".json") {
            return Self::Json;
        }
        if lower.ends_with(".csv") || lower.ends_with(".tsv") {
            return Self::Csv;
        }
        let text = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]);
        let start = text.trim_start_matches('\u{feff}').trim_start();
        if start.starts_with('[') || start.starts_with('{') {
            Self::Json
        } else {
            Self::Txt
        }
    }
}

/// How each entry reads once it is out of its format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentSyntax {
    /// `re:` or `/…/` is a regex, `*` makes a glob, anything else is contained in the agent.
    #[default]
    Auto,
    Glob,
    Regex,
    Contains,
    Exact,
}

/// Keeps the rows whose `column` holds one of `values`, as in a list that grades its entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeepWhere {
    pub column: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NormalizeOptions {
    pub format: AgentFormat,
    pub syntax: AgentSyntax,
    /// A CSV header name or 1-based number, or a JSON field. Found by name when absent.
    pub column: Option<String>,
    pub keep: Option<KeepWhere>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Normalized {
    #[serde(skip)]
    pub patterns: Vec<Pattern>,
    pub entries: usize,
    pub duplicates: u64,
    pub invalid: u64,
    pub first_invalid: Option<String>,
    /// The CSV column or JSON field the entries came from.
    pub column: Option<String>,
    /// Rows that `keep` left out.
    pub skipped: u64,
}

impl Normalized {
    fn entry(&mut self, raw: &str, syntax: AgentSyntax, seen: &mut HashSet<String>) {
        let raw = raw.trim();
        if raw.is_empty() {
            return;
        }
        match convert(raw, syntax) {
            Ok(pattern) => {
                if seen.insert(pattern.line()) {
                    self.patterns.push(pattern);
                } else {
                    self.duplicates += 1;
                }
            }
            Err(reason) => {
                self.invalid += 1;
                self.first_invalid.get_or_insert_with(|| {
                    let sample: String = raw.chars().take(MAX_SAMPLE_CHARS).collect();
                    format!("{sample}: {reason}")
                });
            }
        }
    }

    /// The set file: comment lines, then one pattern per line.
    #[must_use]
    pub fn render(&self, header: &[String]) -> String {
        let mut out = String::new();
        for line in header {
            out.push_str("# ");
            out.push_str(line);
            out.push('\n');
        }
        for pattern in &self.patterns {
            out.push_str(&pattern.line());
            out.push('\n');
        }
        out
    }
}

fn convert(raw: &str, syntax: AgentSyntax) -> Result<Pattern, String> {
    match syntax {
        AgentSyntax::Auto => {
            if let Some(source) = raw.strip_prefix(REGEX_PREFIX) {
                Pattern::regex(source)
            } else if raw.len() > 2 && raw.starts_with('/') && raw.ends_with('/') {
                Pattern::regex(&raw[1..raw.len() - 1])
            } else if raw.contains('*') {
                Pattern::glob(raw)
            } else {
                Pattern::contains(raw)
            }
        }
        AgentSyntax::Glob => Pattern::glob(raw),
        AgentSyntax::Regex => Pattern::regex(raw),
        AgentSyntax::Contains => Pattern::contains(raw),
        AgentSyntax::Exact => Pattern::exact(raw),
    }
}

/// Never fails on a bad entry, which is counted instead; fails only when the document as a whole
/// cannot be read the way `options` say.
pub fn normalize(bytes: &[u8], options: &NormalizeOptions) -> Result<Normalized, String> {
    let text = String::from_utf8_lossy(bytes);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut out = Normalized::default();
    let mut seen = HashSet::new();
    match options.format {
        AgentFormat::Txt => {
            if options.keep.is_some() {
                return Err("`keep` needs a csv or json list".into());
            }
            for line in text.lines() {
                let line = line.trim();
                if !line.starts_with('#') {
                    out.entry(line, options.syntax, &mut seen);
                }
            }
        }
        AgentFormat::Csv => csv_entries(text, options, &mut out, &mut seen)?,
        AgentFormat::Json => {
            let value: serde_json::Value =
                serde_json::from_str(text).map_err(|err| format!("not valid JSON: {err}"))?;
            json_entries(&value, options, &mut out, &mut seen, 0)?;
        }
    }
    if out.patterns.len() > MAX_PATTERNS_PER_SET {
        return Err(format!(
            "{} patterns, more than the {MAX_PATTERNS_PER_SET} a set may hold",
            out.patterns.len()
        ));
    }
    out.entries = out.patterns.len();
    Ok(out)
}

fn csv_entries(
    text: &str,
    options: &NormalizeOptions,
    out: &mut Normalized,
    seen: &mut HashSet<String>,
) -> Result<(), String> {
    let first_line = text
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("");
    let delimiter = [',', ';', '\t']
        .into_iter()
        .max_by_key(|delimiter| first_line.matches(*delimiter).count())
        .filter(|delimiter| first_line.contains(*delimiter))
        .unwrap_or(',');
    let mut rows = csv_rows(text, delimiter).into_iter();
    let Some(first) = rows.next() else {
        return Ok(());
    };
    let named = |row: &[String], name: &str| {
        row.iter()
            .position(|cell| cell.trim().eq_ignore_ascii_case(name.trim()))
    };
    let known = AGENT_COLUMNS
        .iter()
        .find_map(|name| named(&first, name).map(|index| (index, *name)));
    let numbered = options
        .column
        .as_deref()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .filter(|number| *number >= 1);

    let (column, header) = match (&options.column, numbered) {
        (_, Some(number)) => (number - 1, known.is_some().then_some(first.clone())),
        (Some(name), None) => match named(&first, name) {
            Some(index) => (index, Some(first.clone())),
            None => {
                return Err(format!(
                    "the header has no column `{name}`; it holds {}",
                    first.join(", ")
                ));
            }
        },
        (None, None) => match known {
            Some((index, _)) => (index, Some(first.clone())),
            None if first.len() > 1 => {
                return Err(format!(
                    "say which column holds the User-Agent; the first row holds {}",
                    first.join(", ")
                ));
            }
            None => (0, None),
        },
    };
    out.column = Some(match &header {
        Some(header) => header.get(column).cloned().unwrap_or_default(),
        None => format!("{}", column + 1),
    });

    let keep = match &options.keep {
        None => None,
        Some(keep) => {
            let header = header
                .as_ref()
                .ok_or("`keep` needs a header row to find its column")?;
            let index = named(header, &keep.column)
                .ok_or_else(|| format!("the header has no column `{}`", keep.column))?;
            Some((index, &keep.values))
        }
    };

    let data = header.is_none().then_some(first).into_iter().chain(rows);
    for row in data {
        if let Some((index, values)) = keep {
            let cell = row.get(index).map_or("", |cell| cell.trim());
            if !values
                .iter()
                .any(|value| value.trim().eq_ignore_ascii_case(cell))
            {
                out.skipped += 1;
                continue;
            }
        }
        match row.get(column) {
            Some(cell) => out.entry(cell, options.syntax, seen),
            None if row.iter().all(|cell| cell.trim().is_empty()) => {}
            None => {
                out.invalid += 1;
                out.first_invalid
                    .get_or_insert_with(|| format!("{}: too few columns", row.join(",")));
            }
        }
    }
    Ok(())
}

/// RFC 4180: quotes enclose a field, `""` inside them is one quote, and a quoted field may span
/// lines.
fn csv_rows(text: &str, delimiter: char) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            ('"', true) => quoted = false,
            ('"', false) if field.trim().is_empty() => {
                field.clear();
                quoted = true;
            }
            (c, false) if c == delimiter => row.push(std::mem::take(&mut field)),
            ('\r', false) => {}
            ('\n', false) => {
                row.push(std::mem::take(&mut field));
                if !(row.len() == 1 && row[0].trim().is_empty()) {
                    rows.push(std::mem::take(&mut row));
                }
                row.clear();
            }
            (c, _) => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

fn json_entries(
    value: &serde_json::Value,
    options: &NormalizeOptions,
    out: &mut Normalized,
    seen: &mut HashSet<String>,
    depth: usize,
) -> Result<(), String> {
    use serde_json::Value;
    if depth > MAX_JSON_DEPTH {
        return Err("the list is nested too deeply".into());
    }
    match value {
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::String(text) => {
                        if options.keep.is_some() {
                            return Err("`keep` needs a list of objects".into());
                        }
                        out.entry(text, options.syntax, seen);
                    }
                    Value::Object(object) => {
                        let field = match &options.column {
                            Some(field) => Some(field.as_str()),
                            None => AGENT_COLUMNS
                                .iter()
                                .copied()
                                .find(|name| object.get(*name).is_some_and(Value::is_string)),
                        };
                        let Some(field) = field else {
                            return Err(format!(
                                "say which field holds the User-Agent; the objects hold {}",
                                object.keys().cloned().collect::<Vec<_>>().join(", ")
                            ));
                        };
                        out.column.get_or_insert_with(|| field.to_owned());
                        if let Some(keep) = &options.keep {
                            let held = object
                                .get(&keep.column)
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            if !keep
                                .values
                                .iter()
                                .any(|value| value.eq_ignore_ascii_case(held.trim()))
                            {
                                out.skipped += 1;
                                continue;
                            }
                        }
                        match object.get(field).and_then(Value::as_str) {
                            Some(text) => out.entry(text, options.syntax, seen),
                            None => {
                                out.invalid += 1;
                                out.first_invalid.get_or_insert_with(|| {
                                    format!("an object without a `{field}` text")
                                });
                            }
                        }
                    }
                    _ => {
                        out.invalid += 1;
                        out.first_invalid.get_or_insert_with(|| {
                            "an entry that is neither text nor an object".into()
                        });
                    }
                }
            }
            Ok(())
        }
        Value::Object(object) => {
            let list = match &options.column {
                Some(key) => object.get(key).filter(|value| value.is_array()),
                None => LIST_KEYS
                    .iter()
                    .find_map(|key| object.get(*key).filter(|value| value.is_array())),
            };
            if let Some(list) = list {
                return json_entries(list, options, out, seen, depth + 1);
            }
            if options.keep.is_some() {
                return Err("`keep` needs a list of objects".into());
            }
            // As in ai.robots.txt: the agents are the keys, and the values describe them.
            out.column.get_or_insert_with(|| "keys".to_owned());
            for key in object.keys().filter(|key| !key.starts_with("__")) {
                out.entry(key, options.syntax, seen);
            }
            Ok(())
        }
        _ => Err("a JSON list must be an array or an object".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(bytes: &str, options: &NormalizeOptions) -> Vec<String> {
        normalize(bytes.as_bytes(), options)
            .expect("normalized")
            .patterns
            .iter()
            .map(Pattern::line)
            .collect()
    }

    #[test]
    fn text_lists_read_regexes_globs_and_plain_names() {
        let options = NormalizeOptions::default();
        assert_eq!(
            lines(
                "# bots\nGPTBot\ncurl/*\n/^Bun\\/[0-9]/\nre:spider\\b\n\ngptbot\n",
                &options
            ),
            vec!["*gptbot*", "curl/*", r"re:^Bun\/[0-9]", r"re:spider\b"]
        );
        let report = normalize(b"GPTBot\ngptbot\nre:(\n", &options).expect("normalized");
        assert_eq!(
            (report.entries, report.duplicates, report.invalid),
            (1, 1, 1)
        );
        assert!(report.first_invalid.expect("sample").starts_with("re:("));
    }

    #[test]
    fn csv_lists_find_the_agent_column_by_name_and_honour_quotes() {
        let csv = "http_user_agent,description,metadata_fp_risk\n\
                   *sqlmap*,\"SQL injection, automated\",low\n\
                   \"Mozilla/5.0 (compatible; \"\"Evil\"\")\",\"spans\nlines\",none\n\
                   curl/*,a tool,high\n";
        let options = NormalizeOptions {
            format: AgentFormat::Csv,
            syntax: AgentSyntax::Glob,
            column: None,
            keep: Some(KeepWhere {
                column: "metadata_fp_risk".into(),
                values: vec!["none".into(), "low".into()],
            }),
        };
        let report = normalize(csv.as_bytes(), &options).expect("normalized");
        assert_eq!(
            report
                .patterns
                .iter()
                .map(Pattern::line)
                .collect::<Vec<_>>(),
            vec!["*sqlmap*", "mozilla/5.0 (compatible; \"evil\")"]
        );
        assert_eq!(report.column.as_deref(), Some("http_user_agent"));
        assert_eq!(report.skipped, 1);
    }

    #[test]
    fn a_csv_without_a_known_header_needs_its_column_named() {
        let options = NormalizeOptions {
            format: AgentFormat::Csv,
            ..NormalizeOptions::default()
        };
        let err = normalize(b"id;owner\nFooBot;foo\n", &options).expect_err("ambiguous");
        assert!(err.contains("id, owner"), "{err}");
        let numbered = NormalizeOptions {
            column: Some("1".into()),
            ..options.clone()
        };
        assert_eq!(
            lines("FooBot;foo\nBarBot;bar\n", &numbered),
            vec!["*foobot*", "*barbot*"]
        );
        assert_eq!(
            lines("FooBot\nBarBot\n", &options),
            vec!["*foobot*", "*barbot*"]
        );
    }

    #[test]
    fn json_lists_take_strings_objects_or_keys() {
        let json = NormalizeOptions {
            format: AgentFormat::Json,
            ..NormalizeOptions::default()
        };
        assert_eq!(
            lines(r#"["GPTBot", "re:^curl/"]"#, &json),
            vec!["*gptbot*", "re:^curl/"]
        );
        assert_eq!(
            lines(
                r#"[{"user_agent": "FooBot", "kind": "x"}, {"user_agent": "BarBot"}]"#,
                &json
            ),
            vec!["*foobot*", "*barbot*"]
        );
        assert_eq!(
            lines(
                r#"{"__usage": {}, "GPTBot": {"operator": "OpenAI"}, "ClaudeBot": {}}"#,
                &json
            ),
            vec!["*claudebot*", "*gptbot*"]
        );
        assert_eq!(
            lines(r#"{"patterns": ["FooBot"]}"#, &json),
            vec!["*foobot*"]
        );
        assert!(normalize(b"{not json", &json).is_err());
    }

    #[test]
    fn the_format_is_guessed_from_the_name_and_then_the_content() {
        assert_eq!(AgentFormat::guess("bots.csv", b""), AgentFormat::Csv);
        assert_eq!(AgentFormat::guess("robots.json", b""), AgentFormat::Json);
        assert_eq!(AgentFormat::guess("list", b"  [\"a\"]"), AgentFormat::Json);
        assert_eq!(AgentFormat::guess("list.txt", b"GPTBot"), AgentFormat::Txt);
    }
}
