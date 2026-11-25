//! `SecRule` text to rules. A rule with anything this subset does not have is left out whole and
//! counted, never half-applied.

use super::transform::Transform;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Variable {
    Args,
    ArgsNames,
    RequestHeaders,
    RequestUri,
    RequestFilename,
    RequestBody,
}

/// One variable of a rule, with its `:name` selector or the `!` keys it leaves out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub variable: Variable,
    /// Lowercased for headers, which match names without case.
    pub key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operator {
    Rx(String),
    Pm(Vec<String>),
    StrEq(String),
    BeginsWith(String),
    EndsWith(String),
    Contains(String),
    Within(String),
    DetectSqli,
    DetectXss,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    pub targets: Vec<Target>,
    pub excluded: Vec<Target>,
    pub operator: Operator,
    pub negated: bool,
    pub transforms: Vec<Transform>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: u32,
    pub message: String,
    pub score: u32,
    pub paranoia: u8,
    /// A chain: every condition holds for the rule to match.
    pub conditions: Vec<Condition>,
}

#[derive(Debug, Default)]
pub struct Parsed {
    pub rules: Vec<Rule>,
    /// Ids, or the line, of rules left out and why.
    pub skipped: Vec<String>,
}

/// Joins continued lines and drops comments.
fn statements(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if current.is_empty() && (trimmed.is_empty() || trimmed.starts_with('#')) {
            continue;
        }
        if let Some(head) = trimmed.strip_suffix('\\') {
            current.push_str(head);
            current.push(' ');
        } else {
            current.push_str(trimmed);
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.trim().is_empty() {
        out.push(current);
    }
    out
}

/// Splits a statement into its words, a quoted word with `\"` and `\\` unescaped.
fn words(statement: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut chars = statement.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        let mut word = String::new();
        if ch == '"' {
            chars.next();
            let mut closed = false;
            while let Some(ch) = chars.next() {
                match ch {
                    '\\' if matches!(chars.peek(), Some('"')) => {
                        word.push('"');
                        chars.next();
                    }
                    '"' => {
                        closed = true;
                        break;
                    }
                    other => word.push(other),
                }
            }
            if !closed {
                return Err("an unclosed quote".to_string());
            }
        } else {
            while let Some(&ch) = chars.peek() {
                if ch.is_whitespace() {
                    break;
                }
                word.push(ch);
                chars.next();
            }
        }
        out.push(word);
    }
    Ok(out)
}

fn targets(text: &str) -> Result<(Vec<Target>, Vec<Target>), String> {
    let (mut wanted, mut excluded) = (Vec::new(), Vec::new());
    for part in text.split('|') {
        let part = part.trim();
        let (negated, part) = match part.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, part),
        };
        if part.starts_with('&') {
            return Err(format!("counting `{part}`"));
        }
        let (name, key) = match part.split_once(':') {
            Some((name, key)) => (name, Some(key)),
            None => (part, None),
        };
        if key.is_some_and(|key| key.starts_with('/')) {
            return Err(format!("a regex selector in `{part}`"));
        }
        let variable = match name {
            "ARGS" | "ARGS_GET" | "ARGS_POST" => Variable::Args,
            "ARGS_NAMES" | "ARGS_GET_NAMES" | "ARGS_POST_NAMES" => Variable::ArgsNames,
            "REQUEST_HEADERS" => Variable::RequestHeaders,
            "REQUEST_URI" | "REQUEST_URI_RAW" | "REQUEST_LINE" => Variable::RequestUri,
            "REQUEST_FILENAME" | "REQUEST_BASENAME" => Variable::RequestFilename,
            "REQUEST_BODY" => Variable::RequestBody,
            // A variable this subset lacks leaves the rest of the rule standing.
            _ => continue,
        };
        let key = key.map(|key| {
            let key = key.trim_matches('\'');
            if variable == Variable::RequestHeaders {
                key.to_ascii_lowercase()
            } else {
                key.to_owned()
            }
        });
        let target = Target { variable, key };
        if negated {
            excluded.push(target);
        } else {
            wanted.push(target);
        }
    }
    if wanted.is_empty() {
        return Err(format!("no supported variable in `{text}`"));
    }
    Ok((wanted, excluded))
}

fn operator(text: &str) -> Result<(Operator, bool), String> {
    let (negated, text) = match text.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    if text.contains("%{") {
        return Err("a macro in the operator".to_string());
    }
    let Some(rest) = text.strip_prefix('@') else {
        return Ok((Operator::Rx(text.to_owned()), negated));
    };
    let (name, argument) = rest.split_once(' ').unwrap_or((rest, ""));
    let argument = argument.to_owned();
    let op = match name {
        "rx" => Operator::Rx(argument),
        "pm" => Operator::Pm(
            argument
                .split_whitespace()
                .map(|phrase| phrase.to_ascii_lowercase())
                .collect(),
        ),
        "streq" => Operator::StrEq(argument),
        "beginsWith" => Operator::BeginsWith(argument),
        "endsWith" => Operator::EndsWith(argument),
        "contains" => Operator::Contains(argument),
        "within" => Operator::Within(argument),
        "detectSQLi" => Operator::DetectSqli,
        "detectXSS" => Operator::DetectXss,
        other => return Err(format!("operator @{other}")),
    };
    Ok((op, negated))
}

/// Splits actions on commas outside single quotes.
fn actions(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let (mut current, mut quoted) = (String::new(), false);
    for ch in text.chars().chain(std::iter::once(',')) {
        match ch {
            '\'' => {
                quoted = !quoted;
                current.push(ch);
            }
            ',' if !quoted => {
                let item = std::mem::take(&mut current);
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                let (key, value) = item.split_once(':').unwrap_or((item, ""));
                out.push((
                    key.trim().to_owned(),
                    value.trim().trim_matches('\'').to_owned(),
                ));
            }
            _ => current.push(ch),
        }
    }
    out
}

fn severity_score(severity: &str) -> u32 {
    match severity.to_ascii_uppercase().as_str() {
        "CRITICAL" | "2" => 5,
        "ERROR" | "3" => 4,
        "WARNING" | "4" => 3,
        "NOTICE" | "5" => 2,
        _ => 0,
    }
}

#[must_use]
pub fn parse(text: &str) -> Parsed {
    let mut parsed = Parsed::default();
    // The rule being built and whether its last condition asked for a chained one.
    let mut open: Option<(Result<Rule, String>, bool)> = None;
    let finish = |open: Option<(Result<Rule, String>, bool)>, parsed: &mut Parsed| match open {
        Some((Ok(rule), false)) => parsed.rules.push(rule),
        Some((Ok(rule), true)) => parsed
            .skipped
            .push(format!("{}: a chain with no next rule", rule.id)),
        Some((Err(why), _)) => parsed.skipped.push(why),
        None => {}
    };
    for statement in statements(text) {
        let words = match words(&statement) {
            Ok(words) => words,
            Err(why) => {
                parsed.skipped.push(why);
                continue;
            }
        };
        if words.first().map(String::as_str) != Some("SecRule") || words.len() < 3 {
            continue;
        }
        let action_list = actions(words.get(3).map_or("", String::as_str));
        let chains = action_list.iter().any(|(key, _)| key == "chain");
        let condition = (|| {
            let (targets, excluded) = targets(&words[1])?;
            let (operator, negated) = operator(&words[2])?;
            let mut transforms = Vec::new();
            for (key, value) in &action_list {
                if key == "t" {
                    match Transform::parse(value) {
                        Ok(Some(transform)) => transforms.push(transform),
                        Ok(None) if value == "none" => transforms.clear(),
                        Ok(None) => {}
                        Err(_) => return Err(format!("transformation t:{value}")),
                    }
                }
            }
            Ok(Condition {
                targets,
                excluded,
                operator,
                negated,
                transforms,
            })
        })();
        let continues = matches!(open, Some((_, true)));
        if continues {
            let (rule, _) = open.take().expect("open");
            let rule = match (rule, condition) {
                (Ok(mut rule), Ok(condition)) => {
                    rule.conditions.push(condition);
                    Ok(rule)
                }
                (Ok(rule), Err(why)) => Err(format!("{}: {why}", rule.id)),
                (Err(why), _) => Err(why),
            };
            open = Some((rule, chains));
        } else {
            finish(open.take(), &mut parsed);
            let mut rule = Rule {
                id: 0,
                message: String::new(),
                score: 0,
                paranoia: 1,
                conditions: Vec::new(),
            };
            for (key, value) in &action_list {
                match key.as_str() {
                    "id" => rule.id = value.parse().unwrap_or(0),
                    "msg" => rule.message.clone_from(value),
                    "severity" => rule.score = severity_score(value),
                    "tag" => {
                        if let Some(level) = value.strip_prefix("paranoia-level/") {
                            rule.paranoia = level.parse().unwrap_or(1);
                        }
                    }
                    _ => {}
                }
            }
            let built = match condition {
                _ if rule.id == 0 => Err(format!("a rule without an id: {}", words[1])),
                Ok(condition) => {
                    rule.conditions.push(condition);
                    Ok(rule)
                }
                Err(why) => Err(format!("{}: {why}", rule.id)),
            };
            open = Some((built, chains));
        }
        if !matches!(open, Some((_, true))) {
            finish(open.take(), &mut parsed);
        }
    }
    finish(open, &mut parsed);
    parsed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_chains_and_unsupported_parts_are_read() {
        let text = r#"
# comment
SecRule REQUEST_HEADERS:User-Agent "@pm sqlmap Nikto" \
    "id:913100,phase:1,block,t:none,t:lowercase,msg:'Scanner, found',severity:'CRITICAL',tag:'paranoia-level/1'"
SecRule ARGS|!ARGS:safe|REQUEST_COOKIES "!@rx ^\d+$" "id:920001,severity:WARNING,tag:'paranoia-level/2',chain"
    SecRule REQUEST_FILENAME "@beginsWith /admin" "t:normalizePath"
SecRule ARGS "@rx (?<=a)b" "id:920002,severity:CRITICAL"
SecRule ARGS "@validateByteRange 1-255" "id:920003,severity:CRITICAL"
SecRule ARGS "@rx x" "id:920004,t:jsDecode,severity:CRITICAL"
SecRule &ARGS "@gt 5" "id:920005"
"#;
        let parsed = parse(text);
        assert_eq!(parsed.rules.len(), 3, "{:?}", parsed.skipped);
        let scanner = &parsed.rules[0];
        assert_eq!(
            (scanner.id, scanner.score, scanner.paranoia),
            (913100, 5, 1)
        );
        assert_eq!(scanner.message, "Scanner, found");
        let condition = &scanner.conditions[0];
        assert_eq!(condition.targets[0].key.as_deref(), Some("user-agent"));
        assert_eq!(condition.transforms, [Transform::Lowercase]);
        assert_eq!(
            condition.operator,
            Operator::Pm(vec!["sqlmap".into(), "nikto".into()])
        );
        let chained = &parsed.rules[1];
        assert_eq!(
            (chained.paranoia, chained.score, chained.conditions.len()),
            (2, 3, 2)
        );
        assert!(chained.conditions[0].negated);
        assert_eq!(
            chained.conditions[0].excluded[0].key.as_deref(),
            Some("safe")
        );
        // The look-behind parses here and is refused when compiled.
        assert_eq!(parsed.rules[2].id, 920002);
        assert_eq!(parsed.skipped.len(), 3, "{:?}", parsed.skipped);
    }
}
