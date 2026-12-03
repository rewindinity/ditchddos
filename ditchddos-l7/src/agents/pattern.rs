//! The grammar of a set file line, which every input format is normalized into:
//!
//! - `re:<regex>`: a regular expression that may match anywhere in the User-Agent;
//! - anything else: a glob matched against the whole User-Agent, where `*` stands for any run of
//!   characters. `*GPTBot*` contains, `curl/*` starts with, and a line without `*` is the exact
//!   User-Agent.
//!
//! Case never matters. `#` starts a comment line.

/// Long enough for any real pattern, short enough that one line cannot dominate a compiled set.
pub const MAX_PATTERN_BYTES: usize = 512;
pub const REGEX_PREFIX: &str = "re:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pattern {
    /// The whole User-Agent, lowercased.
    Exact(String),
    Prefix(String),
    Suffix(String),
    Contains(String),
    /// A lowercased glob with `*` inside it, matched as an anchored expression.
    Glob(String),
    /// The source of a case-insensitive expression, unanchored.
    Regex(String),
}

impl Pattern {
    /// `Ok(None)` for blank and comment lines.
    pub fn parse(line: &str) -> Result<Option<Self>, String> {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return Ok(None);
        }
        if line.len() > MAX_PATTERN_BYTES {
            return Err(format!("longer than {MAX_PATTERN_BYTES} bytes"));
        }
        if let Some(source) = line.strip_prefix(REGEX_PREFIX) {
            return Self::regex(source).map(Some);
        }
        Self::glob(line).map(Some)
    }

    pub fn regex(source: &str) -> Result<Self, String> {
        let source = source.trim();
        if source.is_empty() {
            return Err("an empty regular expression".into());
        }
        // Syntax only: compiling each of a few thousand expressions would slow every reload, and
        // the set they join reports one that is too large.
        regex_syntax::ParserBuilder::new()
            .case_insensitive(true)
            .utf8(false)
            .build()
            .parse(source)
            .map_err(|err| {
                format!(
                    "not a valid regular expression: {}",
                    first_line(&err.to_string())
                )
            })?;
        Ok(Self::Regex(source.to_owned()))
    }

    pub fn glob(glob: &str) -> Result<Self, String> {
        let lower = glob.trim().to_ascii_lowercase();
        let mut collapsed = String::with_capacity(lower.len());
        for c in lower.chars() {
            if !(c == '*' && collapsed.ends_with('*')) {
                collapsed.push(c);
            }
        }
        if collapsed.chars().all(|c| c == '*') {
            return Err("matches every User-Agent".into());
        }
        let starts = collapsed.starts_with('*');
        let ends = collapsed.ends_with('*') && collapsed.len() > 1;
        let inner = collapsed.trim_matches('*');
        if inner.contains('*') {
            return Ok(Self::Glob(collapsed));
        }
        let literal = inner.to_owned();
        Ok(match (starts, ends) {
            (true, true) => Self::Contains(literal),
            (false, true) => Self::Prefix(literal),
            (true, false) => Self::Suffix(literal),
            (false, false) => Self::Exact(literal),
        })
    }

    /// A literal as a glob, or as a regex when it holds `*` itself.
    pub fn contains(literal: &str) -> Result<Self, String> {
        let literal = literal.trim();
        if literal.is_empty() {
            return Err("empty".into());
        }
        if literal.contains('*') {
            return Self::regex(&regex::escape(literal));
        }
        Ok(Self::Contains(literal.to_ascii_lowercase()))
    }

    pub fn exact(literal: &str) -> Result<Self, String> {
        let literal = literal.trim();
        if literal.is_empty() {
            return Err("empty".into());
        }
        if literal.contains('*') {
            return Self::regex(&format!("^{}$", regex::escape(literal)));
        }
        Ok(Self::Exact(literal.to_ascii_lowercase()))
    }

    /// The line that parses back into this pattern.
    #[must_use]
    pub fn line(&self) -> String {
        self.line_parts().concat()
    }

    /// [`Self::line`] in pieces, to compare lines without building them.
    pub(crate) fn line_parts(&self) -> [&str; 3] {
        match self {
            Self::Exact(text) | Self::Glob(text) => ["", text, ""],
            Self::Prefix(text) => ["", text, "*"],
            Self::Suffix(text) => ["*", text, ""],
            Self::Contains(text) => ["*", text, "*"],
            Self::Regex(source) => [REGEX_PREFIX, source, ""],
        }
    }

    /// What goes into the expression set, for the patterns a literal search cannot answer.
    #[must_use]
    pub fn regex_source(&self) -> Option<String> {
        match self {
            Self::Glob(glob) => {
                let parts: Vec<String> = glob.split('*').map(regex::escape).collect();
                Some(format!("(?s)^{}$", parts.join(".*")))
            }
            Self::Regex(source) => Some(source.clone()),
            _ => None,
        }
    }
}

fn first_line(text: &str) -> &str {
    text.lines().last().unwrap_or(text).trim()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs_become_the_cheapest_matcher_that_fits() {
        let parse = |line: &str| Pattern::parse(line).expect("valid").expect("a pattern");
        assert_eq!(parse("*GPTBot*"), Pattern::Contains("gptbot".into()));
        assert_eq!(parse("curl/*"), Pattern::Prefix("curl/".into()));
        assert_eq!(parse("*-scanner"), Pattern::Suffix("-scanner".into()));
        assert_eq!(parse("Voil"), Pattern::Exact("voil".into()));
        assert_eq!(parse("**a**"), Pattern::Contains("a".into()));
        let glob = parse("Mozilla/5.0 (*) Evil/*");
        assert_eq!(glob, Pattern::Glob("mozilla/5.0 (*) evil/*".into()));
        assert_eq!(
            glob.regex_source().as_deref(),
            Some(r"(?s)^mozilla/5\.0 \(.*\) evil/.*$")
        );
        assert_eq!(
            parse(r"re:^Bun\/[0-9]"),
            Pattern::Regex(r"^Bun\/[0-9]".into())
        );
        assert_eq!(Pattern::parse("# note").expect("comment"), None);
        assert_eq!(Pattern::parse("   ").expect("blank"), None);
    }

    #[test]
    fn globs_turn_into_anchored_expressions_with_escaped_literals() {
        for (glob, source) in [
            ("a*b", r"(?s)^a.*b$"),
            ("*a*b*", r"(?s)^.*a.*b.*$"),
            ("*a*b", r"(?s)^.*a.*b$"),
            (
                "x.y*[z]+(q)|{1}?*^$\\",
                r"(?s)^x\.y.*\[z\]\+\(q\)\|\{1\}\?.*\^\$\\$",
            ),
            ("zażółć*#~&-", r"(?s)^zażółć.*\#\~\&\-$"),
        ] {
            let pattern = Pattern::Glob(glob.into());
            assert_eq!(pattern.regex_source().as_deref(), Some(source), "{glob}");
        }
        assert_eq!(
            Pattern::Regex("^a(b)".into()).regex_source().as_deref(),
            Some("^a(b)")
        );
        for literal in ["exact", "prefix", "suffix", "contains"] {
            for pattern in [
                Pattern::Exact(literal.into()),
                Pattern::Prefix(literal.into()),
                Pattern::Suffix(literal.into()),
                Pattern::Contains(literal.into()),
            ] {
                assert_eq!(pattern.regex_source(), None);
            }
        }
    }

    #[test]
    fn a_pattern_that_matches_everything_or_does_not_compile_is_refused() {
        assert!(Pattern::parse("*").is_err());
        assert!(Pattern::parse("***").is_err());
        assert!(Pattern::parse("re:(").is_err());
        assert!(Pattern::parse(&"a".repeat(MAX_PATTERN_BYTES + 1)).is_err());
    }

    #[test]
    fn every_pattern_writes_back_the_line_it_came_from() {
        for line in [
            "*gptbot*",
            "curl/*",
            "*-scanner",
            "voil",
            "a*b*",
            r"re:^Bun\/[0-9]",
        ] {
            let pattern = Pattern::parse(line).expect("valid").expect("a pattern");
            assert_eq!(pattern.line(), line);
            assert_eq!(
                Pattern::parse(&pattern.line()).expect("valid"),
                Some(pattern)
            );
        }
        assert_eq!(
            Pattern::contains("a*b").expect("literal").line(),
            r"re:a\*b"
        );
    }
}
