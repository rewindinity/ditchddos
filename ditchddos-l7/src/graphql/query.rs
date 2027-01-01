//! Measures a GraphQL document without the schema: how deep it goes, how many fields its answer may
//! hold and how many aliases it uses.

use serde_json::{Map, Value};
use std::collections::HashMap;

/// Deeper documents are refused while they are read, which bounds the recursion here.
pub const MAX_NESTING: usize = 100;
/// Repeated directives cost some servers more than the fields they stand on.
const MAX_DIRECTIVES: u32 = 200;
/// Arguments that say how long a list gets.
const LIST_ARGUMENTS: [&str; 9] = [
    "first", "last", "limit", "take", "size", "pagesize", "perpage", "per_page", "count",
];
/// Arguments that hold one of [`LIST_ARGUMENTS`], as in `pagination: { limit: 10 }`.
const PAGE_ARGUMENTS: [&str; 3] = ["page", "paging", "pagination"];

fn is_one_of(name: &str, known: &[&str]) -> bool {
    known.iter().any(|known| name.eq_ignore_ascii_case(known))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Measure {
    pub depth: u32,
    pub cost: u64,
    pub aliases: u64,
    pub introspection: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryError {
    Syntax(&'static str),
    /// Nested past [`MAX_NESTING`], in selections or in values.
    TooDeep,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Token<'a> {
    Name(&'a str),
    Number(&'a str),
    Text(&'a str),
    Punct(u8),
    Spread,
    End,
}

/// What a list argument was given.
#[derive(Debug)]
enum Size<'a> {
    Fixed(u64),
    Variable(&'a str),
    /// The sizes named in an object.
    Page(Vec<Size<'a>>),
}

#[derive(Debug)]
enum Selection<'a> {
    Field {
        name: &'a str,
        aliased: bool,
        sizes: Vec<Size<'a>>,
        inner: Vec<Selection<'a>>,
    },
    Spread(&'a str),
    Inline(Vec<Selection<'a>>),
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
    token: Token<'a>,
    directives: u32,
}

const fn is_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

impl<'a> Reader<'a> {
    fn new(text: &'a str) -> Result<Self, QueryError> {
        let mut reader = Self {
            text: text.strip_prefix('\u{feff}').unwrap_or(text),
            at: 0,
            token: Token::End,
            directives: 0,
        };
        reader.token = reader.lex()?;
        Ok(reader)
    }

    fn lex(&mut self) -> Result<Token<'a>, QueryError> {
        let bytes = self.text.as_bytes();
        loop {
            match bytes.get(self.at) {
                Some(b' ' | b'\t' | b'\n' | b'\r' | b',') => self.at += 1,
                Some(b'#') => {
                    while bytes
                        .get(self.at)
                        .is_some_and(|byte| !matches!(byte, b'\n' | b'\r'))
                    {
                        self.at += 1;
                    }
                }
                _ => break,
            }
        }
        let start = self.at;
        let Some(&first) = bytes.get(start) else {
            return Ok(Token::End);
        };
        let while_true = |from: usize, keep: fn(u8) -> bool| {
            from + bytes[from..].iter().take_while(|byte| keep(**byte)).count()
        };
        match first {
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                self.at = while_true(start, is_name);
                Ok(Token::Name(&self.text[start..self.at]))
            }
            b'-' | b'0'..=b'9' => {
                self.at = while_true(start + 1, |byte| {
                    is_name(byte) || matches!(byte, b'.' | b'+' | b'-')
                });
                Ok(Token::Number(&self.text[start..self.at]))
            }
            b'"' => self.lex_text(),
            b'.' if bytes[start..].starts_with(b"...") => {
                self.at += 3;
                Ok(Token::Spread)
            }
            b'{' | b'}' | b'(' | b')' | b'[' | b']' | b':' | b'=' | b'!' | b'$' | b'@' | b'|'
            | b'&' => {
                self.at += 1;
                Ok(Token::Punct(first))
            }
            _ => Err(QueryError::Syntax("an unexpected character")),
        }
    }

    fn lex_text(&mut self) -> Result<Token<'a>, QueryError> {
        const OPEN: QueryError = QueryError::Syntax("a string that does not end");
        let bytes = self.text.as_bytes();
        let block = bytes[self.at..].starts_with(b"\"\"\"");
        let start = self.at + if block { 3 } else { 1 };
        let mut at = start;
        loop {
            let rest = &bytes[at.min(bytes.len())..];
            match rest.first() {
                None => return Err(OPEN),
                Some(b'"') if !block || rest.starts_with(b"\"\"\"") => break,
                Some(b'\n' | b'\r') if !block => return Err(OPEN),
                Some(b'\\') if block => at += if rest.starts_with(b"\\\"\"\"") { 4 } else { 1 },
                Some(b'\\') => at += 2,
                Some(_) => at += 1,
            }
        }
        self.at = at + if block { 3 } else { 1 };
        // An escape skips a byte, so the end may be inside a character only if it was no string.
        self.text.get(start..at).map(Token::Text).ok_or(OPEN)
    }

    fn next(&mut self) -> Result<Token<'a>, QueryError> {
        let next = self.lex()?;
        Ok(std::mem::replace(&mut self.token, next))
    }

    fn take(&mut self, punct: u8) -> Result<bool, QueryError> {
        let found = self.token == Token::Punct(punct);
        if found {
            self.next()?;
        }
        Ok(found)
    }

    fn expect(&mut self, punct: u8) -> Result<(), QueryError> {
        if self.take(punct)? {
            Ok(())
        } else {
            Err(QueryError::Syntax("a missing bracket or sign"))
        }
    }

    fn name(&mut self) -> Result<&'a str, QueryError> {
        match self.next()? {
            Token::Name(name) => Ok(name),
            _ => Err(QueryError::Syntax("a missing name")),
        }
    }

    /// A value, with its size when it stands for one.
    fn value(&mut self, depth: usize) -> Result<Option<Size<'a>>, QueryError> {
        if depth > MAX_NESTING {
            return Err(QueryError::TooDeep);
        }
        match self.next()? {
            Token::Punct(b'$') => Ok(Some(Size::Variable(self.name()?))),
            Token::Number(raw) | Token::Text(raw) => Ok(size(raw).map(Size::Fixed)),
            Token::Name(_) => Ok(None),
            Token::Punct(b'[') => {
                while !self.take(b']')? {
                    self.value(depth + 1)?;
                }
                Ok(None)
            }
            Token::Punct(b'{') => {
                let mut sizes = Vec::new();
                while !self.take(b'}')? {
                    let name = self.name()?;
                    self.expect(b':')?;
                    match self.value(depth + 1)? {
                        Some(given @ (Size::Fixed(_) | Size::Variable(_)))
                            if is_one_of(name, &LIST_ARGUMENTS) =>
                        {
                            sizes.push(given);
                        }
                        _ => {}
                    }
                }
                Ok(Some(Size::Page(sizes)))
            }
            _ => Err(QueryError::Syntax("a missing value")),
        }
    }

    fn arguments(&mut self) -> Result<Vec<Size<'a>>, QueryError> {
        let mut sizes = Vec::new();
        if self.take(b'(')? {
            while !self.take(b')')? {
                let name = self.name()?;
                self.expect(b':')?;
                match self.value(0)? {
                    Some(Size::Page(inside)) => {
                        if is_one_of(name, &PAGE_ARGUMENTS) {
                            sizes.extend(inside);
                        }
                    }
                    Some(given)
                        if is_one_of(name, &LIST_ARGUMENTS) || is_one_of(name, &PAGE_ARGUMENTS) =>
                    {
                        sizes.push(given);
                    }
                    _ => {}
                }
            }
        }
        Ok(sizes)
    }

    fn directives(&mut self) -> Result<(), QueryError> {
        while self.take(b'@')? {
            self.directives += 1;
            if self.directives > MAX_DIRECTIVES {
                return Err(QueryError::Syntax("too many directives"));
            }
            self.name()?;
            self.arguments()?;
        }
        Ok(())
    }

    fn selections(&mut self, depth: usize) -> Result<Vec<Selection<'a>>, QueryError> {
        if depth > MAX_NESTING {
            return Err(QueryError::TooDeep);
        }
        self.expect(b'{')?;
        let mut found = Vec::new();
        while !self.take(b'}')? {
            if self.token == Token::Spread {
                self.next()?;
                match self.token {
                    Token::Name(name) if name != "on" => {
                        self.next()?;
                        self.directives()?;
                        found.push(Selection::Spread(name));
                        continue;
                    }
                    Token::Name(_) => {
                        self.next()?;
                        self.name()?;
                    }
                    _ => {}
                }
                self.directives()?;
                found.push(Selection::Inline(self.selections(depth + 1)?));
                continue;
            }
            let mut name = self.name()?;
            let aliased = self.take(b':')?;
            if aliased {
                name = self.name()?;
            }
            let sizes = self.arguments()?;
            self.directives()?;
            let inner = if self.token == Token::Punct(b'{') {
                self.selections(depth + 1)?
            } else {
                Vec::new()
            };
            found.push(Selection::Field {
                name,
                aliased,
                sizes,
                inner,
            });
        }
        if found.is_empty() {
            return Err(QueryError::Syntax("an empty selection"));
        }
        Ok(found)
    }

    fn type_reference(&mut self) -> Result<(), QueryError> {
        let mut lists = 0usize;
        while self.take(b'[')? {
            lists += 1;
        }
        self.name()?;
        self.take(b'!')?;
        for _ in 0..lists {
            self.expect(b']')?;
            self.take(b'!')?;
        }
        Ok(())
    }

    /// Adds the default sizes to `defaults`, the largest where operations differ.
    fn variables(&mut self, defaults: &mut HashMap<&'a str, u64>) -> Result<(), QueryError> {
        if self.take(b'(')? {
            while !self.take(b')')? {
                self.expect(b'$')?;
                let name = self.name()?;
                self.expect(b':')?;
                self.type_reference()?;
                if self.take(b'=')? {
                    let default = match self.value(0)? {
                        Some(Size::Fixed(size)) => size,
                        Some(Size::Page(inside)) => largest(inside.iter().map(|size| match size {
                            Size::Fixed(size) => *size,
                            _ => 1,
                        })),
                        _ => 1,
                    };
                    let known = defaults.entry(name).or_default();
                    *known = default.max(*known);
                }
                self.directives()?;
            }
        }
        Ok(())
    }
}

/// How many entries a number asks for. Some servers take `"100"` for a number too.
fn size(raw: &str) -> Option<u64> {
    if let Ok(whole) = raw.parse::<i64>() {
        return Some(whole.unsigned_abs());
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    raw.parse::<f64>()
        .ok()
        .filter(|number| number.is_finite())
        .map(|number| number.abs() as u64)
}

fn largest(sizes: impl Iterator<Item = u64>) -> u64 {
    sizes.max().unwrap_or(1).max(1)
}

/// What a variable was given, as a number or as an object with one in it.
fn given_size(value: &Value) -> u64 {
    match value {
        Value::Number(number) => size(&number.to_string()).unwrap_or(1),
        Value::String(raw) => size(raw).unwrap_or(1),
        Value::Object(members) => largest(
            members
                .iter()
                .filter(|(name, value)| is_one_of(name, &LIST_ARGUMENTS) && !value.is_object())
                .map(|(_, value)| given_size(value)),
        ),
        _ => 1,
    }
}

enum Fragment {
    /// Being measured, so meeting it again is a cycle.
    Open,
    Done(Measure),
}

struct Scale<'a> {
    fragments: HashMap<&'a str, Vec<Selection<'a>>>,
    measured: HashMap<&'a str, Fragment>,
    defaults: HashMap<&'a str, u64>,
    variables: &'a [&'a Map<String, Value>],
}

impl<'a> Scale<'a> {
    fn entries(&self, sizes: &[Size<'_>]) -> u64 {
        largest(sizes.iter().map(|given| match given {
            Size::Fixed(size) => *size,
            Size::Variable(name) => self.variable(name),
            Size::Page(_) => 1,
        }))
    }

    /// The largest of what any of the sets says, since servers differ in which one they read.
    fn variable(&self, name: &str) -> u64 {
        let default = || self.defaults.get(name).copied().unwrap_or(1);
        if self.variables.is_empty() {
            return default();
        }
        largest(self.variables.iter().map(|set| match set.get(name) {
            None | Some(Value::Null) => default(),
            Some(given) => given_size(given),
        }))
    }

    fn all(&mut self, selections: &[Selection<'a>], nesting: usize) -> Result<Measure, QueryError> {
        if nesting > MAX_NESTING {
            return Err(QueryError::TooDeep);
        }
        let mut sum = Measure::default();
        for selection in selections {
            let one = match selection {
                Selection::Inline(inner) => self.all(inner, nesting + 1)?,
                Selection::Spread(name) => self.fragment(name, nesting + 1)?,
                Selection::Field {
                    name,
                    aliased,
                    sizes,
                    inner,
                } => {
                    let below = self.all(inner, nesting + 1)?;
                    Measure {
                        depth: below.depth + 1,
                        cost: below
                            .cost
                            .saturating_add(1)
                            .saturating_mul(self.entries(sizes)),
                        aliases: below.aliases.saturating_add(u64::from(*aliased)),
                        introspection: below.introspection
                            || matches!(*name, "__schema" | "__type"),
                    }
                }
            };
            sum = Measure {
                depth: sum.depth.max(one.depth),
                cost: sum.cost.saturating_add(one.cost),
                aliases: sum.aliases.saturating_add(one.aliases),
                introspection: sum.introspection || one.introspection,
            };
        }
        Ok(sum)
    }

    /// Measured once however often it is spread, or a few fragments that spread each other twice
    /// would take exponential time.
    fn fragment(&mut self, name: &'a str, nesting: usize) -> Result<Measure, QueryError> {
        match self.measured.get(name) {
            Some(Fragment::Done(measure)) => {
                return if nesting + measure.depth as usize > MAX_NESTING {
                    Err(QueryError::TooDeep)
                } else {
                    Ok(*measure)
                };
            }
            Some(Fragment::Open) => {
                return Err(QueryError::Syntax("a fragment that contains itself"));
            }
            None => {}
        }
        let Some(selections) = self.fragments.remove(name) else {
            return Err(QueryError::Syntax("a fragment that is not defined"));
        };
        self.measured.insert(name, Fragment::Open);
        let measure = self.all(&selections, nesting)?;
        self.fragments.insert(name, selections);
        self.measured.insert(name, Fragment::Done(measure));
        Ok(measure)
    }
}

/// The largest operation of the document, as `operationName` may pick any of them. `variables` are
/// the sets the request carries, of which the backend may read any.
///
/// # Errors
/// The document is no GraphQL request, or nests too deep.
pub fn measure(text: &str, variables: &[&Map<String, Value>]) -> Result<Measure, QueryError> {
    let mut reader = Reader::new(text)?;
    let mut operations = Vec::new();
    let mut defaults = HashMap::new();
    let mut fragments = HashMap::new();
    while reader.token != Token::End {
        if reader.token == Token::Punct(b'{') {
            operations.push(reader.selections(1)?);
            continue;
        }
        match reader.name()? {
            "query" | "mutation" | "subscription" => {
                if matches!(reader.token, Token::Name(_)) {
                    reader.next()?;
                }
                reader.variables(&mut defaults)?;
                reader.directives()?;
                operations.push(reader.selections(1)?);
            }
            "fragment" => {
                let name = reader.name()?;
                if reader.name()? != "on" {
                    return Err(QueryError::Syntax("a fragment without its type"));
                }
                reader.name()?;
                reader.directives()?;
                let selections = reader.selections(1)?;
                if fragments.insert(name, selections).is_some() {
                    return Err(QueryError::Syntax("two fragments with one name"));
                }
            }
            _ => return Err(QueryError::Syntax("neither an operation nor a fragment")),
        }
    }
    if operations.is_empty() {
        return Err(QueryError::Syntax("no operation"));
    }
    // One for all operations, so that many of them do not each measure every fragment again.
    let mut scale = Scale {
        fragments,
        measured: HashMap::new(),
        defaults,
        variables,
    };
    let mut largest = Measure::default();
    for operation in &operations {
        let one = scale.all(operation, 0)?;
        largest = Measure {
            depth: largest.depth.max(one.depth),
            cost: largest.cost.max(one.cost),
            aliases: largest.aliases.max(one.aliases),
            introspection: largest.introspection || one.introspection,
        };
    }
    Ok(largest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn with(text: &str, variables: &Value) -> Result<Measure, QueryError> {
        measure(text, &[variables.as_object().expect("an object")])
    }

    fn of(text: &str) -> Measure {
        with(text, &json!({})).unwrap_or_else(|err| panic!("{text}: {err:?}"))
    }

    #[test]
    fn depth_cost_and_aliases_are_counted() {
        let flat = of("{ me { id name } }");
        assert_eq!((flat.depth, flat.cost, flat.aliases), (2, 3, 0));
        let named = of("query A($x: [Int!]! = [1, 2]) @live { a: me { id } b: me { id } }");
        assert_eq!((named.depth, named.cost, named.aliases), (2, 4, 2));
        let nested = of("{ users(first: 100) { posts(first: 50) { id } } }");
        assert_eq!(nested.cost, 100 * (1 + 50 * 2));
    }

    #[test]
    fn list_sizes_come_from_variables_and_their_defaults() {
        let text = "query($n: Int = 20) { users(LIMIT: $n) { id } }";
        assert_eq!(with(text, &json!({})).expect("ok").cost, 40);
        assert_eq!(with(text, &json!({ "n": 500 })).expect("ok").cost, 1000);
        assert_eq!(with(text, &json!({ "n": "500" })).expect("ok").cost, 1000);
        assert_eq!(of("{ users(first: 1e3) { id } }").cost, 2000);
        assert_eq!(of("{ users(last: -9) { id } }").cost, 18);
        assert_eq!(
            of("{ a(first: 9999999999) { b(first: 9999999999) { c } } }").cost,
            u64::MAX
        );
    }

    #[test]
    fn list_sizes_inside_a_page_argument_count() {
        let cost = |text: &str, variables: Value| with(text, &variables).expect("ok").cost;
        assert_eq!(
            of("{ a(pagination: { limit: 500, start: 0 }) { b } }").cost,
            1000
        );
        assert_eq!(of("{ a(filter: { size: 42 }) { b } }").cost, 2);
        let inner = "query($n: Int) { a(pagination: { limit: $n }) { b } }";
        assert_eq!(cost(inner, json!({ "n": 500 })), 1000);
        let whole = "query($p: Page = { limit: 50 }) { a(paging: $p) { b } }";
        assert_eq!(cost(whole, json!({})), 100);
        assert_eq!(cost(whole, json!({ "p": { "limit": 500 } })), 1000);
    }

    #[test]
    fn many_operations_do_not_measure_the_fragments_again() {
        let mut text = "query a{...F}".repeat(20_000);
        text.push_str(&format!("fragment F on T{{{}}}", "a ".repeat(100_000)));
        let started = std::time::Instant::now();
        assert_eq!(of(&text).cost, 100_000);
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
    }

    #[test]
    fn a_fragment_measured_before_does_not_hide_the_depth() {
        let nested = |inside: &str| format!("{}{inside}{}", "{ a ".repeat(60), " }".repeat(60));
        let text = format!(
            "{{ ...F b {} }} fragment F on T {}",
            nested("{ ...F }"),
            nested("")
        );
        assert_eq!(with(&text, &json!({})), Err(QueryError::TooDeep));
    }

    #[test]
    fn fragments_count_where_they_are_spread() {
        let text = "query { a { ...F } b { ...F ... on T { x } } } fragment F on T { c { d } }";
        let found = of(text);
        assert_eq!((found.depth, found.cost), (3, 7));
        assert_eq!(
            with(
                "{ ...A } fragment A on T { ...B } fragment B on T { ...A }",
                &json!({})
            ),
            Err(QueryError::Syntax("a fragment that contains itself"))
        );
        // Doubles at each step: 2^40 fields, in no time.
        let mut bomb = String::from("{ ...F0 }");
        for level in 0..40 {
            let next = level + 1;
            bomb.push_str(&format!(
                " fragment F{level} on T {{ a {{ ...F{next} }} b {{ ...F{next} }} }}"
            ));
        }
        bomb.push_str(" fragment F40 on T { x }");
        assert!(of(&bomb).cost > 1 << 40);
    }

    #[test]
    fn introspection_is_seen_and_typename_is_not() {
        assert!(of("{ __schema { types { name } } }").introspection);
        assert!(of("{ x: __type(name: \"User\") { name } }").introspection);
        assert!(of("{ ...F } fragment F on Query { __schema { types { name } } }").introspection);
        assert!(!of("{ me { __typename } }").introspection);
        assert!(!of("{ search(text: \"__schema {\") { id } # __schema\n }").introspection);
    }

    #[test]
    fn strings_hide_nothing_after_them() {
        let text = r#"{ a(t: "\"}{", u: """ \""" } """) { b } }"#;
        assert_eq!((of(text).depth, of(text).cost), (2, 2));
    }

    #[test]
    fn nonsense_and_bottomless_documents_are_refused() {
        for bad in [
            "",
            "{",
            "{ }",
            "{ a(",
            "{ a(b: \"x) }",
            "type User { id: ID }",
            "fragment F on T { a }",
            "{ ...Missing }",
            "{ a } }",
            "{ a \u{0} }",
            "{ a(b: \"\\",
        ] {
            assert!(
                matches!(with(bad, &json!({})), Err(QueryError::Syntax(_))),
                "{bad}"
            );
        }
        let deep = "{a".repeat(100_000);
        assert_eq!(with(&deep, &json!({})), Err(QueryError::TooDeep));
        let list = format!("{{ a(b: {}", "[".repeat(100_000));
        assert_eq!(with(&list, &json!({})), Err(QueryError::TooDeep));
        let directives = format!("{{ a {} }}", "@x".repeat(1_000));
        assert!(with(&directives, &json!({})).is_err());
    }
}
