//! The JSON Schema subset `BodySchema` holds.

use crate::config::BodySchema;
use serde_json::Value;

/// Nesting deeper than this is refused whatever the schema says.
pub const MAX_DEPTH: usize = 32;

/// A JSON body in which no object names a member twice: parsers differ in which one they keep, so
/// the backend might read the value the schema was not held against.
pub struct UniqueNames(pub Value);

impl<'de> serde::Deserialize<'de> for UniqueNames {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueNamesVisitor).map(Self)
    }
}

struct UniqueNamesVisitor;

impl<'de> serde::de::Visitor<'de> for UniqueNamesVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        let mut list = Vec::new();
        while let Some(UniqueNames(item)) = items.next_element()? {
            list.push(item);
        }
        Ok(Value::Array(list))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut members: A) -> Result<Value, A::Error> {
        let mut object = serde_json::Map::new();
        while let Some((name, UniqueNames(value))) = members.next_entry::<String, _>()? {
            if object.contains_key(&name) {
                return Err(serde::de::Error::custom("an object names a member twice"));
            }
            object.insert(name, value);
        }
        Ok(Value::Object(object))
    }
}

fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) if number.is_i64() || number.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// # Errors
/// The first place `value` breaks `schema`, as a path and a reason.
pub fn validate(value: &Value, schema: &BodySchema) -> Result<(), String> {
    if depth(value) > MAX_DEPTH {
        return Err(format!("nested deeper than {MAX_DEPTH}"));
    }
    check(value, schema, &At::Root)
}

/// Where a value sits in the body, written out only for an error.
enum At<'a> {
    Root,
    Property(&'a At<'a>, &'a str),
    Index(&'a At<'a>, usize),
}

impl std::fmt::Display for At<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Root => f.write_str("$"),
            Self::Property(parent, name) => write!(f, "{parent}.{name}"),
            Self::Index(parent, index) => write!(f, "{parent}[{index}]"),
        }
    }
}

fn check(value: &Value, schema: &BodySchema, at: &At<'_>) -> Result<(), String> {
    if let Some(kind) = &schema.kind {
        let actual = kind_of(value);
        let fits = actual == kind || (kind == "number" && actual == "integer");
        if !fits {
            return Err(format!("{at}: {actual} where {kind} is expected"));
        }
    }
    if !schema.enumeration.is_empty() && !schema.enumeration.contains(value) {
        return Err(format!("{at}: not one of the allowed values"));
    }
    match value {
        Value::String(text) => {
            let length = text.chars().count() as u64;
            if schema.min_length.is_some_and(|min| length < min)
                || schema.max_length.is_some_and(|max| length > max)
            {
                return Err(format!("{at}: length {length} out of range"));
            }
        }
        Value::Number(number) => {
            let value = number.as_f64().unwrap_or(f64::NAN);
            let below = schema
                .minimum
                .as_ref()
                .and_then(serde_json::Number::as_f64)
                .is_some_and(|min| value < min);
            let above = schema
                .maximum
                .as_ref()
                .and_then(serde_json::Number::as_f64)
                .is_some_and(|max| value > max);
            if below || above || value.is_nan() {
                return Err(format!("{at}: {number} out of range"));
            }
        }
        Value::Array(items) => {
            if schema.max_items.is_some_and(|max| items.len() as u64 > max) {
                return Err(format!("{at}: more than the allowed items"));
            }
            if let Some(item) = &schema.items {
                for (index, value) in items.iter().enumerate() {
                    check(value, item, &At::Index(at, index))?;
                }
            }
        }
        Value::Object(map) => {
            if let Some(missing) = schema.required.iter().find(|name| !map.contains_key(*name)) {
                return Err(format!("{at}: `{missing}` is required"));
            }
            for (name, value) in map {
                match schema.properties.get(name) {
                    Some(property) => check(value, property, &At::Property(at, name))?,
                    None if schema.additional_properties == Some(false) => {
                        return Err(format!("{at}: `{name}` is not allowed"));
                    }
                    None => {}
                }
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn schema(value: Value) -> BodySchema {
        serde_json::from_value(value).expect("schema")
    }

    #[test]
    fn values_are_checked_against_the_subset() {
        let user = schema(json!({
            "type": "object",
            "required": ["name", "age"],
            "additional_properties": false,
            "properties": {
                "name": { "type": "string", "min_length": 1, "max_length": 8 },
                "age": { "type": "integer", "minimum": 0, "maximum": 150 },
                "role": { "type": "string", "enum": ["admin", "user"] },
                "tags": { "type": "array", "max_items": 2, "items": { "type": "string" } },
                "score": { "type": "number" },
            },
        }));
        let cases = [
            (json!({ "name": "ann", "age": 30 }), true),
            (json!({ "name": "ann", "age": 30, "score": 1 }), true),
            (
                json!({ "name": "ann", "age": 30, "score": 1.5, "role": "user", "tags": ["a"] }),
                true,
            ),
            (json!({ "name": "ann" }), false),
            (json!({ "name": "", "age": 30 }), false),
            (json!({ "name": "averylongname", "age": 30 }), false),
            (json!({ "name": "ann", "age": 300 }), false),
            (json!({ "name": "ann", "age": 1.5 }), false),
            (json!({ "name": "ann", "age": 30, "role": "root" }), false),
            (
                json!({ "name": "ann", "age": 30, "tags": ["a", "b", "c"] }),
                false,
            ),
            (json!({ "name": "ann", "age": 30, "tags": [1] }), false),
            (json!({ "name": "ann", "age": 30, "extra": true }), false),
            (json!(["not", "an", "object"]), false),
        ];
        for (value, valid) in cases {
            assert_eq!(validate(&value, &user).is_ok(), valid, "{value}");
        }
    }

    #[test]
    fn a_body_reads_as_before_and_a_name_given_twice_is_refused() {
        let text =
            r#"{"a":[1,-2,2.5,"x",null,true,{"a":{"b":18446744073709551615}}],"b":"\u0041"}"#;
        let UniqueNames(value) = serde_json::from_str(text).expect("json");
        assert_eq!(value, serde_json::from_str::<Value>(text).expect("json"));
        for twice in [
            r#"{"role":"admin","role":"user"}"#,
            r#"[{"a":{"x":1,"\u0078":2}}]"#,
        ] {
            let refused = serde_json::from_str::<UniqueNames>(twice);
            assert!(
                refused.is_err_and(|err| err.to_string().contains("twice")),
                "{twice}"
            );
        }
    }

    #[test]
    fn deep_nesting_is_refused() {
        let mut value = json!(1);
        for _ in 0..=MAX_DEPTH {
            value = json!([value]);
        }
        assert!(validate(&value, &BodySchema::default()).is_err());
    }

    fn oracle_validate(value: &Value, schema: &BodySchema) -> Result<(), String> {
        if depth(value) > MAX_DEPTH {
            return Err(format!("nested deeper than {MAX_DEPTH}"));
        }
        oracle_check(value, schema, "$")
    }

    fn oracle_check(value: &Value, schema: &BodySchema, at: &str) -> Result<(), String> {
        if let Some(kind) = &schema.kind {
            let actual = kind_of(value);
            let fits = actual == kind || (kind == "number" && actual == "integer");
            if !fits {
                return Err(format!("{at}: {actual} where {kind} is expected"));
            }
        }
        if !schema.enumeration.is_empty() && !schema.enumeration.contains(value) {
            return Err(format!("{at}: not one of the allowed values"));
        }
        match value {
            Value::String(text) => {
                let length = text.chars().count() as u64;
                if schema.min_length.is_some_and(|min| length < min)
                    || schema.max_length.is_some_and(|max| length > max)
                {
                    return Err(format!("{at}: length {length} out of range"));
                }
            }
            Value::Number(number) => {
                let value = number.as_f64().unwrap_or(f64::NAN);
                let below = schema
                    .minimum
                    .as_ref()
                    .and_then(serde_json::Number::as_f64)
                    .is_some_and(|min| value < min);
                let above = schema
                    .maximum
                    .as_ref()
                    .and_then(serde_json::Number::as_f64)
                    .is_some_and(|max| value > max);
                if below || above || value.is_nan() {
                    return Err(format!("{at}: {number} out of range"));
                }
            }
            Value::Array(items) => {
                if schema.max_items.is_some_and(|max| items.len() as u64 > max) {
                    return Err(format!("{at}: more than the allowed items"));
                }
                if let Some(item) = &schema.items {
                    for (index, value) in items.iter().enumerate() {
                        oracle_check(value, item, &format!("{at}[{index}]"))?;
                    }
                }
            }
            Value::Object(map) => {
                if let Some(missing) = schema.required.iter().find(|name| !map.contains_key(*name))
                {
                    return Err(format!("{at}: `{missing}` is required"));
                }
                for (name, value) in map {
                    match schema.properties.get(name) {
                        Some(property) => oracle_check(value, property, &format!("{at}.{name}"))?,
                        None if schema.additional_properties == Some(false) => {
                            return Err(format!("{at}: `{name}` is not allowed"));
                        }
                        None => {}
                    }
                }
            }
            Value::Null | Value::Bool(_) => {}
        }
        Ok(())
    }

    struct Gen(u64);

    impl Gen {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }

        fn name(&mut self) -> String {
            ["a", "b", "id", "a.b", "x[0]", "ünï", "", "$"][self.below(8) as usize].to_string()
        }

        fn scalar(&mut self) -> Value {
            match self.below(8) {
                0 => Value::Null,
                1 => json!(self.below(2) == 0),
                2 => json!(self.below(200) as i64 - 100),
                3 => json!(u64::MAX - self.below(3)),
                4 => json!((self.below(400) as f64) / 7.0 - 20.0),
                5 => json!("x".repeat(self.below(6) as usize)),
                6 => json!("é".repeat(self.below(4) as usize)),
                _ => json!(["admin", "user", "root"][self.below(3) as usize]),
            }
        }

        fn schema(&mut self, depth: u32) -> BodySchema {
            let mut schema = BodySchema::default();
            let kind = [
                "object", "array", "string", "integer", "number", "boolean", "null",
            ];
            let pick = self.below(if depth > 3 { 6 } else { 9 }) as usize;
            if pick < kind.len() && (depth <= 3 || pick >= 2) {
                schema.kind = Some(kind[pick].to_string());
            }
            if self.below(6) == 0 {
                schema.enumeration = (0..1 + self.below(3)).map(|_| self.scalar()).collect();
            }
            if self.below(3) == 0 {
                schema.min_length = Some(self.below(3));
                schema.max_length = Some(1 + self.below(5));
            }
            if self.below(3) == 0 {
                schema.minimum = Some((self.below(50) as i64 - 30).into());
                schema.maximum = serde_json::Number::from_f64(self.below(80) as f64 / 3.0);
            }
            if depth < 4 && self.below(2) == 0 {
                schema.items = Some(Box::new(self.schema(depth + 1)));
                let max_items = self.below(5);
                schema.max_items = (self.below(2) == 0).then_some(max_items);
            }
            if depth < 4 && self.below(2) == 0 {
                for _ in 0..self.below(4) {
                    let name = self.name();
                    let property = self.schema(depth + 1);
                    schema.properties.insert(name, property);
                }
                schema.required = (0..self.below(3)).map(|_| self.name()).collect();
                schema.additional_properties =
                    [None, Some(false), Some(true)][self.below(3) as usize];
            }
            schema
        }

        fn value(&mut self, schema: &BodySchema, depth: u32) -> Value {
            if depth > 6 || self.below(10) == 0 {
                return if depth < 4 && self.below(3) == 0 {
                    let child = self.schema(depth + 1);
                    json!([self.value(&child, depth + 1)])
                } else {
                    self.scalar()
                };
            }
            if !schema.enumeration.is_empty() && self.below(2) == 0 {
                return schema.enumeration[self.below(schema.enumeration.len() as u64) as usize]
                    .clone();
            }
            match schema.kind.as_deref() {
                Some("object") | None if !schema.properties.is_empty() || schema.kind.is_some() => {
                    let mut map = serde_json::Map::new();
                    for (name, property) in &schema.properties {
                        if self.below(5) != 0 {
                            map.insert(name.clone(), self.value(property, depth + 1));
                        }
                    }
                    if self.below(4) == 0 {
                        map.insert(self.name(), self.scalar());
                    }
                    Value::Object(map)
                }
                Some("array") | None => {
                    let item = schema.items.as_deref().cloned().unwrap_or_default();
                    Value::Array(
                        (0..self.below(5))
                            .map(|_| self.value(&item, depth + 1))
                            .collect(),
                    )
                }
                _ => self.scalar(),
            }
        }
    }

    #[test]
    fn validation_answers_with_the_same_message_as_a_walk_that_builds_every_path() {
        let mut random = Gen(0x9e37_79b9_7f4a_7c15);
        let (mut valid, mut nested) = (0, 0);
        for round in 0..20_000 {
            let schema = random.schema(0);
            let value = random.value(&schema, 0);
            let expected = oracle_validate(&value, &schema);
            assert_eq!(
                validate(&value, &schema),
                expected,
                "round {round}: {value}"
            );
            valid += usize::from(expected.is_ok());
            nested += usize::from(
                expected
                    .as_ref()
                    .is_err_and(|error| error.starts_with("$.") || error.starts_with("$[")),
            );
        }
        assert!(
            valid > 1000 && nested > 1000,
            "valid {valid}, nested errors {nested}"
        );

        let mut deep = json!({ "a": "wrong" });
        for _ in 0..MAX_DEPTH {
            deep = json!([deep]);
        }
        let strict = schema(json!({ "type": "object" }));
        assert_eq!(validate(&deep, &strict), oracle_validate(&deep, &strict));
        assert_eq!(
            validate(&deep, &strict).unwrap_err(),
            "nested deeper than 32"
        );
    }
}
