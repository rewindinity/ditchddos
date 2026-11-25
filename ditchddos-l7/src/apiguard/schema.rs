//! The JSON Schema subset `BodySchema` holds.

use crate::config::BodySchema;
use serde_json::Value;

/// Nesting deeper than this is refused whatever the schema says.
pub const MAX_DEPTH: usize = 32;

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
    check(value, schema, "$")
}

fn check(value: &Value, schema: &BodySchema, at: &str) -> Result<(), String> {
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
                    check(value, item, &format!("{at}[{index}]"))?;
                }
            }
        }
        Value::Object(map) => {
            if let Some(missing) = schema.required.iter().find(|name| !map.contains_key(*name)) {
                return Err(format!("{at}: `{missing}` is required"));
            }
            for (name, value) in map {
                match schema.properties.get(name) {
                    Some(property) => check(value, property, &format!("{at}.{name}"))?,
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
    fn deep_nesting_is_refused() {
        let mut value = json!(1);
        for _ in 0..=MAX_DEPTH {
            value = json!([value]);
        }
        assert!(validate(&value, &BodySchema::default()).is_err());
    }
}
