//! OpenAPI 3 (JSON) to the endpoints `ApiConfig` checks: paths, methods, required query
//! parameters and a JSON body schema subset.

use crate::config::{ApiEndpoint, BodySchema, MAX_API_ENDPOINTS};
use serde_json::{Map, Value};

const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];
const MAX_REF_DEPTH: usize = 16;

/// # Errors
/// Not an OpenAPI 3 JSON document, no paths, or more endpoints than a domain may hold.
pub fn import(document: &[u8]) -> Result<Vec<ApiEndpoint>, String> {
    let doc: Value = serde_json::from_slice(document)
        .map_err(|err| format!("not JSON: {err}; convert a YAML document to JSON first"))?;
    let version = doc
        .get("openapi")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !version.starts_with('3') {
        return Err("only OpenAPI 3 documents are read".to_string());
    }
    let paths = doc
        .get("paths")
        .and_then(Value::as_object)
        .ok_or("the document has no paths")?;
    let prefix = doc
        .pointer("/servers/0/url")
        .and_then(Value::as_str)
        .and_then(|url| url.parse::<http::Uri>().ok())
        .map(|uri| uri.path().trim_end_matches('/').to_owned())
        .unwrap_or_default();
    let mut endpoints = Vec::new();
    for (path, item) in paths {
        let Some(item) = item.as_object() else {
            continue;
        };
        let shared = parameters(&doc, item.get("parameters"));
        for method in METHODS {
            let Some(operation) = item.get(method).and_then(Value::as_object) else {
                continue;
            };
            let mut required_query = shared.clone();
            required_query.extend(parameters(&doc, operation.get("parameters")));
            required_query.sort();
            required_query.dedup();
            let body = operation
                .get("requestBody")
                .map(|body| resolve(&doc, body, 0))
                .and_then(|body| body.pointer("/content/application~1json/schema").cloned())
                .map(|schema| convert(&doc, &schema, 0));
            endpoints.push(ApiEndpoint {
                path: format!("{prefix}{path}"),
                methods: vec![method.to_ascii_uppercase()],
                required_query,
                body,
            });
            if endpoints.len() > MAX_API_ENDPOINTS {
                return Err(format!("more than {MAX_API_ENDPOINTS} operations"));
            }
        }
    }
    if endpoints.is_empty() {
        return Err("the document has no operations".to_string());
    }
    Ok(endpoints)
}

fn resolve<'a>(doc: &'a Value, value: &'a Value, depth: usize) -> &'a Value {
    match value.get("$ref").and_then(Value::as_str) {
        Some(reference) if depth < MAX_REF_DEPTH => reference
            .strip_prefix('#')
            .and_then(|pointer| doc.pointer(pointer))
            .map_or(value, |target| resolve(doc, target, depth + 1)),
        _ => value,
    }
}

fn parameters(doc: &Value, list: Option<&Value>) -> Vec<String> {
    list.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|parameter| resolve(doc, parameter, 0))
        .filter(|parameter| {
            parameter.get("in").and_then(Value::as_str) == Some("query")
                && parameter.get("required").and_then(Value::as_bool) == Some(true)
        })
        .filter_map(|parameter| parameter.get("name").and_then(Value::as_str))
        .map(str::to_owned)
        .collect()
}

fn number(object: &Map<String, Value>, key: &str) -> Option<serde_json::Number> {
    object.get(key).and_then(Value::as_number).cloned()
}

fn unsigned(object: &Map<String, Value>, key: &str) -> Option<u64> {
    object.get(key).and_then(Value::as_u64)
}

fn convert(doc: &Value, schema: &Value, depth: usize) -> BodySchema {
    let schema = resolve(doc, schema, 0);
    let Some(object) = schema.as_object() else {
        return BodySchema::default();
    };
    if depth >= MAX_REF_DEPTH {
        return BodySchema::default();
    }
    BodySchema {
        kind: object
            .get("type")
            .and_then(Value::as_str)
            .map(str::to_owned),
        required: object
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        properties: object
            .get("properties")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(name, property)| (name.clone(), convert(doc, property, depth + 1)))
            .collect(),
        additional_properties: object.get("additionalProperties").and_then(Value::as_bool),
        items: object
            .get("items")
            .map(|items| Box::new(convert(doc, items, depth + 1))),
        enumeration: object
            .get("enum")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        min_length: unsigned(object, "minLength"),
        max_length: unsigned(object, "maxLength"),
        minimum: number(object, "minimum"),
        maximum: number(object, "maximum"),
        max_items: unsigned(object, "maxItems"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn operations_parameters_and_referenced_schemas_are_read() {
        let doc = json!({
            "openapi": "3.0.3",
            "servers": [{ "url": "https://shop.example/api/v1" }],
            "paths": {
                "/orders": {
                    "get": { "parameters": [{ "name": "page", "in": "query", "required": true }, { "name": "q", "in": "query" }] },
                    "post": { "requestBody": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Order" } } } } }
                },
                "/orders/{id}": { "parameters": [{ "$ref": "#/components/parameters/Fields" }], "delete": {} }
            },
            "components": {
                "parameters": { "Fields": { "name": "fields", "in": "query", "required": true } },
                "schemas": { "Order": { "type": "object", "required": ["sku"], "additionalProperties": false,
                    "properties": { "sku": { "type": "string", "maxLength": 32 }, "qty": { "type": "integer", "minimum": 1 } } } }
            }
        });
        let endpoints = import(doc.to_string().as_bytes()).unwrap();
        assert_eq!(endpoints.len(), 3);
        let get = endpoints.iter().find(|e| e.methods == ["GET"]).unwrap();
        assert_eq!(get.path, "/api/v1/orders");
        assert_eq!(get.required_query, ["page"]);
        let post = endpoints.iter().find(|e| e.methods == ["POST"]).unwrap();
        let body = post.body.as_ref().unwrap();
        assert_eq!(body.required, ["sku"]);
        assert_eq!(body.properties["sku"].max_length, Some(32));
        assert_eq!(body.additional_properties, Some(false));
        let delete = endpoints.iter().find(|e| e.methods == ["DELETE"]).unwrap();
        assert_eq!(delete.path, "/api/v1/orders/{id}");
        assert_eq!(delete.required_query, ["fields"]);
    }

    #[test]
    fn other_documents_are_refused() {
        for bad in [
            "openapi: 3.0.0",
            r#"{"swagger":"2.0","paths":{}}"#,
            r#"{"openapi":"3.1.0","paths":{}}"#,
        ] {
            assert!(import(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
