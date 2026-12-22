pub mod caldav;
pub mod calendar;
pub mod focus;
pub mod habits;
pub mod profile;
pub mod tasks;

use crate::error::{ApiError, ApiResult};
use axum::{body::Body, http::HeaderMap};
use rusqlite::types::Value as SqlValue;
use serde_json::{Map, Value};
use std::collections::HashMap;

pub const MAX_JSON_BODY_BYTES: usize = 5 * 1024 * 1024;

pub fn parse_if_match(headers: &HeaderMap) -> ApiResult<Option<i64>> {
    let Some(raw) = headers.get("if-match").and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    let inner = if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        &trimmed[1..trimmed.len() - 1]
    } else if trimmed.contains('"') {
        return Err(ApiError::BadRequest(
            "INVALID_IF_MATCH",
            "If-Match header must be a positive integer version".into(),
        ));
    } else {
        trimmed
    };
    if inner.is_empty()
        || inner.starts_with('0')
        || !inner.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ApiError::BadRequest(
            "INVALID_IF_MATCH",
            "If-Match header must be a positive integer version".into(),
        ));
    }
    let parsed = inner.parse::<i64>().map_err(|_| {
        ApiError::BadRequest(
            "INVALID_IF_MATCH",
            "If-Match header must be a positive integer version".into(),
        )
    })?;
    if parsed <= 0 {
        return Err(ApiError::BadRequest(
            "INVALID_IF_MATCH",
            "If-Match header must be a positive integer version".into(),
        ));
    }
    Ok(Some(parsed))
}

pub async fn read_json_body(body: Body) -> ApiResult<Value> {
    let bytes = axum::body::to_bytes(body, MAX_JSON_BODY_BYTES)
        .await
        .map_err(|_| ApiError::PayloadTooLarge("Request body too large".into()))?;
    serde_json::from_slice::<Value>(&bytes)
        .map_err(|_| ApiError::bad_request("Malformed JSON body"))
}

pub async fn read_json_object(body: Body) -> ApiResult<Map<String, Value>> {
    match read_json_body(body).await? {
        Value::Object(map) => Ok(map),
        _ => Err(ApiError::bad_request("Expected JSON object")),
    }
}

pub fn json_to_sql(val: &Value) -> SqlValue {
    match val {
        Value::Null => SqlValue::Null,
        Value::Bool(b) => SqlValue::Integer(if *b { 1 } else { 0 }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                SqlValue::Integer(i)
            } else if let Some(f) = n.as_f64() {
                SqlValue::Real(f)
            } else {
                SqlValue::Null
            }
        }
        Value::String(s) => SqlValue::Text(s.clone()),
        other => SqlValue::Text(other.to_string()),
    }
}

pub fn json_bool_sql(val: &Value) -> SqlValue {
    let b = match val {
        Value::Bool(v) => *v,
        Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        Value::String(s) => !s.is_empty() && s != "false" && s != "0",
        _ => false,
    };
    SqlValue::Integer(if b { 1 } else { 0 })
}

pub fn json_opt_str(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key).and_then(|v| match v {
        Value::String(s) => Some(s.clone()),
        _ => None,
    })
}

pub fn json_non_empty_str(map: &Map<String, Value>, key: &str) -> Option<String> {
    json_opt_str(map, key).filter(|s| !s.is_empty())
}

pub fn q_non_empty<'a>(q: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    q.get(key).map(String::as_str).filter(|s| !s.is_empty())
}

pub fn json_bool(map: &Map<String, Value>, key: &str, default: bool) -> bool {
    map.get(key)
        .map(|v| match v {
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
            _ => default,
        })
        .unwrap_or(default)
}

pub fn json_i64(map: &Map<String, Value>, key: &str, default: i64) -> i64 {
    map.get(key)
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_f64().map(|f| f as i64))
                .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
        })
        .unwrap_or(default)
}

pub fn json_opt_i64(map: &Map<String, Value>, key: &str) -> Option<i64> {
    map.get(key).and_then(|v| match v {
        Value::Null => None,
        _ => v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)),
    })
}

pub fn json_opt_f64(map: &Map<String, Value>, key: &str) -> Option<f64> {
    map.get(key).and_then(|v| match v {
        Value::Null => None,
        _ => v
            .as_f64()
            .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok())),
    })
}

pub fn stringify_json_field(val: Option<&Value>) -> Option<String> {
    match val {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(other) => Some(other.to_string()),
    }
}

pub fn parse_json_col(raw: Option<String>, fallback: Value) -> Value {
    match raw {
        Some(s) if !s.is_empty() => serde_json::from_str(&s).unwrap_or(fallback),
        _ => fallback,
    }
}

pub fn placeholders(n: usize) -> String {
    (0..n).map(|_| "?").collect::<Vec<_>>().join(", ")
}
