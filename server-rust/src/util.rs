use axum::body::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use rand::RngCore;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::ApiError;

/// Parses a JSON object body. Missing or invalid bodies become `{}`, like Express' default.
pub fn parse_body(b: &Bytes) -> Value {
    match serde_json::from_slice::<Value>(b) {
        Ok(v) if v.is_object() => v,
        _ => json!({}),
    }
}

/// JS-style `String(v)` for the scalar types clients send.
pub fn str_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Like JS `v || ''`: non-empty text, otherwise None.
pub fn text_opt(v: &Value) -> Option<String> {
    str_of(v).filter(|s| !s.is_empty())
}

pub fn text_or(v: &Value, default: &str) -> String {
    text_opt(v).unwrap_or_else(|| default.to_string())
}

/// JS truthiness.
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map_or(false, |x| x != 0.0 && !x.is_nan()),
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}

/// JS `Number(v)`; None where JS would give NaN.
pub fn to_number(v: &Value) -> Option<f64> {
    match v {
        Value::Null => Some(0.0),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::Number(n) => n.as_f64(),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                Some(0.0)
            } else {
                t.parse::<f64>().ok()
            }
        }
        _ => None,
    }
}

/// `Number(v) || 0` in JS: NaN and non-finite values become 0.
pub fn num(v: &Value) -> f64 {
    to_number(v).filter(|x| x.is_finite()).unwrap_or(0.0)
}

/// `Number(a || b || 0)` in JS, for an ordered list of fallbacks.
pub fn first_truthy_num(vals: &[&Value]) -> f64 {
    for v in vals {
        if truthy(v) {
            return num(v);
        }
    }
    0.0
}

pub fn trunc(s: String, n: usize) -> String {
    s.chars().take(n).collect()
}

pub fn opt_uuid(s: Option<&str>) -> Result<Option<Uuid>, ApiError> {
    match s.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) => Uuid::parse_str(v)
            .map(Some)
            .map_err(|_| ApiError::new(400, "Invalid UUID.")),
    }
}

pub fn parse_uuid(s: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(s.trim()).map_err(|_| ApiError::new(400, "Invalid UUID."))
}

/// Lenient: a missing or malformed id is just None.
pub fn uuid_of(v: &Value) -> Option<Uuid> {
    text_opt(v).and_then(|s| Uuid::parse_str(s.trim()).ok())
}

/// Strict: a malformed id fails the outbox event, as a Postgres cast error did in Node.
pub fn uuid_strict(v: &Value) -> anyhow::Result<Option<Uuid>> {
    match text_opt(v) {
        None => Ok(None),
        Some(s) => Uuid::parse_str(&s)
            .map(Some)
            .map_err(|_| anyhow::anyhow!("invalid input syntax for type uuid: \"{s}\"")),
    }
}

pub fn rand_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}

/// JS `Date.toISOString()` format.
pub fn iso(dt: &DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}
