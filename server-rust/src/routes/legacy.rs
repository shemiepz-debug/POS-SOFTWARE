//! Legacy single-blob shop sync (`/api/shops`), the Node routes/shops.js equivalent.
//! Email reporting routes are not ported.

use std::collections::HashMap;

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use crate::{
    realtime::sse_response,
    state::AppState,
    util::{iso, num, parse_body, rand_hex, str_of, text_opt, truthy},
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/shops", post(create_shop))
        .route("/api/shops/:id/events", get(shop_events))
        .route("/api/shops/:id/sync", get(get_sync).post(post_sync))
        .route("/api/shops/:id/status", get(status))
}

#[derive(sqlx::FromRow)]
struct Shop {
    name: String,
    api_key: String,
    data: Value,
    version: i64,
    suspended: bool,
    suspend_reason: Option<String>,
    force_update: bool,
    updated_at: DateTime<Utc>,
}

/// Legacy routes use `{ "error": ... }` bodies, not the v2 envelope.
pub fn legacy_err(status: u16, body: Value) -> Response {
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(body),
    )
        .into_response()
}

fn key_from(headers: &HeaderMap, q: &HashMap<String, String>) -> Option<String> {
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| q.get("apiKey").cloned())
        .filter(|k| !k.is_empty())
}

async fn require_shop(st: &AppState, id: &str, key: Option<String>) -> Result<Shop, Response> {
    let key = key.ok_or_else(|| legacy_err(401, json!({ "error": "Missing x-api-key header." })))?;
    let shop = sqlx::query_as::<_, Shop>(
        "SELECT id, name, api_key, data, version, suspended, suspend_reason, force_update, updated_at
         FROM shops WHERE id=$1",
    )
    .bind(id)
    .fetch_optional(&st.pool)
    .await
    .map_err(|e| {
        eprintln!("shop lookup failed: {e}");
        legacy_err(500, json!({ "error": "Database error." }))
    })?;
    match shop {
        Some(s) if s.api_key == key => Ok(s),
        _ => Err(legacy_err(403, json!({ "error": "Invalid shop id or API key." }))),
    }
}

async fn create_shop(State(st): State<AppState>, body: Bytes) -> Result<Json<Value>, Response> {
    let b = parse_body(&body);
    let name: String = text_opt(&b["name"])
        .unwrap_or_else(|| "New Shop".into())
        .chars()
        .take(200)
        .collect();
    let data = if b["data"].is_object() { b["data"].clone() } else { json!({}) };
    let id = format!("shop_{}", rand_hex(9));
    let api_key = rand_hex(24);
    sqlx::query(
        "INSERT INTO shops (id, name, api_key, data, version, last_synced_at) VALUES ($1,$2,$3,$4,1,now())",
    )
    .bind(&id)
    .bind(&name)
    .bind(&api_key)
    .bind(&data)
    .execute(&st.pool)
    .await
    .map_err(|e| {
        eprintln!("create shop failed: {e}");
        legacy_err(500, json!({ "error": "Database error." }))
    })?;
    Ok(Json(json!({ "id": id, "apiKey": api_key, "version": 1 })))
}

async fn shop_events(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let shop = require_shop(&st, &id, key_from(&headers, &q)).await?;
    let sub = st.realtime.subscribe(&format!("shop:{id}"));
    let ready = json!({
        "version": shop.version,
        "suspended": shop.suspended,
        "suspendReason": shop.suspend_reason.unwrap_or_default(),
        "forceUpdate": shop.force_update,
    });
    Ok(sse_response("ready", ready, sub).into_response())
}

async fn get_sync(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    let s = require_shop(&st, &id, key_from(&headers, &q)).await?;
    Ok(Json(json!({
        "data": s.data,
        "version": s.version,
        "suspended": s.suspended,
        "suspendReason": s.suspend_reason,
        "forceUpdate": s.force_update,
        "updatedAt": iso(&s.updated_at),
    })))
}

async fn post_sync(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, Response> {
    let shop = require_shop(&st, &id, key_from(&headers, &q)).await?;
    let b = parse_body(&body);
    if !b["data"].is_object() {
        return Err(legacy_err(400, json!({ "error": "Missing data." })));
    }
    if shop.suspended {
        return Err(legacy_err(
            423,
            json!({ "error": "Shop suspended.", "suspended": true, "suspendReason": shop.suspend_reason }),
        ));
    }
    let force = truthy(&b["force"]);
    let client_version = num(&b["clientVersion"]) as i64;
    if !force && client_version != shop.version {
        return Err(legacy_err(
            409,
            json!({
                "error": "Someone else saved changes since your last sync.",
                "data": shop.data,
                "version": shop.version,
            }),
        ));
    }

    let data = b["data"].clone();
    let shop_name: String = match text_opt(&data["settings"]["storeName"]) {
        Some(n) => n.chars().take(200).collect(),
        None => shop.name.clone(),
    };
    let version: i64 = sqlx::query_scalar(
        "UPDATE shops SET name=$1, data=$2, version=version+1, updated_at=now(), last_synced_at=now()
         WHERE id=$3 RETURNING version",
    )
    .bind(&shop_name)
    .bind(&data)
    .bind(&id)
    .fetch_one(&st.pool)
    .await
    .map_err(|e| {
        eprintln!("shop sync write failed: {e}");
        legacy_err(500, json!({ "error": "Database error." }))
    })?;

    let device = str_of(&b["deviceId"]).unwrap_or_default();
    st.realtime.broadcast(
        &format!("shop:{id}"),
        "update",
        &json!({
            "version": version,
            "updatedBy": device,
            "suspended": shop.suspended,
            "suspendReason": shop.suspend_reason.clone().unwrap_or_default(),
            "forceUpdate": shop.force_update,
        }),
    );

    Ok(Json(json!({
        "ok": true,
        "version": version,
        "suspended": shop.suspended,
        "forceUpdate": shop.force_update,
    })))
}

async fn status(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Json<Value>, Response> {
    let s = require_shop(&st, &id, key_from(&headers, &q)).await?;
    Ok(Json(json!({
        "suspended": s.suspended,
        "suspendReason": s.suspend_reason,
        "forceUpdate": s.force_update,
        "version": s.version,
        "updatedAt": iso(&s.updated_at),
        "connectedClients": st.realtime.active_count(&format!("shop:{id}")),
    })))
}
