use axum::{
    extract::Request,
    http::{HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use uuid::Uuid;

tokio::task_local! {
    static REQUEST_ID: String;
}

/// The request id of the request currently being handled (empty outside a request).
pub fn request_id_now() -> String {
    REQUEST_ID.try_with(|r| r.clone()).unwrap_or_default()
}

/// Mirrors the Node `requestIdMiddleware`: honours an incoming X-Request-ID, otherwise generates one.
pub async fn request_id_layer(req: Request, next: Next) -> Response {
    let rid = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().chars().take(80).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let mut resp = REQUEST_ID.scope(rid.clone(), next.run(req)).await;
    if let Ok(v) = HeaderValue::from_str(&rid) {
        resp.headers_mut().insert("x-request-id", v);
    }
    resp
}

/// Error type for v2 routes. Serialises to the same JSON shape as the Node `sendError` helper.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
}

impl ApiError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Self {
            code: format!("HTTP_{}", status.as_u16()),
            status,
            message: message.into(),
        }
    }

    pub fn coded(status: u16, message: impl Into<String>, code: &str) -> Self {
        let mut e = Self::new(status, message);
        e.code = code.to_string();
        e
    }

    pub fn internal(context: &str, err: impl std::fmt::Display) -> Self {
        eprintln!("[{context}] {err}");
        Self::coded(500, "Internal server error.", "INTERNAL_ERROR")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({
            "ok": false,
            "error": self.message,
            "code": self.code,
            "requestId": request_id_now(),
        });
        (self.status, Json(body)).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        ApiError::internal("database", e)
    }
}

pub fn is_unique_violation(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .map_or(false, |c| c == "23505")
}

/// Maps a unique-constraint violation to a 409 with `msg`; anything else becomes a 500.
pub fn conflict_or(e: sqlx::Error, msg: &str) -> ApiError {
    if is_unique_violation(&e) {
        ApiError::new(409, msg)
    } else {
        e.into()
    }
}
