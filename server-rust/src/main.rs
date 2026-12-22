mod auth;
mod config;
mod db;
mod error;
mod extract;
mod realtime;
mod routes;
mod state;
mod util;

use std::{
    net::SocketAddr,
    sync::{atomic::{AtomicBool, Ordering}, Arc},
    time::Instant,
};

use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde_json::{json, Value};
use tower_http::cors::CorsLayer;

use crate::{
    auth::{Limiter, PermCache},
    config::Config,
    error::request_id_now,
    realtime::Realtime,
    state::AppState,
};

const BUILD_VERSION: &str = "v7.0-unified";

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();

    let cfg = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Configuration error: {e}");
            std::process::exit(1);
        }
    };
    let pool = match db::connect(&cfg.database_url).await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Database connection failed: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = db::run_core(&pool).await {
        eprintln!("Database bootstrap error: {e}");
        std::process::exit(1);
    }
    if let Err(e) = db::seed_super_admin(&pool, &cfg).await {
        eprintln!("Super Admin setup error: {e}");
        std::process::exit(1);
    }
    let v2_ok = match db::run_v2(&pool).await {
        Ok(()) => true,
        Err(e) => {
            eprintln!("Multi-tenant v2 migration warning: {e}");
            false
        }
    };

    let port = cfg.port;
    let st = AppState {
        pool,
        cfg: Arc::new(cfg),
        realtime: Realtime::default(),
        limiter: Arc::new(Limiter::default()),
        perm_cache: Arc::new(PermCache::default()),
        v2_ready: Arc::new(AtomicBool::new(v2_ok)),
        started: Instant::now(),
    };

    let app = app(st);
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port))
        .await
        .expect("failed to bind port");
    println!("POS Tracker server ({BUILD_VERSION}, Rust) listening on 0.0.0.0:{port}");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .expect("server error");
}

fn app(st: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/client-config", get(client_config))
        .route("/", get(root))
        .merge(routes::legacy::router())
        .merge(routes::v2_auth::router())
        .merge(routes::v2_sync::router())
        .merge(routes::v2_admin::router())
        .merge(routes::admin::router())
        .merge(routes::super_admin::router())
        .route("/admin", get(admin_page))
        .route("/admin/", get(admin_page))
        .layer(DefaultBodyLimit::max(15 * 1024 * 1024))
        .layer(CorsLayer::permissive())
        .layer(middleware::from_fn(error::request_id_layer))
        .with_state(st)
}

async fn health(State(st): State<AppState>) -> Json<Value> {
    let db = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&st.pool).await;
    let db_err = db.err().map(|e| e.to_string());
    Json(json!({
        "ok": db_err.is_none(),
        "buildVersion": BUILD_VERSION,
        "serverUrl": st.cfg.public_server_url,
        "multiTenantV2": st.v2_ready.load(Ordering::Relaxed),
        "dbReady": db_err.is_none(),
        "dbError": db_err,
        "uptimeSec": st.started.elapsed().as_secs(),
        "requestId": request_id_now(),
    }))
}

async fn client_config(State(st): State<AppState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "buildVersion": BUILD_VERSION,
        "serverUrl": st.cfg.public_server_url,
        "multiTenantV2": st.v2_ready.load(Ordering::Relaxed),
        "suspended": false,
        "forceUpdate": false,
    }))
}

/// The Super Admin console: public/admin.html.
async fn admin_page(State(st): State<AppState>) -> Response {
    let path = std::path::Path::new(&st.cfg.public_dir).join("admin.html");
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "admin.html not found").into_response(),
    }
}

async fn root(State(st): State<AppState>) -> Response {
    let path = std::path::Path::new(&st.cfg.public_dir).join("app.html");
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store, no-cache, must-revalidate, proxy-revalidate"),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "app.html not found").into_response(),
    }
}
