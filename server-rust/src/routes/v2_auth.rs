//! /api/v2/auth/* — mirrors routes/v2/auth.js.

use std::net::SocketAddr;

use axum::{
    body::Bytes,
    extract::{ConnectInfo, State},
    http::HeaderMap,
    routing::post,
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    auth::{self, is_manager_override, sha256_hex, verify_pin, RotateOutcome},
    db::{self, settle, Audit, RlsCtx},
    error::{request_id_now, ApiError},
    extract::Auth,
    state::AppState,
    util::{opt_uuid, parse_body, parse_uuid, str_of, text_opt},
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v2/auth/login", post(login))
        .route("/api/v2/auth/switch-cashier", post(switch_cashier))
        .route("/api/v2/auth/pin-override", post(pin_override))
        .route("/api/v2/auth/refresh", post(refresh))
        .route("/api/v2/auth/logout", post(logout))
}

/// Columns selected for any credential check. The tenant columns are NULL where a query
/// doesn't join the tenant.
const CRED_COLS: &str = "u.id, u.username, u.full_name, u.status, u.pin_hash, u.pin_salt, u.pin_iter, \
     u.password_hash, u.auth_type, u.role_id, rl.name AS role_name, rl.scope AS role_scope";

#[derive(sqlx::FromRow)]
struct CredUser {
    id: Uuid,
    username: String,
    full_name: String,
    status: String,
    pin_hash: Option<String>,
    pin_salt: Option<String>,
    pin_iter: i32,
    password_hash: Option<String>,
    auth_type: String,
    role_id: Option<Uuid>,
    role_name: Option<String>,
    role_scope: Option<String>,
    tenant_status: Option<String>,
    suspend_reason: Option<String>,
}

#[derive(sqlx::FromRow)]
struct RegisterRow {
    branch_id: Uuid,
    api_key_hash: String,
    active: bool,
    revoked_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct RefreshUser {
    id: Uuid,
    role_id: Option<Uuid>,
    role_name: Option<String>,
    role_scope: Option<String>,
}

/// Accepts either a PIN or a password, as verifyUserSecret does.
fn secret_matches(u: &CredUser, secret: &str) -> bool {
    if let (Some(h), Some(s)) = (u.pin_hash.as_deref(), u.pin_salt.as_deref()) {
        if verify_pin(secret, h, s, u.pin_iter) {
            return true;
        }
    }
    match u.password_hash.as_deref() {
        Some(p) if !p.is_empty() => bcrypt::verify(secret, p).unwrap_or(false),
        _ => false,
    }
}

pub fn client_ip(headers: &HeaderMap, peer: SocketAddr) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| peer.ip().to_string())
}

// ---------------------------------------------------------------------------
// POST /login — password, PIN or pattern, optionally bound to a terminal
// ---------------------------------------------------------------------------

struct LoginReq {
    tenant: Uuid,
    branch: Option<Uuid>,
    username: String,
    secret: String,
    terminal_id: Option<String>,
    terminal_key: Option<String>,
    limit_key: String,
    ip: String,
    request_id: String,
}

async fn login(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let b = parse_body(&body);
    let tenant_raw = str_of(&b["tenantId"]).unwrap_or_default();
    let username = str_of(&b["username"]).unwrap_or_default().trim().to_lowercase();
    // `pin !== undefined ? pin : password`, as in the Node handler
    let secret = if b["pin"].is_null() {
        str_of(&b["password"]).unwrap_or_default()
    } else {
        str_of(&b["pin"]).unwrap_or_default()
    };
    if tenant_raw.is_empty() || username.is_empty() || secret.is_empty() {
        return Err(ApiError::coded(
            400,
            "tenantId, username, and pin/password are required.",
            "VALIDATION_ERROR",
        ));
    }
    let tenant = parse_uuid(&tenant_raw)?;
    let limit_key = format!("login:{tenant}:{username}");
    if let Some(secs) = st.limiter.check(&limit_key) {
        return Err(ApiError::coded(
            429,
            format!("Too many failed attempts. Retry in {secs}s."),
            "RATE_LIMITED",
        ));
    }

    let req = LoginReq {
        tenant,
        branch: opt_uuid(str_of(&b["branchId"]).as_deref())?,
        username,
        secret,
        terminal_id: text_opt(&b["terminalId"]),
        terminal_key: text_opt(&b["terminalApiKey"]),
        limit_key,
        ip: client_ip(&headers, peer),
        request_id: request_id_now(),
    };

    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    let res = login_tx(&st, &mut tx, &req).await;
    settle(tx, res).await.map(Json)
}

async fn login_tx(st: &AppState, tx: &mut Transaction<'static, Postgres>, r: &LoginReq) -> Result<Value, ApiError> {
    let mut branch = r.branch;

    // Optional terminal binding: the POS terminal's own API key must match.
    if let (Some(tid), Some(tkey)) = (&r.terminal_id, &r.terminal_key) {
        let reg: Option<RegisterRow> = sqlx::query_as(
            "SELECT branch_id, api_key_hash, active, revoked_at FROM registers WHERE tenant_id=$1 AND terminal_id=$2",
        )
        .bind(r.tenant)
        .bind(tid)
        .fetch_optional(&mut **tx)
        .await?;
        match reg {
            Some(rg) if rg.active && rg.revoked_at.is_none() && rg.api_key_hash == sha256_hex(tkey) => {
                branch = Some(rg.branch_id);
                sqlx::query("UPDATE registers SET last_seen_at=now() WHERE tenant_id=$1 AND terminal_id=$2")
                    .bind(r.tenant)
                    .bind(tid)
                    .execute(&mut **tx)
                    .await?;
            }
            _ => return Err(ApiError::new(403, "Invalid or revoked POS terminal credentials.")),
        }
    }

    let sql = format!(
        "SELECT {CRED_COLS}, t.status AS tenant_status, t.suspend_reason
         FROM users u JOIN tenants t ON t.id = u.tenant_id LEFT JOIN roles rl ON rl.id = u.role_id
         WHERE u.tenant_id = $1 AND u.username = $2"
    );
    let found: Option<CredUser> = sqlx::query_as(&sql)
        .bind(r.tenant)
        .bind(&r.username)
        .fetch_optional(&mut **tx)
        .await?;

    let user = match found.filter(|u| u.status != "Disabled") {
        Some(u) => u,
        None => {
            st.limiter.record_failure(&r.limit_key);
            return Err(ApiError::new(401, "Incorrect username or PIN/password."));
        }
    };

    if user.tenant_status.as_deref() == Some("suspended") {
        return Err(ApiError::new(
            423,
            user.suspend_reason.clone().unwrap_or_else(|| "Tenant suspended.".into()),
        ));
    }

    if !secret_matches(&user, &r.secret) {
        st.limiter.record_failure(&r.limit_key);
        let role = user.role_name.clone().unwrap_or_else(|| "Cashier".into());
        let uid = user.id.to_string();
        db::write_audit(
            tx,
            Audit {
                tenant: r.tenant,
                branch,
                actor_id: Some(uid.as_str()),
                actor_role: Some(role.as_str()),
                approver: None,
                request_id: &r.request_id,
                action: "LOGIN_FAILED",
                details: &format!("Failed login for {}", r.username),
                ip: &r.ip,
            },
        )
        .await?;
        return Err(ApiError::new(401, "Incorrect username or PIN/password."));
    }

    st.limiter.clear(&r.limit_key);
    let assigned: Vec<Uuid> = sqlx::query_scalar(
        "SELECT branch_id FROM user_branch_assignments WHERE user_id=$1 AND tenant_id=$2",
    )
    .bind(user.id)
    .bind(r.tenant)
    .fetch_all(&mut **tx)
    .await?;

    let role = user.role_name.clone().unwrap_or_else(|| "Cashier".into());
    let active = branch.or_else(|| assigned.first().copied());
    if role != "Tenant Owner" {
        if let Some(b) = active {
            if !assigned.contains(&b) {
                return Err(ApiError::new(403, "User is not assigned to this branch."));
            }
        }
    }

    let claims = auth::user_claims(
        user.id,
        r.tenant,
        active,
        user.role_id,
        &role,
        r.terminal_id.clone(),
        user.role_scope.as_deref().unwrap_or("branch"),
    );
    let access = auth::sign_access(&st.cfg, claims)?;
    let refresh = auth::issue_refresh(tx, &st.cfg, r.tenant, user.id, None, r.terminal_id.clone()).await?;

    let uid = user.id.to_string();
    db::write_audit(
        tx,
        Audit {
            tenant: r.tenant,
            branch: active,
            actor_id: Some(uid.as_str()),
            actor_role: Some(role.as_str()),
            approver: None,
            request_id: &r.request_id,
            action: "LOGIN_SUCCESS",
            details: &format!("Signed in ({})", user.auth_type),
            ip: &r.ip,
        },
    )
    .await?;

    Ok(json!({
        "ok": true,
        "accessToken": access,
        "refreshToken": refresh.raw,
        "user": {
            "id": user.id,
            "username": user.username,
            "fullName": user.full_name,
            "role": role,
            "authType": user.auth_type,
            "tenantId": r.tenant,
            "activeBranchId": active,
            "assignedBranchIds": assigned,
        }
    }))
}

// ---------------------------------------------------------------------------
// POST /switch-cashier — fast PIN switch on a registered terminal
// ---------------------------------------------------------------------------

async fn switch_cashier(
    State(st): State<AppState>,
    auth: Auth,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let b = parse_body(&body);
    let username = str_of(&b["username"]).unwrap_or_default().trim().to_lowercase();
    let pin = str_of(&b["pin"]).unwrap_or_default();
    if username.is_empty() || pin.is_empty() {
        return Err(ApiError::new(400, "username and pin/pattern are required."));
    }
    let branch = auth
        .active_branch_id
        .ok_or_else(|| ApiError::new(400, "No active branch bound to this session."))?;
    let tenant = auth
        .tenant_id
        .ok_or_else(|| ApiError::new(400, "No tenant bound to this session."))?;

    let key = format!("pin:{tenant}:{branch}:{username}");
    if let Some(secs) = st.limiter.check(&key) {
        return Err(ApiError::coded(429, format!("PIN locked. Try again in {secs}s."), "PIN_LOCKED"));
    }
    let ip = client_ip(&headers, peer);
    let rid = request_id_now();

    let sql = format!(
        "SELECT {CRED_COLS}, NULL::text AS tenant_status, NULL::text AS suspend_reason
         FROM users u
         JOIN user_branch_assignments uba ON uba.user_id = u.id AND uba.branch_id = $3
         LEFT JOIN roles rl ON rl.id = u.role_id
         WHERE u.tenant_id = $1 AND u.username = $2 AND u.status = 'Active'"
    );
    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    let found: Option<CredUser> = sqlx::query_as(&sql)
        .bind(tenant)
        .bind(&username)
        .bind(branch)
        .fetch_optional(&mut *tx)
        .await?;
    let target = match found {
        Some(t) if secret_matches(&t, &pin) => t,
        _ => {
            st.limiter.record_failure(&key);
            return Err(ApiError::new(401, "Incorrect PIN/Pattern or user not assigned to this branch."));
        }
    };

    st.limiter.clear(&key);
    let role = target.role_name.clone().unwrap_or_else(|| "Cashier".into());
    let claims = auth::user_claims(
        target.id,
        tenant,
        Some(branch),
        target.role_id,
        &role,
        auth.terminal_id.clone(),
        target.role_scope.as_deref().unwrap_or("branch"),
    );
    let access = auth::sign_access(&st.cfg, claims)?;

    let tid = target.id.to_string();
    db::write_audit(
        &mut tx,
        Audit {
            tenant,
            branch: Some(branch),
            actor_id: Some(tid.as_str()),
            actor_role: Some(role.as_str()),
            approver: None,
            request_id: &rid,
            action: "CASHIER_SWITCH",
            details: &format!("Switched from {} to {}", auth.username, target.username),
            ip: &ip,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({
        "ok": true,
        "accessToken": access,
        "user": {
            "id": target.id,
            "username": target.username,
            "fullName": target.full_name,
            "role": role,
            "activeBranchId": branch,
        }
    })))
}

// ---------------------------------------------------------------------------
// POST /pin-override — manager approval for a sensitive POS action
// ---------------------------------------------------------------------------

async fn pin_override(
    State(st): State<AppState>,
    auth: Auth,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let b = parse_body(&body);
    let mgr_name = str_of(&b["managerUsername"]).unwrap_or_default().trim().to_lowercase();
    let pin = str_of(&b["pin"]).unwrap_or_default();
    let action = text_opt(&b["action"]);
    let (Some(action), false) = (action, mgr_name.is_empty() || pin.is_empty()) else {
        return Err(ApiError::new(400, "managerUsername, pin/pattern, and action are required."));
    };
    let tenant = auth
        .tenant_id
        .ok_or_else(|| ApiError::new(400, "No tenant bound to this session."))?;

    let key = format!("override:{tenant}:{mgr_name}");
    if let Some(secs) = st.limiter.check(&key) {
        return Err(ApiError::new(429, format!("Override locked. Retry in {secs}s.")));
    }
    let reference = text_opt(&b["referenceId"]);
    let reason = text_opt(&b["reason"]);
    let ip = client_ip(&headers, peer);
    let rid = request_id_now();

    let sql = format!(
        "SELECT {CRED_COLS}, NULL::text AS tenant_status, NULL::text AS suspend_reason
         FROM users u LEFT JOIN roles rl ON rl.id = u.role_id
         WHERE u.tenant_id = $1 AND u.username = $2 AND u.status = 'Active'"
    );
    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    let found: Option<CredUser> = sqlx::query_as(&sql)
        .bind(tenant)
        .bind(&mgr_name)
        .fetch_optional(&mut *tx)
        .await?;
    let mgr = match found {
        Some(m) if is_manager_override(m.role_name.as_deref().unwrap_or("")) && secret_matches(&m, &pin) => m,
        _ => {
            st.limiter.record_failure(&key);
            return Err(ApiError::new(403, "Invalid Manager PIN/Pattern or insufficient role."));
        }
    };

    st.limiter.clear(&key);
    let mgr_id = mgr.id.to_string();
    let mgr_role = mgr.role_name.clone().unwrap_or_default();
    let details = format!(
        "{action}{}{}",
        reference.map(|r| format!(" ref={r}")).unwrap_or_default(),
        reason.map(|r| format!(" reason={r}")).unwrap_or_default(),
    );
    let actor = auth.user_id.clone();
    let actor_role = auth.role.clone();
    db::write_audit(
        &mut tx,
        Audit {
            tenant,
            branch: auth.active_branch_id,
            actor_id: Some(actor.as_str()),
            actor_role: Some(actor_role.as_str()),
            approver: Some(mgr_id.as_str()),
            request_id: &rid,
            action: "PIN_OVERRIDE",
            details: &details,
            ip: &ip,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({
        "ok": true,
        "approvedBy": {
            "id": mgr.id,
            "username": mgr.username,
            "fullName": mgr.full_name,
            "role": mgr_role,
        },
        "action": action,
    })))
}

// ---------------------------------------------------------------------------
// POST /refresh — rotating refresh token with reuse detection
// ---------------------------------------------------------------------------

async fn refresh(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let b = parse_body(&body);
    let raw = text_opt(&b["refreshToken"])
        .ok_or_else(|| ApiError::new(400, "refreshToken is required."))?;
    let ip = client_ip(&headers, peer);
    let rid = request_id_now();

    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    let res = refresh_tx(&st, &mut tx, &raw, &ip, &rid).await;
    settle(tx, res).await.map(Json)
}

async fn refresh_tx(
    st: &AppState,
    tx: &mut Transaction<'static, Postgres>,
    raw: &str,
    ip: &str,
    rid: &str,
) -> Result<Value, ApiError> {
    match auth::rotate_refresh(tx, &st.cfg, raw).await? {
        RotateOutcome::Rejected { status, message, reuse } => {
            if let Some((tenant, user, family)) = reuse {
                let uid = user.to_string();
                let details = format!("Family {family} revoked");
                db::write_audit(
                    tx,
                    Audit {
                        tenant,
                        branch: None,
                        actor_id: Some(uid.as_str()),
                        actor_role: None,
                        approver: None,
                        request_id: rid,
                        action: "REFRESH_TOKEN_REUSE_REVOKED",
                        details: &details,
                        ip,
                    },
                )
                .await?;
                return Err(ApiError::coded(status, message, "TOKEN_REUSE"));
            }
            Err(ApiError::coded(status, message, "REFRESH_FAILED"))
        }
        RotateOutcome::Rotated(rot) => {
            let user: Option<RefreshUser> = sqlx::query_as(
                "SELECT u.id, u.role_id, rl.name AS role_name, rl.scope AS role_scope
                 FROM users u LEFT JOIN roles rl ON rl.id = u.role_id
                 WHERE u.id=$1 AND u.tenant_id=$2 AND u.status='Active'",
            )
            .bind(rot.user_id)
            .bind(rot.tenant_id)
            .fetch_optional(&mut **tx)
            .await?;
            let Some(user) = user else {
                return Err(ApiError::new(401, "User disabled."));
            };
            let branch: Option<Uuid> = sqlx::query_scalar(
                "SELECT branch_id FROM user_branch_assignments WHERE user_id=$1 AND tenant_id=$2 LIMIT 1",
            )
            .bind(user.id)
            .bind(rot.tenant_id)
            .fetch_optional(&mut **tx)
            .await?;
            let role = user.role_name.clone().unwrap_or_else(|| "Cashier".into());
            let claims = auth::user_claims(
                user.id,
                rot.tenant_id,
                branch,
                user.role_id,
                &role,
                rot.terminal_id.clone(),
                user.role_scope.as_deref().unwrap_or("branch"),
            );
            let access = auth::sign_access(&st.cfg, claims)?;
            Ok(json!({ "ok": true, "accessToken": access, "refreshToken": rot.next.raw }))
        }
    }
}

// ---------------------------------------------------------------------------
// POST /logout
// ---------------------------------------------------------------------------

async fn logout(
    State(st): State<AppState>,
    auth: Auth,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let b = parse_body(&body);
    let raw = text_opt(&b["refreshToken"]);
    let ip = client_ip(&headers, peer);
    let rid = request_id_now();

    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    if let Some(raw) = raw {
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at=now()
             WHERE family_id IN (SELECT family_id FROM refresh_tokens WHERE token_hash=$1)",
        )
        .bind(sha256_hex(&raw))
        .execute(&mut *tx)
        .await?;
    }
    if let Some(tenant) = auth.tenant_id {
        let actor = auth.user_id.clone();
        let role = auth.role.clone();
        db::write_audit(
            &mut tx,
            Audit {
                tenant,
                branch: auth.active_branch_id,
                actor_id: Some(actor.as_str()),
                actor_role: Some(role.as_str()),
                approver: None,
                request_id: &rid,
                action: "LOGOUT",
                details: "User signed out",
                ip: &ip,
            },
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(json!({ "ok": true })))
}
