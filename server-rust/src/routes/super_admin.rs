//! /api/v2/super-admin/* — mirrors routes/v2/super-admin.js.
//! Platform-level tenant governance, telemetry, impersonation and audit.

use std::net::SocketAddr;

use axum::{
    async_trait,
    body::Bytes,
    extract::{ConnectInfo, FromRequestParts, Path, State},
    http::{request::Parts, HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    auth::{self, hash_pin, validate_credential},
    db::{self, Audit, RlsCtx},
    error::ApiError,
    extract::Auth,
    routes::v2_auth::client_ip,
    state::AppState,
    util::{num, parse_body, parse_uuid, str_of, text_opt, uuid_of},
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v2/super-admin/login", post(login))
        .route("/api/v2/super-admin/credentials", post(credentials))
        .route("/api/v2/super-admin/telemetry", get(telemetry))
        .route("/api/v2/super-admin/tenants", get(list_tenants).post(create_tenant))
        .route("/api/v2/super-admin/tenants/:tenant_id", get(get_tenant).patch(update_tenant))
        .route("/api/v2/super-admin/impersonate", post(impersonate))
        .route(
            "/api/v2/super-admin/tenants/:tenant_id/terminals/:terminal_id/revoke",
            post(revoke_terminal),
        )
        .route("/api/v2/super-admin/audit-logs", get(audit_logs))
}

/// Requires a Super Admin token and, when SUPER_ADMIN_IP_ALLOWLIST is set, a listed client IP.
pub struct SuperAuth(pub Auth);

#[async_trait]
impl FromRequestParts<AppState> for SuperAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, ApiError> {
        let auth = Auth::from_request_parts(parts, st).await?;
        if !auth.is_super_admin {
            return Err(ApiError::coded(403, "Super Admin access required.", "SUPER_ADMIN_ONLY"));
        }
        let allow = &st.cfg.super_admin_ip_allowlist;
        if !allow.is_empty() {
            let ip = parts
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .map(|s| s.trim().to_string())
                .or_else(|| parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string()))
                .unwrap_or_default();
            if !allow.contains(&ip) {
                return Err(ApiError::coded(403, "Super Admin access restricted from this IP.", "IP_BLOCKED"));
            }
        }
        Ok(SuperAuth(auth))
    }
}

fn super_token(st: &AppState, email: &str) -> Result<String, ApiError> {
    auth::sign_claims(&st.cfg, auth::bare_claims(email, "Super Admin", "global"), 4 * 3600)
}

// ---------------------------------------------------------------------------
// Login and credentials
// ---------------------------------------------------------------------------

async fn login(State(st): State<AppState>, body: Bytes) -> Result<Json<Value>, ApiError> {
    let b = parse_body(&body);
    let ident = text_opt(&b["username"])
        .or_else(|| text_opt(&b["email"]))
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let password = str_of(&b["password"]).unwrap_or_default();
    if ident.is_empty() || password.is_empty() {
        return Err(ApiError::new(400, "Username/email and password required."));
    }
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT email, password_hash FROM super_admins WHERE LOWER(email)=$1")
            .bind(&ident)
            .fetch_optional(&st.pool)
            .await?;
    let email = row
        .filter(|(_, hash)| bcrypt::verify(&password, hash).unwrap_or(false))
        .map(|(email, _)| email)
        .ok_or_else(|| ApiError::new(401, "Incorrect username or password."))?;
    let access = super_token(&st, &email)?;
    Ok(Json(json!({ "ok": true, "accessToken": access, "username": email, "email": email })))
}

async fn credentials(State(st): State<AppState>, SuperAuth(auth): SuperAuth, body: Bytes) -> Result<Json<Value>, ApiError> {
    let b = parse_body(&body);
    let current = str_of(&b["currentPassword"]).unwrap_or_default();
    let new_user = text_opt(&b["newUsername"])
        .or_else(|| text_opt(&b["newEmail"]))
        .unwrap_or_else(|| auth.user_id.clone())
        .trim()
        .to_lowercase();
    let new_password = str_of(&b["newPassword"]).unwrap_or_default();

    if current.is_empty() {
        return Err(ApiError::new(400, "Current password is required."));
    }
    let valid_user = (3..=100).contains(&new_user.len())
        && new_user.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._@+-".contains(&c));
    if !valid_user {
        return Err(ApiError::new(400, "New username/email must be at least 3 valid characters."));
    }
    if !new_password.is_empty() && new_password.len() < 8 {
        return Err(ApiError::new(400, "New password must be at least 8 characters."));
    }

    let cur: Option<(i32, String, String)> =
        sqlx::query_as("SELECT id, email, password_hash FROM super_admins WHERE LOWER(email)=$1")
            .bind(auth.user_id.to_lowercase())
            .fetch_optional(&st.pool)
            .await?;
    let (cur_id, cur_hash) = match cur {
        Some((id, _, hash)) if bcrypt::verify(&current, &hash).unwrap_or(false) => (id, hash),
        _ => return Err(ApiError::new(401, "Current password is incorrect.")),
    };
    let next_hash = if new_password.is_empty() {
        cur_hash
    } else {
        bcrypt::hash(&new_password, 12).map_err(|e| ApiError::internal("bcrypt", e))?
    };
    sqlx::query("UPDATE super_admins SET email=$1, password_hash=$2, credentials_customized=true WHERE id=$3")
        .bind(&new_user)
        .bind(&next_hash)
        .bind(cur_id)
        .execute(&st.pool)
        .await?;
    let access = super_token(&st, &new_user)?;
    Ok(Json(json!({ "ok": true, "username": new_user, "accessToken": access })))
}

// ---------------------------------------------------------------------------
// Telemetry and tenants
// ---------------------------------------------------------------------------

async fn telemetry(State(st): State<AppState>, SuperAuth(_auth): SuperAuth) -> Result<Json<Value>, ApiError> {
    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    let row: Value = sqlx::query_scalar(
        "SELECT to_jsonb(t) FROM (
           SELECT (SELECT count(*)::int FROM tenants WHERE status != 'deleted') AS total_tenants,
                  (SELECT count(*)::int FROM tenants WHERE status = 'active') AS active_tenants,
                  (SELECT count(*)::int FROM tenants WHERE status = 'suspended') AS suspended_tenants,
                  (SELECT count(*)::int FROM branches WHERE active = true) AS active_branches,
                  (SELECT count(*)::int FROM registers WHERE active = true AND revoked_at IS NULL) AS active_terminals,
                  (SELECT count(*)::int FROM sync_outbox WHERE status = 'pending') AS pending_sync_events,
                  (SELECT count(*)::int FROM sync_outbox WHERE status = 'dlq') AS dlq_sync_events,
                  (SELECT count(*)::int FROM orders WHERE created_at > now() - interval '24 hours') AS orders_last_24h
         ) t",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "telemetry": row })))
}

async fn list_tenants(State(st): State<AppState>, SuperAuth(_auth): SuperAuth) -> Result<Json<Value>, ApiError> {
    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    let tenants: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(s) FROM (
           SELECT t.*,
             (SELECT count(*)::int FROM branches b WHERE b.tenant_id = t.id) AS branch_count,
             (SELECT count(*)::int FROM registers g WHERE g.tenant_id = t.id AND g.revoked_at IS NULL) AS terminal_count,
             (SELECT count(*)::int FROM users u WHERE u.tenant_id = t.id) AS user_count,
             (SELECT count(*)::int FROM orders o WHERE o.tenant_id = t.id) AS order_count
           FROM tenants t WHERE t.status != 'deleted' ORDER BY t.created_at DESC) s",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "tenants": tenants })))
}

async fn create_tenant(
    State(st): State<AppState>,
    SuperAuth(auth): SuperAuth,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let b = parse_body(&body);
    let name = str_of(&b["name"]).unwrap_or_default().trim().to_string();
    if name.is_empty() {
        return Err(ApiError::new(400, "Tenant name is required."));
    }
    let plan = text_opt(&b["plan"]).unwrap_or_else(|| "standard".into());
    let name_ar = text_opt(&b["nameAr"]).unwrap_or_else(|| name.clone());
    let branch_limit = match num(&b["branchLimit"]) as i32 {
        0 => 20,
        n => n,
    };
    let terminal_limit = match num(&b["terminalLimit"]) as i32 {
        0 => 50,
        n => n,
    };
    let default_branch = text_opt(&b["defaultBranchName"])
        .unwrap_or_else(|| format!("{name} — Main Branch"))
        .trim()
        .to_string();

    // Owner credentials are required when an owner username is given. There is no default PIN.
    let owner = match text_opt(&b["ownerUsername"]) {
        Some(u) => {
            let (secret, at) = validate_credential(
                &str_of(&b["ownerPin"]).unwrap_or_default(),
                &text_opt(&b["ownerAuthType"]).unwrap_or_else(|| "pin".into()),
            )
            .map_err(|m| ApiError::new(400, m))?;
            Some((u.trim().to_lowercase(), text_opt(&b["ownerName"]), secret, at))
        }
        None => None,
    };
    let ip = client_ip(&headers, peer);
    let rid = crate::error::request_id_now();

    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    let tenant: Value = sqlx::query_scalar(
        "WITH ins AS (INSERT INTO tenants (name, name_ar, plan, branch_limit, terminal_limit)
                      VALUES ($1,$2,$3,$4,$5) RETURNING *)
         SELECT to_jsonb(ins) FROM ins",
    )
    .bind(&name)
    .bind(&name_ar)
    .bind(&plan)
    .bind(branch_limit)
    .bind(terminal_limit)
    .fetch_one(&mut *tx)
    .await?;
    let tenant_id = uuid_of(&tenant["id"]).ok_or_else(|| ApiError::internal("tenant", "missing id"))?;

    let branch_id: Uuid = sqlx::query_scalar(
        "INSERT INTO branches (tenant_id, code, name, active) VALUES ($1,'br-1',$2,true) RETURNING id",
    )
    .bind(tenant_id)
    .bind(&default_branch)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO branch_settings (tenant_id, branch_id, currency) VALUES ($1,$2,'KWD')")
        .bind(tenant_id)
        .bind(branch_id)
        .execute(&mut *tx)
        .await?;
    let branch: Value = sqlx::query_scalar("SELECT to_jsonb(b) FROM branches b WHERE id=$1")
        .bind(branch_id)
        .fetch_one(&mut *tx)
        .await?;

    let roles: Vec<(Uuid, String)> = sqlx::query_as(
        "INSERT INTO roles (tenant_id, name, scope, is_system)
         SELECT $1, r.name, r.scope, true
         FROM (VALUES ('Tenant Owner','tenant'), ('Regional Manager','assigned_branches'),
                      ('Branch Manager','branch'), ('Cashier','branch'),
                      ('Inventory Clerk','branch'), ('Accountant','assigned_branches')) AS r(name, scope)
         RETURNING id, name",
    )
    .bind(tenant_id)
    .fetch_all(&mut *tx)
    .await?;
    let owner_role = roles
        .iter()
        .find(|(_, n)| n == "Tenant Owner")
        .map(|(id, _)| *id)
        .ok_or_else(|| ApiError::internal("roles", "Tenant Owner missing"))?;

    let mut owner_json = Value::Null;
    if let Some((username, full_name, secret, at)) = owner {
        let h = hash_pin(&secret);
        let row: Value = sqlx::query_scalar(
            "WITH ins AS (
               INSERT INTO users (tenant_id, username, full_name, pin_hash, pin_salt, pin_iter, auth_type, role_id, status)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'Active')
               RETURNING id, username, full_name, auth_type, status)
             SELECT to_jsonb(ins) FROM ins",
        )
        .bind(tenant_id)
        .bind(&username)
        .bind(full_name.unwrap_or_else(|| username.clone()))
        .bind(&h.hash)
        .bind(&h.salt)
        .bind(h.iter)
        .bind(at)
        .bind(owner_role)
        .fetch_one(&mut *tx)
        .await?;
        let owner_id = uuid_of(&row["id"]).ok_or_else(|| ApiError::internal("owner", "missing id"))?;
        sqlx::query("INSERT INTO user_branch_assignments (tenant_id, user_id, branch_id) VALUES ($1,$2,$3)")
            .bind(tenant_id)
            .bind(owner_id)
            .bind(branch_id)
            .execute(&mut *tx)
            .await?;
        owner_json = row;
    }

    db::write_audit(
        &mut tx,
        Audit {
            tenant: tenant_id,
            branch: Some(branch_id),
            actor_id: Some(auth.user_id.as_str()),
            actor_role: Some("Super Admin"),
            approver: None,
            request_id: &rid,
            action: "TENANT_CREATED",
            details: &format!("{name} (plan={plan})"),
            ip: &ip,
        },
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "ok": true, "tenant": tenant, "defaultBranch": branch, "owner": owner_json })),
    ))
}

/// Tenant detail: branches, terminals, users, a 14-day order trend and recent audit entries.
async fn get_tenant(
    State(st): State<AppState>,
    SuperAuth(_auth): SuperAuth,
    Path(tenant_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let tid = parse_uuid(&tenant_id)?;
    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    let tenant: Option<Value> = sqlx::query_scalar("SELECT to_jsonb(t) FROM tenants t WHERE id=$1")
        .bind(tid)
        .fetch_optional(&mut *tx)
        .await?;
    let tenant = tenant.ok_or_else(|| ApiError::new(404, "Tenant not found."))?;
    let branches: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(s) FROM (
           SELECT b.id, b.code, b.name, b.city, b.active, b.created_at,
                  (SELECT count(*)::int FROM orders o WHERE o.branch_id = b.id) AS order_count,
                  (SELECT count(*)::int FROM registers r WHERE r.branch_id = b.id AND r.revoked_at IS NULL) AS terminal_count
           FROM branches b WHERE b.tenant_id = $1 ORDER BY b.created_at) s",
    )
    .bind(tid)
    .fetch_all(&mut *tx)
    .await?;
    let terminals: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(r) FROM (
           SELECT id, branch_id, terminal_id, name, active, revoked_at, last_seen_at, created_at
           FROM registers WHERE tenant_id = $1 ORDER BY created_at) r",
    )
    .bind(tid)
    .fetch_all(&mut *tx)
    .await?;
    let users: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(s) FROM (
           SELECT u.id, u.username, u.full_name, u.status, u.auth_type, u.failed_attempts, u.locked_until,
                  u.created_at, rl.name AS role,
                  COALESCE((SELECT array_agg(uba.branch_id) FROM user_branch_assignments uba WHERE uba.user_id = u.id), '{}') AS branch_ids
           FROM users u LEFT JOIN roles rl ON rl.id = u.role_id
           WHERE u.tenant_id = $1 ORDER BY u.created_at) s",
    )
    .bind(tid)
    .fetch_all(&mut *tx)
    .await?;
    let daily: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(d) FROM (
           SELECT to_char(date_trunc('day', created_at), 'YYYY-MM-DD') AS day,
                  count(*)::int AS orders,
                  COALESCE(SUM(total) FILTER (WHERE record_type = 'sale'), 0)::float8 AS sales
           FROM orders WHERE tenant_id = $1 AND created_at > now() - interval '14 days'
           GROUP BY 1 ORDER BY 1) d",
    )
    .bind(tid)
    .fetch_all(&mut *tx)
    .await?;
    let audit: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(a) FROM (
           SELECT action, actor_id, details, created_at FROM audit_logs
           WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 30) a",
    )
    .bind(tid)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "ok": true, "tenant": tenant, "branches": branches, "terminals": terminals,
        "users": users, "daily": daily, "audit": audit,
    })))
}

async fn update_tenant(
    State(st): State<AppState>,
    SuperAuth(auth): SuperAuth,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(tenant_id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let tid = parse_uuid(&tenant_id)?;
    let b = parse_body(&body);
    let ip = client_ip(&headers, peer);
    let rid = crate::error::request_id_now();

    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    let cur: Option<Value> = sqlx::query_scalar("SELECT to_jsonb(t) FROM tenants t WHERE id=$1")
        .bind(tid)
        .fetch_optional(&mut *tx)
        .await?;
    let t = cur.ok_or_else(|| ApiError::new(404, "Tenant not found."))?;

    let requested_status = text_opt(&b["status"]).unwrap_or_default();
    let status = if ["active", "suspended", "deleted"].contains(&requested_status.as_str()) {
        requested_status
    } else {
        t["status"].as_str().unwrap_or("active").to_string()
    };
    let suspend_reason: Option<String> = match b.get("suspendReason") {
        Some(v) => str_of(v),
        None => t["suspend_reason"].as_str().map(str::to_string),
    };
    let plan = text_opt(&b["plan"]).unwrap_or_else(|| t["plan"].as_str().unwrap_or("standard").to_string());
    let branch_limit = if b["branchLimit"].is_null() { t["branch_limit"].as_i64().unwrap_or(20) as i32 } else { num(&b["branchLimit"]) as i32 };
    let terminal_limit = if b["terminalLimit"].is_null() { t["terminal_limit"].as_i64().unwrap_or(50) as i32 } else { num(&b["terminalLimit"]) as i32 };
    let flags = if b["featureFlags"].is_object() { b["featureFlags"].clone() } else { t["feature_flags"].clone() };

    let updated: Value = sqlx::query_scalar(
        "WITH up AS (
           UPDATE tenants
           SET status=$1, suspend_reason=$2, plan=$3, branch_limit=$4, terminal_limit=$5, feature_flags=$6,
               deleted_at=CASE WHEN $1 = 'deleted' THEN COALESCE(deleted_at, now()) ELSE NULL END,
               updated_at=now()
           WHERE id=$7
           RETURNING *)
         SELECT to_jsonb(up) FROM up",
    )
    .bind(&status)
    .bind(&suspend_reason)
    .bind(&plan)
    .bind(branch_limit)
    .bind(terminal_limit)
    .bind(&flags)
    .bind(tid)
    .fetch_one(&mut *tx)
    .await?;

    // Make the change take effect now, not after the 60 s permission cache expires.
    st.perm_cache.invalidate_prefix(&format!("{tid}:"));

    let details = format!("status={status} plan={plan}");
    db::write_audit(
        &mut tx,
        Audit {
            tenant: tid,
            branch: None,
            actor_id: Some(auth.user_id.as_str()),
            actor_role: Some("Super Admin"),
            approver: None,
            request_id: &rid,
            action: "TENANT_UPDATED",
            details: &details,
            ip: &ip,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "tenant": updated })))
}

// ---------------------------------------------------------------------------
// Impersonation (15 minutes, requires a reason)
// ---------------------------------------------------------------------------

async fn impersonate(
    State(st): State<AppState>,
    SuperAuth(auth): SuperAuth,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let b = parse_body(&body);
    let tenant_raw = str_of(&b["tenantId"]).unwrap_or_default();
    if tenant_raw.is_empty() {
        return Err(ApiError::new(400, "tenantId is required."));
    }
    let reason = str_of(&b["reason"]).unwrap_or_default().trim().to_string();
    if reason.chars().count() < 5 {
        return Err(ApiError::coded(400, "A mandatory impersonation reason (5+ chars) is required.", "REASON_REQUIRED"));
    }
    let tid = parse_uuid(&tenant_raw)?;
    let ticket = text_opt(&b["ticketId"]).map(|t| t.trim().to_string());
    let ip = client_ip(&headers, peer);
    let rid = crate::error::request_id_now();

    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    let tenant: Option<Value> = sqlx::query_scalar("SELECT to_jsonb(t) FROM tenants t WHERE id=$1 AND status != 'deleted'")
        .bind(tid)
        .fetch_optional(&mut *tx)
        .await?;
    let tenant = tenant.ok_or_else(|| ApiError::new(404, "Tenant not found."))?;

    let owner: Option<(Uuid, String, String, Uuid, String)> = sqlx::query_as(
        "SELECT u.id, u.username, u.full_name, r.id, r.name
         FROM users u JOIN roles r ON r.id = u.role_id
         WHERE u.tenant_id=$1 AND r.name='Tenant Owner' AND u.status='Active'
         ORDER BY u.created_at ASC LIMIT 1",
    )
    .bind(tid)
    .fetch_optional(&mut *tx)
    .await?;
    let (owner_id, owner_username, owner_full, owner_role_id, owner_role) =
        owner.ok_or_else(|| ApiError::new(404, "No active Tenant Owner found to impersonate."))?;

    let active_branch: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM branches WHERE tenant_id=$1 ORDER BY created_at ASC LIMIT 1",
    )
    .bind(tid)
    .fetch_optional(&mut *tx)
    .await?;

    let mut claims = auth::user_claims(owner_id, tid, active_branch, Some(owner_role_id), &owner_role, None, "tenant");
    claims.impersonated_by = Some(auth.user_id.clone());
    claims.impersonation_reason = Some(reason.clone());
    let token = auth::sign_claims(&st.cfg, claims, 900)?;

    let details = format!("reason={reason}{}", ticket.map(|t| format!(" ticket={t}")).unwrap_or_default());
    sqlx::query(
        "INSERT INTO audit_logs (tenant_id, branch_id, actor_id, actor_role, impersonated_by, request_id, action, details, ip_address)
         VALUES ($1,$2,$3,'Tenant Owner',$4,$5,'SUPER_ADMIN_IMPERSONATE',$6,$7)",
    )
    .bind(tid)
    .bind(active_branch)
    .bind(owner_id.to_string())
    .bind(&auth.user_id)
    .bind(&rid)
    .bind(&details)
    .bind(&ip)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(Json(json!({
        "ok": true,
        "accessToken": token,
        "expiresInSeconds": 900,
        "impersonatedUser": { "id": owner_id, "username": owner_username, "full_name": owner_full, "role_id": owner_role_id, "role_name": owner_role },
        "tenant": tenant,
    })))
}

// ---------------------------------------------------------------------------
// Terminals and audit
// ---------------------------------------------------------------------------

async fn revoke_terminal(
    State(st): State<AppState>,
    SuperAuth(auth): SuperAuth,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((tenant_id, terminal_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let tid = parse_uuid(&tenant_id)?;
    let ip = client_ip(&headers, peer);
    let rid = crate::error::request_id_now();

    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    let terminal: Option<Value> = sqlx::query_scalar(
        "WITH up AS (UPDATE registers SET active=false, revoked_at=now()
                     WHERE tenant_id=$1 AND terminal_id=$2 RETURNING *)
         SELECT to_jsonb(up) FROM up",
    )
    .bind(tid)
    .bind(&terminal_id)
    .fetch_optional(&mut *tx)
    .await?;
    let terminal = terminal.ok_or_else(|| ApiError::new(404, "Terminal not found."))?;
    let branch = uuid_of(&terminal["branch_id"]);
    db::write_audit(
        &mut tx,
        Audit {
            tenant: tid,
            branch,
            actor_id: Some(auth.user_id.as_str()),
            actor_role: Some("Super Admin"),
            approver: None,
            request_id: &rid,
            action: "TERMINAL_REVOKED",
            details: &terminal_id,
            ip: &ip,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "terminal": terminal })))
}

async fn audit_logs(State(st): State<AppState>, SuperAuth(_auth): SuperAuth) -> Result<Json<Value>, ApiError> {
    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    let entries: Vec<Value> = sqlx::query_scalar("SELECT to_jsonb(a) FROM audit_logs a ORDER BY created_at DESC LIMIT 200")
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "entries": entries })))
}
