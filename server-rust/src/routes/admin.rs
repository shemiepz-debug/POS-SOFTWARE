//! Legacy Super Admin API under /api/admin, mirroring routes/admin.js.
//! Manages cloud shops (brands), their staff, branches, suspension and the audit log.

use axum::{
    async_trait,
    body::Bytes,
    extract::{FromRequestParts, Path, State},
    http::{header, request::Parts, StatusCode},
    response::Response,
    routing::{delete, get, patch, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use serde_json::{json, Value};

use crate::{
    auth::{self, hash_pin, validate_credential, verify_access},
    routes::legacy::legacy_err,
    state::AppState,
    util::{iso, num, parse_body, rand_hex, str_of, text_opt, text_or, truthy},
};

type L<T> = Result<T, Response>;

const ALLOWED_ROLES: &[&str] = &["Admin", "Manager", "Purchase Manager", "Cashier"];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/admin/login", post(login))
        .route("/api/admin/credentials", post(credentials))
        .route("/api/admin/shops", get(list_shops).post(create_brand))
        .route("/api/admin/shops/:id", delete(delete_shop).patch(rename_shop))
        .route("/api/admin/shops/:id/bootstrap", get(bootstrap))
        .route("/api/admin/shops/:id/branches", post(add_branch))
        .route("/api/admin/shops/:id/suspend", post(suspend))
        .route("/api/admin/shops/:id/force-update", post(force_update))
        .route("/api/admin/shops/:id/staff", get(list_staff).post(add_staff))
        .route("/api/admin/shops/:id/staff/:emp_id", patch(patch_staff).delete(delete_staff))
        .route("/api/admin/audit-log", get(audit_log))
}

// ---------------------------------------------------------------------------
// Auth: requireAdmin — a token with role "super_admin"
// ---------------------------------------------------------------------------

pub struct AdminAuth {
    pub email: String,
}

#[async_trait]
impl FromRequestParts<AppState> for AdminAuth {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Response> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|h| h.strip_prefix("Bearer "))
            .map(str::to_string)
            .ok_or_else(|| legacy_err(401, json!({ "error": "Missing token." })))?;
        let claims = verify_access(&st.cfg, &token)
            .ok_or_else(|| legacy_err(401, json!({ "error": "Invalid or expired token." })))?;
        if claims.role != "super_admin" {
            return Err(legacy_err(403, json!({ "error": "Not a super admin token." })));
        }
        Ok(AdminAuth { email: claims.sub })
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn le(e: sqlx::Error) -> Response {
    eprintln!("admin db error: {e}");
    legacy_err(500, json!({ "error": "Database error." }))
}

fn not_found(msg: &str) -> Response {
    legacy_err(404, json!({ "error": msg }))
}

fn bad(msg: impl Into<String>) -> Response {
    legacy_err(400, json!({ "error": msg.into() }))
}

/// Legacy PIN rule: exactly six digits, or a pattern.
fn validate_shop_cred(val: &str, auth_type: &str) -> Result<(String, &'static str), String> {
    let s = val.trim().to_string();
    if auth_type == "pattern" || s.starts_with("pat:") {
        return validate_credential(&s, "pattern");
    }
    if s.len() == 6 && s.bytes().all(|b| b.is_ascii_digit()) {
        Ok((s, "pin"))
    } else {
        Err("PIN must be exactly 6 digits (numbers only, e.g. 123456).".into())
    }
}

fn valid_username(s: &str) -> bool {
    s.len() >= 3 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

fn data_of(v: &Value) -> Value {
    if v.is_object() { v.clone() } else { json!({}) }
}

fn arr_of(data: &Value, key: &str) -> Vec<Value> {
    data[key].as_array().cloned().unwrap_or_default()
}

fn str_field(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or("").to_string()
}

/// Removes the password hash fields before an employee is sent to the browser.
fn strip_secrets(emp: &Value) -> Value {
    let mut e = emp.clone();
    if let Some(o) = e.as_object_mut() {
        o.remove("passHash");
        o.remove("salt");
        o.remove("iter");
    }
    e
}

/// Employee password fields in the legacy format: passHash, salt, iter.
fn staff_secret_fields(secret: &str) -> Value {
    let h = hash_pin(secret);
    json!({ "passHash": h.hash, "salt": h.salt, "iter": h.iter })
}

/// The `POS-<base64 json>` code a POS terminal uses to join a shop.
fn sync_code(id: &str, key: &str) -> String {
    let json = serde_json::to_string(&json!({ "id": id, "key": key })).unwrap_or_default();
    format!("POS-{}", STANDARD.encode(json))
}

fn base36(mut n: u64) -> String {
    const DIG: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if n == 0 {
        return "0".into();
    }
    let mut out = Vec::new();
    while n > 0 {
        out.push(DIG[(n % 36) as usize]);
        n /= 36;
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_default()
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

#[derive(sqlx::FromRow)]
struct ShopRow {
    id: String,
    name: String,
    api_key: String,
    data: Value,
    version: i64,
    suspended: bool,
    suspend_reason: Option<String>,
    force_update: bool,
}

async fn get_shop(st: &AppState, id: &str) -> L<Option<ShopRow>> {
    sqlx::query_as::<_, ShopRow>(
        "SELECT id, name, api_key, data, version, suspended, suspend_reason, force_update FROM shops WHERE id=$1",
    )
    .bind(id)
    .fetch_optional(&st.pool)
    .await
    .map_err(le)
}

async fn require_shop(st: &AppState, id: &str) -> L<ShopRow> {
    get_shop(st, id).await?.ok_or_else(|| not_found("Shop not found."))
}

/// Saves a shop's data blob and bumps its version. Returns the new version.
async fn save_data(st: &AppState, id: &str, data: &Value) -> L<i64> {
    sqlx::query_scalar(
        "UPDATE shops SET data=$1, version=version+1, updated_at=now(), last_synced_at=now()
         WHERE id=$2 RETURNING version",
    )
    .bind(data)
    .bind(id)
    .fetch_one(&st.pool)
    .await
    .map_err(le)
}

/// Pushes the shop's state to any POS terminal connected to it.
fn broadcast_state(st: &AppState, id: &str, version: i64, suspended: bool, reason: &str, force: bool) {
    st.realtime.broadcast(
        &format!("shop:{id}"),
        "update",
        &json!({
            "version": version,
            "updatedBy": "super_admin",
            "suspended": suspended,
            "suspendReason": reason,
            "forceUpdate": force,
        }),
    );
}

async fn admin_audit(st: &AppState, actor: &str, action: &str, shop: Option<&str>, details: &str) -> L<()> {
    sqlx::query("INSERT INTO admin_audit_log (admin_email, action, shop_id, details) VALUES ($1,$2,$3,$4)")
        .bind(actor)
        .bind(action)
        .bind(shop)
        .bind(if details.is_empty() { None } else { Some(details) })
        .execute(&st.pool)
        .await
        .map_err(le)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Login and credentials
// ---------------------------------------------------------------------------

async fn login(State(st): State<AppState>, body: Bytes) -> L<Json<Value>> {
    let b = parse_body(&body);
    let ident = text_opt(&b["username"])
        .or_else(|| text_opt(&b["email"]))
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let password = text_or(&b["password"], "");
    if ident.is_empty() || password.is_empty() {
        return Err(bad("Username/email and password required."));
    }
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT email, password_hash FROM super_admins WHERE LOWER(email)=$1")
            .bind(&ident)
            .fetch_optional(&st.pool)
            .await
            .map_err(le)?;
    let email = match row {
        Some((email, hash)) if bcrypt::verify(&password, &hash).unwrap_or(false) => email,
        _ => return Err(legacy_err(401, json!({ "error": "Incorrect username or password." }))),
    };
    let token = auth::sign_claims(&st.cfg, auth::bare_claims(&email, "super_admin", ""), 12 * 3600)
        .map_err(|e| legacy_err(500, json!({ "error": e.message })))?;
    Ok(Json(json!({ "token": token, "username": email })))
}

fn valid_admin_login(s: &str) -> bool {
    (3..=100).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._@+-".contains(&b))
}

async fn credentials(State(st): State<AppState>, admin: AdminAuth, body: Bytes) -> L<Json<Value>> {
    let b = parse_body(&body);
    let current = text_or(&b["currentPassword"], "");
    let new_user = text_opt(&b["newUsername"])
        .or_else(|| text_opt(&b["newEmail"]))
        .unwrap_or_else(|| admin.email.clone())
        .trim()
        .to_lowercase();
    let new_password = text_or(&b["newPassword"], "");

    if current.is_empty() {
        return Err(bad("Current password is required."));
    }
    if !valid_admin_login(&new_user) {
        return Err(bad("New username/email must be at least 3 valid characters."));
    }
    if !new_password.is_empty() && new_password.len() < 8 {
        return Err(bad("New password must be at least 8 characters."));
    }

    let cur: Option<(i32, String, String)> =
        sqlx::query_as("SELECT id, email, password_hash FROM super_admins WHERE LOWER(email)=$1")
            .bind(admin.email.to_lowercase())
            .fetch_optional(&st.pool)
            .await
            .map_err(le)?;
    let (cur_id, cur_email, cur_hash) = match cur {
        Some(c) if bcrypt::verify(&current, &c.2).unwrap_or(false) => c,
        _ => return Err(legacy_err(401, json!({ "error": "Current password is incorrect." }))),
    };

    if new_user != cur_email.to_lowercase() {
        let dup: Option<i32> = sqlx::query_scalar("SELECT id FROM super_admins WHERE LOWER(email)=$1 AND id != $2")
            .bind(&new_user)
            .bind(cur_id)
            .fetch_optional(&st.pool)
            .await
            .map_err(le)?;
        if dup.is_some() {
            return Err(legacy_err(409, json!({ "error": "That username/email is already in use." })));
        }
    }

    let next_hash = if new_password.is_empty() {
        cur_hash
    } else {
        bcrypt::hash(&new_password, 12).map_err(|e| legacy_err(500, json!({ "error": e.to_string() })))?
    };
    sqlx::query("UPDATE super_admins SET email=$1, password_hash=$2, credentials_customized=true WHERE id=$3")
        .bind(&new_user)
        .bind(&next_hash)
        .bind(cur_id)
        .execute(&st.pool)
        .await
        .map_err(le)?;

    let details = format!(
        "Super Admin updated ({cur_email} -> {new_user}{})",
        if new_password.is_empty() { "" } else { ", password changed" }
    );
    admin_audit(&st, &new_user, "CREDENTIALS_RESET", None, &details).await?;
    let token = auth::sign_claims(&st.cfg, auth::bare_claims(&new_user, "super_admin", ""), 12 * 3600)
        .map_err(|e| legacy_err(500, json!({ "error": e.message })))?;
    Ok(Json(json!({ "ok": true, "username": new_user, "token": token })))
}

// ---------------------------------------------------------------------------
// Shops
// ---------------------------------------------------------------------------

async fn list_shops(State(st): State<AppState>, _admin: AdminAuth) -> L<Json<Value>> {
    let shops: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(s) FROM (
           SELECT id, name, suspended, suspend_reason, force_update, created_at, updated_at, last_synced_at,
                  jsonb_array_length(COALESCE(data->'sales','[]'::jsonb)) AS sales_count,
                  jsonb_array_length(COALESCE(data->'products','[]'::jsonb)) AS product_count,
                  jsonb_array_length(COALESCE(data->'employees','[]'::jsonb)) AS staff_count
           FROM shops ORDER BY created_at DESC) s",
    )
    .fetch_all(&st.pool)
    .await
    .map_err(le)?;
    Ok(Json(json!({ "shops": shops })))
}

async fn create_brand(
    State(st): State<AppState>,
    admin: AdminAuth,
    body: Bytes,
) -> L<(StatusCode, Json<Value>)> {
    let b = parse_body(&body);
    let shop_name = text_or(&b["name"], "").trim().to_string();
    let owner_name = text_or(&b["ownerName"], "").trim().to_string();
    let owner_user = text_or(&b["ownerUsername"], "").trim().to_lowercase();

    if shop_name.is_empty() {
        return Err(bad("Brand / Shop name is required."));
    }
    if owner_name.is_empty() {
        return Err(bad("Owner full name is required."));
    }
    if !valid_username(&owner_user) {
        return Err(bad("Owner username needs 3+ letters, numbers, dot, dash, or underscore."));
    }
    let (secret, cred_type) = validate_shop_cred(
        &str_of(&b["ownerPin"]).unwrap_or_default(),
        &text_or(&b["ownerAuthType"], "pin"),
    )
    .map_err(bad)?;

    let id = format!("shop_{}", rand_hex(9));
    let api_key = rand_hex(24);
    let now = iso(&Utc::now());
    let phone = text_or(&b["phone"], "").trim().to_string();
    let address = text_or(&b["address"], "").trim().to_string();
    let name_ar = text_or(&b["nameAr"], &shop_name).trim().to_string();
    let first_branch = text_or(&b["branchName"], &shop_name).trim().to_string();

    let mut owner_emp = json!({
        "id": format!("emp-{}", now_ms()),
        "name": owner_name,
        "username": owner_user,
        "email": format!("{owner_user}@postracker.kw"),
        "phone": phone,
        "role": "Admin",
        "status": "Active",
        "authType": cred_type,
        "hourlyRate": 0,
        "branchId": "br-1",
        "shifts": 0,
        "hours": 0,
        "tips": 0,
        "pwDefault": false,
    });
    let secret_fields = staff_secret_fields(&secret);
    if let (Some(o), Some(s)) = (owner_emp.as_object_mut(), secret_fields.as_object()) {
        for (k, v) in s {
            o.insert(k.clone(), v.clone());
        }
    }

    let data = json!({
        "settings": {
            "storeName": shop_name,
            "storeNameAr": name_ar,
            "storeAddress": address,
            "storePhone": phone,
            "currency": "KWD",
            "currencySymbol": "د.ك",
            "taxRate": 0,
            "receiptFooter": "Thank you for shopping with us! | شكراً لتسوقكم معنا",
            "logoBase64": "",
            "activeBranchId": "br-1",
            "serverSync": {
                "enabled": true,
                "endpointUrl": st.cfg.public_server_url,
                "apiKey": api_key,
                "shopServerId": id,
                "lastSyncVersion": 1,
                "lastSyncedAt": now,
            },
            "dashboardConfig": {
                "defaultPeriod": "monthly",
                "showKpis": true,
                "showTrendChart": true,
                "showTopInvoices": true,
                "showTopProducts": true,
                "showTopSalespersons": true,
            },
        },
        "features": {
            "tablesDineIn": false,
            "foodDrinksSplit": true,
            "sidesModifiers": true,
            "holdRecallAndReturn": true,
            "allowSalesEditDelete": true,
            "allowPurchasesEditDelete": true,
            "catalogDisplay": true,
            "customerDisplay": true,
            "expiryAndStockCounts": true,
            "productVariants": true,
            "labourPayout": true,
            "cashBookAndCredit": true,
        },
        "branches": [{ "id": "br-1", "name": first_branch, "city": "", "phone": phone, "active": true }],
        "employees": [owner_emp],
        "categories": [
            { "id": "cat-food", "name": "Food", "nameAr": "أطعمة", "color": "#9E2A2B", "discount": 0 },
            { "id": "cat-drinks", "name": "Drinks", "nameAr": "مشروبات", "color": "#4A181D", "discount": 0 },
        ],
        "products": [],
        "customers": [{ "id": "cust-walkin", "name": "Walk-in Customer", "phone": "", "email": "", "category": "General", "balance": 0 }],
        "suppliers": [],
        "sales": [],
        "purchases": [],
        "heldBills": [],
        "tables": [],
        "auth": { "enabled": true, "autoLockMinutes": 10 },
        "shift": { "isOpen": true, "openedBy": owner_name, "openedAt": now, "openingCash": 0, "closedHistory": [] },
        "auditLogs": [{
            "id": format!("aud-{}", now_ms()),
            "timestamp": now,
            "user": admin.email,
            "role": "Super Admin",
            "action": "BRAND_CREATED",
            "details": format!("{shop_name} (Owner: {owner_user})"),
        }],
    });

    sqlx::query("INSERT INTO shops (id, name, api_key, data, version, last_synced_at) VALUES ($1,$2,$3,$4,1,now())")
        .bind(&id)
        .bind(&shop_name)
        .bind(&api_key)
        .bind(&data)
        .execute(&st.pool)
        .await
        .map_err(le)?;
    admin_audit(
        &st,
        &admin.email,
        "BRAND_CREATED",
        Some(&id),
        &format!("{shop_name} (Owner: {owner_user}, {cred_type})"),
    )
    .await?;

    let code = sync_code(&id, &api_key);
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "shop": {
                "id": id, "name": shop_name, "version": 1, "staff_count": 1, "product_count": 0,
                "sales_count": 0, "suspended": false, "force_update": false,
            },
            "apiKey": api_key,
            "syncCode": code,
        })),
    ))
}

async fn bootstrap(State(st): State<AppState>, _admin: AdminAuth, Path(id): Path<String>) -> L<Json<Value>> {
    let shop = require_shop(&st, &id).await?;
    Ok(Json(json!({
        "ok": true,
        "id": shop.id,
        "name": shop.name,
        "apiKey": shop.api_key,
        "syncCode": sync_code(&shop.id, &shop.api_key),
        "version": shop.version,
        "data": if shop.data.is_object() { shop.data.clone() } else { json!({}) },
        "suspended": shop.suspended,
        "suspendReason": shop.suspend_reason.unwrap_or_default(),
        "forceUpdate": shop.force_update,
    })))
}

async fn add_branch(
    State(st): State<AppState>,
    admin: AdminAuth,
    Path(id): Path<String>,
    body: Bytes,
) -> L<Json<Value>> {
    let b = parse_body(&body);
    let name = text_or(&b["name"], "").trim().to_string();
    if name.is_empty() {
        return Err(bad("Branch name is required."));
    }
    let shop = require_shop(&st, &id).await?;
    let mut data = data_of(&shop.data);
    let mut branches = arr_of(&data, "branches");
    let branch = json!({
        "id": format!("br-{}", base36(now_ms() as u64)),
        "name": name,
        "city": text_or(&b["city"], "").trim(),
        "phone": text_or(&b["phone"], "").trim(),
        "active": true,
    });
    branches.push(branch.clone());
    data["branches"] = Value::Array(branches.clone());
    let version = save_data(&st, &id, &data).await?;
    admin_audit(&st, &admin.email, "BRANCH_ADDED", Some(&id), &name).await?;
    st.realtime.broadcast(
        &format!("shop:{id}"),
        "update",
        &json!({ "version": version, "updatedBy": "super_admin" }),
    );
    Ok(Json(json!({ "ok": true, "branch": branch, "branches": branches, "version": version })))
}

async fn suspend(
    State(st): State<AppState>,
    admin: AdminAuth,
    Path(id): Path<String>,
    body: Bytes,
) -> L<Json<Value>> {
    let b = parse_body(&body);
    let suspended = truthy(&b["suspended"]);
    let reason = text_opt(&b["reason"]);
    let row: Option<Value> = sqlx::query_scalar(
        "WITH up AS (UPDATE shops SET suspended=$1, suspend_reason=$2 WHERE id=$3
                     RETURNING id, name, suspended, suspend_reason, force_update, version)
         SELECT to_jsonb(up) FROM up",
    )
    .bind(suspended)
    .bind(&reason)
    .bind(&id)
    .fetch_optional(&st.pool)
    .await
    .map_err(le)?;
    let shop = row.ok_or_else(|| not_found("Shop not found."))?;
    admin_audit(
        &st,
        &admin.email,
        if suspended { "SUSPEND" } else { "UNSUSPEND" },
        Some(&id),
        reason.as_deref().unwrap_or(""),
    )
    .await?;
    broadcast_state(
        &st,
        &id,
        shop["version"].as_i64().unwrap_or(0),
        shop["suspended"].as_bool().unwrap_or(false),
        shop["suspend_reason"].as_str().unwrap_or(""),
        shop["force_update"].as_bool().unwrap_or(false),
    );
    Ok(Json(json!({ "ok": true, "shop": shop })))
}

async fn force_update(
    State(st): State<AppState>,
    admin: AdminAuth,
    Path(id): Path<String>,
    body: Bytes,
) -> L<Json<Value>> {
    let b = parse_body(&body);
    let on = truthy(&b["forceUpdate"]);
    let row: Option<Value> = sqlx::query_scalar(
        "WITH up AS (UPDATE shops SET force_update=$1 WHERE id=$2
                     RETURNING id, name, suspended, suspend_reason, force_update, version)
         SELECT to_jsonb(up) FROM up",
    )
    .bind(on)
    .bind(&id)
    .fetch_optional(&st.pool)
    .await
    .map_err(le)?;
    let shop = row.ok_or_else(|| not_found("Shop not found."))?;
    admin_audit(&st, &admin.email, if on { "FORCE_UPDATE_ON" } else { "FORCE_UPDATE_OFF" }, Some(&id), "").await?;
    broadcast_state(
        &st,
        &id,
        shop["version"].as_i64().unwrap_or(0),
        shop["suspended"].as_bool().unwrap_or(false),
        shop["suspend_reason"].as_str().unwrap_or(""),
        shop["force_update"].as_bool().unwrap_or(false),
    );
    Ok(Json(json!({ "ok": true, "shop": shop })))
}

async fn rename_shop(
    State(st): State<AppState>,
    admin: AdminAuth,
    Path(id): Path<String>,
    body: Bytes,
) -> L<Json<Value>> {
    let b = parse_body(&body);
    let name: String = text_or(&b["name"], "").trim().chars().take(200).collect();
    if name.is_empty() {
        return Err(bad("Shop name is required."));
    }
    let shop = require_shop(&st, &id).await?;
    let mut data = data_of(&shop.data);
    data["settings"]["storeName"] = json!(name);
    let version: i64 = sqlx::query_scalar(
        "UPDATE shops SET name=$1, data=$2, version=version+1, updated_at=now(), last_synced_at=now()
         WHERE id=$3 RETURNING version",
    )
    .bind(&name)
    .bind(&data)
    .bind(&id)
    .fetch_one(&st.pool)
    .await
    .map_err(le)?;
    admin_audit(&st, &admin.email, "SHOP_RENAMED", Some(&id), &format!("{} -> {name}", shop.name)).await?;
    broadcast_state(&st, &id, version, shop.suspended, shop.suspend_reason.as_deref().unwrap_or(""), shop.force_update);
    Ok(Json(json!({ "ok": true, "name": name, "version": version })))
}

async fn delete_shop(State(st): State<AppState>, admin: AdminAuth, Path(id): Path<String>) -> L<Json<Value>> {
    let row: Option<(String, String)> =
        sqlx::query_as("DELETE FROM shops WHERE id=$1 RETURNING id, name")
            .bind(&id)
            .fetch_optional(&st.pool)
            .await
            .map_err(le)?;
    let (_, name) = row.ok_or_else(|| not_found("Shop not found."))?;
    admin_audit(&st, &admin.email, "DELETE_SHOP", Some(&id), &name).await?;
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// Staff (stored inside the shop's data blob)
// ---------------------------------------------------------------------------

async fn list_staff(State(st): State<AppState>, _admin: AdminAuth, Path(id): Path<String>) -> L<Json<Value>> {
    let shop = require_shop(&st, &id).await?;
    let data = data_of(&shop.data);
    let staff: Vec<Value> = arr_of(&data, "employees").iter().map(strip_secrets).collect();
    Ok(Json(json!({
        "shopId": shop.id,
        "shopName": shop.name,
        "version": shop.version,
        "staff": staff,
        "branches": arr_of(&data, "branches"),
    })))
}

async fn add_staff(
    State(st): State<AppState>,
    admin: AdminAuth,
    Path(id): Path<String>,
    body: Bytes,
) -> L<Json<Value>> {
    let b = parse_body(&body);
    let name = text_or(&b["name"], "").trim().to_string();
    let user = text_or(&b["username"], "").trim().to_lowercase();
    let role = text_opt(&b["role"])
        .filter(|r| ALLOWED_ROLES.contains(&r.as_str()))
        .unwrap_or_else(|| "Cashier".into());

    if name.is_empty() {
        return Err(bad("Staff full name is required."));
    }
    if !valid_username(&user) {
        return Err(bad("Username needs 3+ letters, numbers, dot, dash, or underscore."));
    }
    let secret = if b["pin"].is_null() {
        str_of(&b["password"]).unwrap_or_default()
    } else {
        str_of(&b["pin"]).unwrap_or_default()
    };
    let (value, at) = validate_shop_cred(&secret, &text_or(&b["authType"], "")).map_err(bad)?;

    let shop = require_shop(&st, &id).await?;
    let mut data = data_of(&shop.data);
    let mut employees = arr_of(&data, "employees");
    if employees.iter().any(|e| str_field(e, "username").to_lowercase() == user) {
        return Err(legacy_err(409, json!({ "error": "That username is already taken in this shop." })));
    }
    let branches = arr_of(&data, "branches");
    let default_branch = branches
        .first()
        .and_then(|br| br["id"].as_str().map(str::to_string))
        .unwrap_or_else(|| "br-1".into());

    let mut emp = json!({
        "id": format!("emp-{}", now_ms()),
        "name": name,
        "username": user,
        "email": text_or(&b["email"], &format!("{user}@postracker.kw")).trim(),
        "phone": text_or(&b["phone"], "").trim(),
        "role": role,
        "status": "Active",
        "authType": at,
        "hourlyRate": num(&b["hourlyRate"]),
        "branchId": text_opt(&b["branchId"]).unwrap_or(default_branch),
        "shifts": 0,
        "hours": 0,
        "tips": 0,
        "pwDefault": false,
    });
    let secret_fields = staff_secret_fields(&value);
    if let (Some(o), Some(s)) = (emp.as_object_mut(), secret_fields.as_object()) {
        for (k, v) in s {
            o.insert(k.clone(), v.clone());
        }
    }

    employees.push(emp.clone());
    data["employees"] = Value::Array(employees);
    let version = save_data(&st, &id, &data).await?;
    admin_audit(&st, &admin.email, "STAFF_ADDED", Some(&id), &format!("{user} ({role}, {at})")).await?;
    broadcast_state(&st, &id, version, shop.suspended, shop.suspend_reason.as_deref().unwrap_or(""), shop.force_update);
    Ok(Json(json!({ "ok": true, "staff": strip_secrets(&emp), "version": version })))
}

async fn patch_staff(
    State(st): State<AppState>,
    admin: AdminAuth,
    Path((id, emp_id)): Path<(String, String)>,
    body: Bytes,
) -> L<Json<Value>> {
    let b = parse_body(&body);
    let shop = require_shop(&st, &id).await?;
    let mut data = data_of(&shop.data);
    let mut employees = arr_of(&data, "employees");
    let idx = employees
        .iter()
        .position(|e| e["id"].as_str() == Some(emp_id.as_str()))
        .ok_or_else(|| not_found("Staff member not found."))?;
    let mut cur = employees[idx].clone();

    let active_admins = employees
        .iter()
        .filter(|e| e["role"] == "Admin" && e["status"] != "Disabled")
        .count();
    let cur_role = str_field(&cur, "role");
    let cur_status = {
        let s = str_field(&cur, "status");
        if s.is_empty() { "Active".to_string() } else { s }
    };

    let next_role = text_opt(&b["role"])
        .filter(|r| ALLOWED_ROLES.contains(&r.as_str()))
        .unwrap_or_else(|| cur_role.clone());
    let body_status = str_of(&b["status"]).unwrap_or_default();
    let next_status = if body_status == "Disabled" {
        "Disabled".to_string()
    } else if body_status == "Active" {
        "Active".to_string()
    } else {
        cur_status.clone()
    };
    if cur_role == "Admin"
        && cur_status != "Disabled"
        && (next_role != "Admin" || next_status == "Disabled")
        && active_admins <= 1
    {
        return Err(bad("At least one active Admin is required for this shop."));
    }

    if !b["name"].is_null() {
        let nm = str_of(&b["name"]).unwrap_or_default().trim().to_string();
        if nm.is_empty() {
            return Err(bad("Name cannot be empty."));
        }
        cur["name"] = json!(nm);
    }
    if !b["username"].is_null() {
        let un = str_of(&b["username"]).unwrap_or_default().trim().to_lowercase();
        if !valid_username(&un) {
            return Err(bad("Username needs 3+ letters, numbers, dot, dash, or underscore."));
        }
        let taken = employees
            .iter()
            .enumerate()
            .any(|(i, e)| i != idx && str_field(e, "username").to_lowercase() == un);
        if taken {
            return Err(legacy_err(409, json!({ "error": "That username is already taken in this shop." })));
        }
        cur["username"] = json!(un);
    }
    if !b["phone"].is_null() {
        cur["phone"] = json!(str_of(&b["phone"]).unwrap_or_default().trim());
    }
    if !b["hourlyRate"].is_null() {
        cur["hourlyRate"] = json!(num(&b["hourlyRate"]));
    }
    if !b["branchId"].is_null() {
        cur["branchId"] = json!(str_of(&b["branchId"]).unwrap_or_default());
    }
    cur["role"] = json!(next_role);
    cur["status"] = json!(next_status);

    let mut detail = format!("{} ({}, {})", str_field(&cur, "username"), next_role, next_status);
    let new_secret = if b["pin"].is_null() {
        str_of(&b["password"])
    } else {
        str_of(&b["pin"])
    }
    .filter(|s| !s.is_empty());
    if let Some(secret) = new_secret {
        let (value, at) = validate_shop_cred(&secret, &text_or(&b["authType"], "")).map_err(bad)?;
        let fields = staff_secret_fields(&value);
        if let (Some(o), Some(s)) = (cur.as_object_mut(), fields.as_object()) {
            for (k, v) in s {
                o.insert(k.clone(), v.clone());
            }
        }
        cur["authType"] = json!(at);
        cur["pwDefault"] = json!(false);
        detail.push_str(&format!(" + {at} reset"));
    }

    employees[idx] = cur.clone();
    data["employees"] = Value::Array(employees);
    let version = save_data(&st, &id, &data).await?;
    admin_audit(&st, &admin.email, "STAFF_UPDATED", Some(&id), &detail).await?;
    broadcast_state(&st, &id, version, shop.suspended, shop.suspend_reason.as_deref().unwrap_or(""), shop.force_update);
    Ok(Json(json!({ "ok": true, "staff": strip_secrets(&cur), "version": version })))
}

async fn delete_staff(
    State(st): State<AppState>,
    admin: AdminAuth,
    Path((id, emp_id)): Path<(String, String)>,
) -> L<Json<Value>> {
    let shop = require_shop(&st, &id).await?;
    let mut data = data_of(&shop.data);
    let employees = arr_of(&data, "employees");
    let target = employees
        .iter()
        .find(|e| e["id"].as_str() == Some(emp_id.as_str()))
        .cloned()
        .ok_or_else(|| not_found("Staff member not found."))?;
    let active_admins = employees
        .iter()
        .filter(|e| e["role"] == "Admin" && e["status"] != "Disabled")
        .count();
    if target["role"] == "Admin" && target["status"] != "Disabled" && active_admins <= 1 {
        return Err(bad("At least one active Admin is required for this shop."));
    }
    let kept: Vec<Value> = employees
        .into_iter()
        .filter(|e| e["id"].as_str() != Some(emp_id.as_str()))
        .collect();
    data["employees"] = Value::Array(kept);
    let version = save_data(&st, &id, &data).await?;
    let who = {
        let u = str_field(&target, "username");
        if u.is_empty() { str_field(&target, "name") } else { u }
    };
    admin_audit(&st, &admin.email, "STAFF_DELETED", Some(&id), &who).await?;
    broadcast_state(&st, &id, version, shop.suspended, shop.suspend_reason.as_deref().unwrap_or(""), shop.force_update);
    Ok(Json(json!({ "ok": true, "version": version })))
}

async fn audit_log(State(st): State<AppState>, _admin: AdminAuth) -> L<Json<Value>> {
    let entries: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(a) FROM admin_audit_log a ORDER BY created_at DESC LIMIT 200",
    )
    .fetch_all(&st.pool)
    .await
    .map_err(le)?;
    Ok(Json(json!({ "entries": entries })))
}
