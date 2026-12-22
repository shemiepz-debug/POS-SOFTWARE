//! /api/v2/* tenant administration — mirrors routes/v2/tenant-admin.js.
//! Branches, terminals, staff, catalogue, branch overrides, orders and reports.

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post, put},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    auth::{self, hash_pin, validate_credential},
    db::{self, RlsCtx},
    error::{conflict_or, ApiError},
    extract::Auth,
    state::AppState,
    util::{num, opt_uuid, parse_body, parse_uuid, rand_hex, str_of, text_opt, text_or, uuid_of},
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v2/branches", get(list_branches).post(create_branch))
        .route("/api/v2/terminals", post(create_terminal))
        .route("/api/v2/staff", get(list_staff).post(create_staff))
        .route("/api/v2/products", get(list_products).post(create_product))
        .route("/api/v2/branches/:branch_id/products/:product_id/override", put(set_override))
        .route("/api/v2/orders", get(list_orders))
        .route("/api/v2/orders/:order_id", get(get_order))
        .route("/api/v2/reports/summary", get(summary))
}

#[derive(Deserialize)]
struct BranchQuery {
    #[serde(rename = "branchId")]
    branch_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Branches
// ---------------------------------------------------------------------------

async fn list_branches(State(st): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    let mut tx = db::begin_rls(&st, &auth.rls(Some(None))).await?;
    let branches: Vec<Value> = if auth.is_tenant_wide() {
        sqlx::query_scalar("SELECT to_jsonb(b) FROM branches b ORDER BY created_at ASC")
            .fetch_all(&mut *tx)
            .await?
    } else {
        sqlx::query_scalar(
            "SELECT to_jsonb(b) FROM branches b WHERE id = ANY($1::uuid[]) ORDER BY created_at ASC",
        )
        .bind(auth.assigned_branch_ids.clone())
        .fetch_all(&mut *tx)
        .await?
    };
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "branches": branches })))
}

async fn create_branch(
    State(st): State<AppState>,
    auth: Auth,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require("branches:manage:tenant")?;
    let b = parse_body(&body);
    let code = str_of(&b["code"]).unwrap_or_default().trim().to_string();
    let name = str_of(&b["name"]).unwrap_or_default().trim().to_string();
    if code.is_empty() || name.is_empty() {
        return Err(ApiError::new(400, "Branch code and name are required."));
    }
    let tenant = auth.tenant_id.ok_or_else(|| ApiError::new(403, "Tenant context required."))?;

    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    let (limit, current): (i32, i32) = sqlx::query_as(
        "SELECT t.branch_limit, (SELECT count(*)::int FROM branches b WHERE b.tenant_id=t.id) AS cur
         FROM tenants t WHERE t.id=$1",
    )
    .bind(tenant)
    .fetch_optional(&mut *tx)
    .await?
    .unwrap_or((i32::MAX, 0));
    if current >= limit {
        return Err(ApiError::new(403, format!("Branch limit ({limit}) reached for this tenant plan.")));
    }

    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO branches (tenant_id, code, name, city, phone, address, active)
         VALUES ($1,$2,$3,$4,$5,$6,true) RETURNING id",
    )
    .bind(tenant)
    .bind(&code)
    .bind(&name)
    .bind(text_or(&b["city"], ""))
    .bind(text_or(&b["phone"], ""))
    .bind(text_or(&b["address"], ""))
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| conflict_or(e, "Branch code already exists."))?;

    sqlx::query(
        "INSERT INTO branch_settings (tenant_id, branch_id, currency) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
    )
    .bind(tenant)
    .bind(id)
    .bind("KWD")
    .execute(&mut *tx)
    .await?;

    let branch: Value = sqlx::query_scalar("SELECT to_jsonb(b) FROM branches b WHERE id=$1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({ "ok": true, "branch": branch }))))
}

// ---------------------------------------------------------------------------
// Terminals
// ---------------------------------------------------------------------------

async fn create_terminal(
    State(st): State<AppState>,
    auth: Auth,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require("terminals:manage:tenant")?;
    let b = parse_body(&body);
    let branch_id = uuid_of(&b["branchId"]);
    let name = str_of(&b["name"]).unwrap_or_default().trim().to_string();
    let (Some(branch_id), false) = (branch_id, name.is_empty()) else {
        return Err(ApiError::new(400, "branchId and terminal name are required."));
    };
    let tenant = auth.tenant_id.ok_or_else(|| ApiError::new(403, "Tenant context required."))?;
    let terminal_id = format!("term_{}", rand_hex(6));
    let api_key = rand_hex(24);

    let mut tx = db::begin_rls(&st, &RlsCtx::super_admin()).await?;
    let exists: Option<Uuid> = sqlx::query_scalar("SELECT id FROM branches WHERE id=$1 AND tenant_id=$2")
        .bind(branch_id)
        .bind(tenant)
        .fetch_optional(&mut *tx)
        .await?;
    if exists.is_none() {
        return Err(ApiError::new(404, "Branch not found in tenant."));
    }

    let (limit, current): (i32, i32) = sqlx::query_as(
        "SELECT t.terminal_limit,
                (SELECT count(*)::int FROM registers g WHERE g.tenant_id=t.id AND g.revoked_at IS NULL) AS cur
         FROM tenants t WHERE t.id=$1",
    )
    .bind(tenant)
    .fetch_optional(&mut *tx)
    .await?
    .unwrap_or((i32::MAX, 0));
    if current >= limit {
        return Err(ApiError::new(403, format!("Terminal limit ({limit}) reached.")));
    }

    let terminal: Value = sqlx::query_scalar(
        "WITH ins AS (
           INSERT INTO registers (tenant_id, branch_id, terminal_id, name, api_key_hash, active)
           VALUES ($1,$2,$3,$4,$5,true)
           RETURNING id, tenant_id, branch_id, terminal_id, name, active, created_at)
         SELECT to_jsonb(ins) FROM ins",
    )
    .bind(tenant)
    .bind(branch_id)
    .bind(&terminal_id)
    .bind(&name)
    .bind(auth::sha256_hex(&api_key))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({ "ok": true, "terminal": terminal, "terminalApiKey": api_key }))))
}

// ---------------------------------------------------------------------------
// Staff
// ---------------------------------------------------------------------------

async fn list_staff(State(st): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    auth.require("staff:manage:branch")?;
    let mut tx = db::begin_rls(&st, &auth.rls(Some(None))).await?;
    let staff: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(s) FROM (
           SELECT u.id, u.username, u.full_name, u.email, u.phone, u.auth_type, u.status, u.hourly_rate,
                  rl.name AS role,
                  COALESCE(array_agg(uba.branch_id) FILTER (WHERE uba.branch_id IS NOT NULL), '{}') AS branch_ids
           FROM users u
           LEFT JOIN roles rl ON rl.id = u.role_id
           LEFT JOIN user_branch_assignments uba ON uba.user_id = u.id
           GROUP BY u.id, rl.name
           ORDER BY u.created_at DESC) s",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "staff": staff })))
}

async fn create_staff(
    State(st): State<AppState>,
    auth: Auth,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require("staff:manage:branch")?;
    let b = parse_body(&body);
    let username = str_of(&b["username"]).unwrap_or_default().trim().to_lowercase();
    let full_name = str_of(&b["fullName"]).unwrap_or_default().trim().to_string();
    if username.is_empty() || full_name.is_empty() {
        return Err(ApiError::new(400, "username and fullName are required."));
    }
    let (secret, cred_type) = validate_credential(
        &str_of(&b["pin"]).unwrap_or_default(),
        &text_or(&b["authType"], "pin"),
    )
    .map_err(|m| ApiError::new(400, m))?;
    let tenant = auth.tenant_id.ok_or_else(|| ApiError::new(403, "Tenant context required."))?;

    // Requested branches (or the active one), each checked against the caller's scope.
    let mut assign: Vec<Uuid> = b["branchIds"]
        .as_array()
        .map(|a| a.iter().filter_map(uuid_of).collect())
        .unwrap_or_default();
    if assign.is_empty() {
        assign = auth.active_branch_id.into_iter().collect();
    }
    for bid in &assign {
        auth.assert_branch(Some(*bid))?;
    }

    let role_name = text_or(&b["role"], "Cashier");
    let hash = hash_pin(&secret);
    let mut tx = db::begin_rls(&st, &auth.rls(Some(None))).await?;
    let role: Option<(Uuid, String)> = sqlx::query_as("SELECT id, name FROM roles WHERE tenant_id=$1 AND name=$2")
        .bind(tenant)
        .bind(&role_name)
        .fetch_optional(&mut *tx)
        .await?;
    let Some((role_id, role_name)) = role else {
        return Err(ApiError::new(400, format!("Unknown role: {role_name}")));
    };

    let mut user: Value = sqlx::query_scalar(
        "WITH ins AS (
           INSERT INTO users (tenant_id, username, full_name, email, phone, pin_hash, pin_salt, pin_iter,
                              auth_type, role_id, status, hourly_rate)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'Active',$11::numeric)
           RETURNING id, username, full_name, email, phone, auth_type, status, hourly_rate)
         SELECT to_jsonb(ins) FROM ins",
    )
    .bind(tenant)
    .bind(&username)
    .bind(&full_name)
    .bind(text_opt(&b["email"]))
    .bind(text_opt(&b["phone"]))
    .bind(&hash.hash)
    .bind(&hash.salt)
    .bind(hash.iter)
    .bind(cred_type)
    .bind(role_id)
    .bind(num(&b["hourlyRate"]))
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| conflict_or(e, "Username already taken in this tenant."))?;

    let user_id: Uuid = user["id"]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| ApiError::internal("staff", "missing id"))?;
    for bid in &assign {
        sqlx::query(
            "INSERT INTO user_branch_assignments (tenant_id, user_id, branch_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
        )
        .bind(tenant)
        .bind(user_id)
        .bind(bid)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    st.perm_cache.invalidate(&format!("{tenant}:{user_id}"));
    user["role"] = json!(role_name);
    user["branchIds"] = json!(assign);
    Ok((StatusCode::CREATED, Json(json!({ "ok": true, "staff": user }))))
}

// ---------------------------------------------------------------------------
// Products and per-branch overrides
// ---------------------------------------------------------------------------

async fn list_products(
    State(st): State<AppState>,
    auth: Auth,
    Query(q): Query<BranchQuery>,
) -> Result<Json<Value>, ApiError> {
    let requested = opt_uuid(q.branch_id.as_deref())?.or(auth.active_branch_id);
    let branch = auth.assert_branch(requested)?;

    let mut tx = db::begin_rls(&st, &auth.rls(Some(None))).await?;
    let products: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(s) FROM (
           SELECT p.id, p.sku, p.name, p.name_ar, p.category_name, p.cost,
                  COALESCE(o.price_override, p.price) AS price,
                  COALESCE(o.tax_override, p.tax_pct) AS tax_pct,
                  COALESCE(o.available, p.available) AS available,
                  COALESCE(il.quantity, 0) AS stock,
                  p.sync_version
           FROM products p
           LEFT JOIN branch_product_overrides o ON o.product_id = p.id AND o.branch_id = $1
           LEFT JOIN inventory_levels il ON il.product_id = p.id AND il.branch_id = $1
           ORDER BY p.name ASC) s",
    )
    .bind(branch)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "branchId": branch, "products": products })))
}

async fn create_product(
    State(st): State<AppState>,
    auth: Auth,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require("products:manage:tenant")?;
    let b = parse_body(&body);
    let sku = str_of(&b["sku"]).unwrap_or_default().trim().to_string();
    let name = str_of(&b["name"]).unwrap_or_default().trim().to_string();
    if sku.is_empty() || name.is_empty() {
        return Err(ApiError::new(400, "sku and name are required."));
    }
    let tenant = auth.tenant_id.ok_or_else(|| ApiError::new(403, "Tenant context required."))?;

    let mut tx = db::begin_rls(&st, &auth.rls(Some(None))).await?;
    let product: Value = sqlx::query_scalar(
        "WITH ins AS (
           INSERT INTO products (tenant_id, sku, name, name_ar, category_name, cost, price, tax_pct)
           VALUES ($1,$2,$3,$4,$5,$6::numeric,$7::numeric,$8::numeric)
           RETURNING *)
         SELECT to_jsonb(ins) FROM ins",
    )
    .bind(tenant)
    .bind(&sku)
    .bind(&name)
    .bind(text_or(&b["nameAr"], ""))
    .bind(text_or(&b["categoryName"], "Food"))
    .bind(num(&b["cost"]))
    .bind(num(&b["price"]))
    .bind(num(&b["taxPct"]))
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| conflict_or(e, "SKU already exists in this tenant."))?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({ "ok": true, "product": product }))))
}

async fn set_override(
    State(st): State<AppState>,
    auth: Auth,
    Path((branch_id, product_id)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    auth.require("products:price_override:branch")?;
    let branch = auth
        .assert_branch(Some(parse_uuid(&branch_id)?))?
        .ok_or_else(|| ApiError::new(400, "Invalid branch."))?;
    let product = parse_uuid(&product_id)?;
    let b = parse_body(&body);
    let price = if b["priceOverride"].is_null() { None } else { Some(num(&b["priceOverride"])) };
    let tax = if b["taxOverride"].is_null() { None } else { Some(num(&b["taxOverride"])) };
    let available = b["available"].as_bool();
    let tenant = auth.tenant_id.ok_or_else(|| ApiError::new(403, "Tenant context required."))?;

    let mut tx = db::begin_rls(&st, &auth.rls(Some(Some(branch)))).await?;
    let exists: Option<Uuid> = sqlx::query_scalar("SELECT id FROM products WHERE id=$1")
        .bind(product)
        .fetch_optional(&mut *tx)
        .await?;
    if exists.is_none() {
        return Err(ApiError::new(404, "Product not found."));
    }
    let override_row: Value = sqlx::query_scalar(
        "WITH up AS (
           INSERT INTO branch_product_overrides (tenant_id, branch_id, product_id, price_override, tax_override,
                                                 available, sync_version, updated_at)
           VALUES ($1,$2,$3,$4::numeric,$5::numeric,$6,nextval('sync_version_seq'),now())
           ON CONFLICT (branch_id, product_id)
           DO UPDATE SET price_override=EXCLUDED.price_override, tax_override=EXCLUDED.tax_override,
                         available=EXCLUDED.available, sync_version=nextval('sync_version_seq'), updated_at=now()
           RETURNING *)
         SELECT to_jsonb(up) FROM up",
    )
    .bind(tenant)
    .bind(branch)
    .bind(product)
    .bind(price)
    .bind(tax)
    .bind(available)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "override": override_row })))
}

// ---------------------------------------------------------------------------
// Orders
// ---------------------------------------------------------------------------

async fn list_orders(
    State(st): State<AppState>,
    auth: Auth,
    Query(q): Query<BranchQuery>,
) -> Result<Json<Value>, ApiError> {
    let requested = opt_uuid(q.branch_id.as_deref())?.or(auth.active_branch_id);
    let branch = auth.assert_branch(requested)?;

    let mut tx = db::begin_rls(&st, &auth.rls(Some(branch))).await?;
    let orders: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(o) FROM orders o
         WHERE ($1::uuid IS NULL OR branch_id=$1)
         ORDER BY created_at DESC LIMIT 200",
    )
    .bind(branch)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "branchId": branch, "orders": orders })))
}

async fn get_order(
    State(st): State<AppState>,
    auth: Auth,
    Path(order_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    // A malformed id can't match any row, so it gets the same 404 as a missing one.
    let Ok(oid) = Uuid::parse_str(&order_id) else {
        return Err(ApiError::coded(404, "Order not found.", "NOT_FOUND"));
    };
    let mut tx = db::begin_rls(&st, &auth.rls(Some(None))).await?;
    let order: Option<Value> = sqlx::query_scalar("SELECT to_jsonb(o) FROM orders o WHERE id=$1")
        .bind(oid)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    // Anti-enumeration: missing and cross-tenant both return 404.
    let Some(order) = order else {
        return Err(ApiError::coded(404, "Order not found.", "NOT_FOUND"));
    };
    if let Some(b) = uuid_of(&order["branch_id"]) {
        auth.assert_branch(Some(b))?;
    }
    Ok(Json(json!({ "ok": true, "order": order })))
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------

async fn summary(
    State(st): State<AppState>,
    auth: Auth,
    Query(q): Query<BranchQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require("reports:view:branch")?;
    let requested = opt_uuid(q.branch_id.as_deref())?;
    if requested.is_some() {
        auth.assert_branch(requested)?;
    }
    let allowed: Option<Vec<Uuid>> = if auth.is_tenant_wide() {
        None
    } else {
        Some(auth.assigned_branch_ids.clone())
    };

    let mut tx = db::begin_rls(&st, &auth.rls(Some(requested))).await?;
    let branches: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(s) FROM (
           SELECT b.id AS branch_id, b.name AS branch_name,
                  COUNT(o.id)::int AS order_count,
                  COALESCE(SUM(CASE WHEN o.record_type='sale' AND o.status != 'Voided' THEN o.total ELSE 0 END), 0)::numeric(12,3) AS gross_sales,
                  COALESCE(SUM(CASE WHEN o.record_type='refund' THEN o.total ELSE 0 END), 0)::numeric(12,3) AS refunds
           FROM branches b
           LEFT JOIN orders o ON o.branch_id = b.id
           WHERE ($1::uuid IS NULL OR b.id = $1)
             AND ($2::uuid[] IS NULL OR b.id = ANY($2::uuid[]))
           GROUP BY b.id, b.name) s
         ORDER BY s.branch_name ASC",
    )
    .bind(requested)
    .bind(allowed)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "branches": branches })))
}



