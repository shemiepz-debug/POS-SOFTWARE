//! /api/v2/sync/* — mirrors routes/v2/sync.js (outbox ingest, delta pull, SSE, DLQ).

use axum::{
    body::Bytes,
    extract::{Query, State},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    db::{self, RlsCtx},
    error::ApiError,
    extract::Auth,
    realtime::sse_response,
    state::AppState,
    util::{first_truthy_num, num, opt_uuid, parse_body, rand_hex, text_opt, text_or, to_number, trunc, truthy, uuid_of, uuid_strict},
};

const MAX_BATCH: usize = 100;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v2/sync/outbox", post(outbox))
        .route("/api/v2/sync/delta", get(delta))
        .route("/api/v2/sync/events", get(events))
        .route("/api/v2/sync/dlq", get(dlq))
}

/// Who and where an outbox event is applied.
struct Scope {
    tenant: Uuid,
    branch: Uuid,
    terminal: String,
    user: Option<Uuid>,
}

struct Outcome {
    status: &'static str,
    sync_version: i64,
}

// ---------------------------------------------------------------------------
// Event application (applyOutboxEvent)
// ---------------------------------------------------------------------------

async fn apply_event(tx: &mut Transaction<'static, Postgres>, s: &Scope, ev: &Value) -> anyhow::Result<Outcome> {
    let key = text_opt(&ev["idempotencyKey"]);
    let entity = text_opt(&ev["entityType"]);
    let payload = ev["payload"].clone();
    let (Some(key), Some(entity)) = (key, entity) else {
        anyhow::bail!("Malformed outbox event: missing idempotencyKey, entityType, or payload.");
    };
    if !payload.is_object() {
        anyhow::bail!("Malformed outbox event: missing idempotencyKey, entityType, or payload.");
    }

    // Idempotency: a key we've already applied is a no-op.
    let dup: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT sync_version FROM sync_outbox WHERE tenant_id=$1 AND idempotency_key=$2",
    )
    .bind(s.tenant)
    .bind(&key)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(sv) = dup {
        return Ok(Outcome { status: "duplicate", sync_version: sv.unwrap_or(0) });
    }

    let sync_ver: i64 = sqlx::query_scalar("SELECT nextval('sync_version_seq')")
        .fetch_one(&mut **tx)
        .await?;

    match entity.as_str() {
        "order.create" => create_order(tx, s, &key, &payload, sync_ver).await?,
        "order.refund" | "order.void" => reverse_order(tx, s, &key, &entity, &payload, sync_ver).await?,
        "inventory.adjust" => adjust_inventory(tx, s, &key, &payload, sync_ver).await?,
        other => anyhow::bail!("Unsupported entityType: {other}"),
    }

    sqlx::query(
        "INSERT INTO sync_outbox (tenant_id, branch_id, terminal_id, idempotency_key, entity_type, payload, status, sync_version, client_ts, processed_at)
         VALUES ($1,$2,$3,$4,$5,$6,'applied',$7,COALESCE($8::timestamptz, now()),now())",
    )
    .bind(s.tenant)
    .bind(s.branch)
    .bind(&s.terminal)
    .bind(&key)
    .bind(&entity)
    .bind(&payload)
    .bind(sync_ver)
    .bind(text_opt(&ev["clientTimestamp"]))
    .execute(&mut **tx)
    .await?;

    Ok(Outcome { status: "applied", sync_version: sync_ver })
}

async fn create_order(
    tx: &mut Transaction<'static, Postgres>,
    s: &Scope,
    key: &str,
    p: &Value,
    sync_ver: i64,
) -> anyhow::Result<()> {
    let receipt = trunc(
        text_opt(&p["receiptNumber"])
            .or_else(|| text_opt(&p["id"]))
            .unwrap_or_else(|| key.to_string()),
        80,
    );
    let order_id: Uuid = sqlx::query_scalar(
        "INSERT INTO orders (tenant_id, branch_id, receipt_number, record_type, salesperson, customer_name,
                             payment_method, status, subtotal, discount, tax, tip, total, paid_amount,
                             terminal_id, idempotency_key, sync_version, created_at)
         VALUES ($1,$2,$3,'sale',$4,$5,$6,$7,$8::numeric,$9::numeric,$10::numeric,$11::numeric,$12::numeric,$13::numeric,$14,$15,$16,
                 COALESCE($17::timestamptz, now()))
         RETURNING id",
    )
    .bind(s.tenant)
    .bind(s.branch)
    .bind(&receipt)
    .bind(text_or(&p["salesperson"], ""))
    .bind(text_or(&p["customerName"], "Walk-in Customer"))
    .bind(text_or(&p["paymentMethod"], "Cash"))
    .bind(text_or(&p["status"], "Paid"))
    .bind(num(&p["subtotal"]))
    .bind(num(&p["discount"]))
    .bind(num(&p["tax"]))
    .bind(num(&p["tip"]))
    .bind(num(&p["total"]))
    .bind(num(&p["paidAmount"]))
    .bind(&s.terminal)
    .bind(key)
    .bind(sync_ver)
    .bind(text_opt(&p["createdAt"]))
    .fetch_one(&mut **tx)
    .await?;

    for it in p["items"].as_array().cloned().unwrap_or_default() {
        let qty = if truthy(&it["qty"]) { num(&it["qty"]) } else { 1.0 };
        let product = uuid_strict(&it["productId"])?;
        let unit_price = first_truthy_num(&[&it["unitPrice"], &it["price"]]);
        let unit_cost = first_truthy_num(&[&it["unitCost"], &it["cost"]]);
        let sides = if truthy(&it["sides"]) { it["sides"].clone() } else { json!([]) };

        sqlx::query(
            "INSERT INTO order_items (tenant_id, branch_id, order_id, product_id, name, qty, unit_price, unit_cost, sides)
             VALUES ($1,$2,$3,$4,$5,$6::numeric,$7::numeric,$8::numeric,$9)",
        )
        .bind(s.tenant)
        .bind(s.branch)
        .bind(order_id)
        .bind(product)
        .bind(text_or(&it["name"], "Item"))
        .bind(qty)
        .bind(unit_price)
        .bind(unit_cost)
        .bind(sides)
        .execute(&mut **tx)
        .await?;

        if let Some(pid) = product {
            bump_inventory(tx, s, pid, -qty.abs(), sync_ver).await?;
            ledger(tx, s, pid, -qty.abs(), "sale", &receipt).await?;
        }
    }

    sqlx::query(
        "INSERT INTO payments (tenant_id, branch_id, order_id, method, amount, idempotency_key)
         VALUES ($1,$2,$3,$4,$5::numeric,$6)",
    )
    .bind(s.tenant)
    .bind(s.branch)
    .bind(order_id)
    .bind(text_or(&p["paymentMethod"], "Cash"))
    .bind(first_truthy_num(&[&p["paidAmount"], &p["total"]]))
    .bind(format!("{key}:pay"))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn reverse_order(
    tx: &mut Transaction<'static, Postgres>,
    s: &Scope,
    key: &str,
    entity: &str,
    p: &Value,
    sync_ver: i64,
) -> anyhow::Result<()> {
    let rec = if entity == "order.refund" { "refund" } else { "void" };
    let receipt = trunc(
        text_opt(&p["receiptNumber"]).unwrap_or_else(|| {
            format!("{}-{}", rec.to_uppercase(), Utc::now().timestamp_millis())
        }),
        80,
    );
    let total = -(num(&p["total"]).abs());
    let status = if rec == "refund" { "Returned" } else { "Voided" };
    let parent = uuid_strict(&p["parentOrderId"])?;

    sqlx::query(
        "INSERT INTO orders (tenant_id, branch_id, receipt_number, record_type, parent_order_id, salesperson,
                             customer_name, payment_method, status, total, paid_amount, terminal_id, idempotency_key, sync_version)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::numeric,$11::numeric,$12,$13,$14)",
    )
    .bind(s.tenant)
    .bind(s.branch)
    .bind(&receipt)
    .bind(rec)
    .bind(parent)
    .bind(text_or(&p["salesperson"], ""))
    .bind(text_or(&p["customerName"], "Walk-in Customer"))
    .bind(text_or(&p["paymentMethod"], "Cash"))
    .bind(status)
    .bind(total)
    .bind(total)
    .bind(&s.terminal)
    .bind(key)
    .bind(sync_ver)
    .execute(&mut **tx)
    .await?;

    for it in p["items"].as_array().cloned().unwrap_or_default() {
        let qty = (if truthy(&it["qty"]) { num(&it["qty"]) } else { 1.0 }).abs();
        if let Some(pid) = uuid_strict(&it["productId"])? {
            bump_inventory(tx, s, pid, qty, sync_ver).await?;
            ledger(tx, s, pid, qty, rec, &receipt).await?;
        }
    }
    Ok(())
}

async fn adjust_inventory(
    tx: &mut Transaction<'static, Postgres>,
    s: &Scope,
    key: &str,
    p: &Value,
    sync_ver: i64,
) -> anyhow::Result<()> {
    let product = uuid_strict(&p["productId"])?;
    let delta = to_number(&p["deltaQty"]).filter(|d| !d.is_nan());
    let (Some(pid), Some(delta)) = (product, delta) else {
        anyhow::bail!("inventory.adjust requires productId and numeric deltaQty.");
    };
    bump_inventory(tx, s, pid, delta, sync_ver).await?;
    let reason = text_or(&p["reason"], "adjustment");
    let refid = text_or(&p["refId"], key);
    ledger(tx, s, pid, delta, &reason, &refid).await?;
    Ok(())
}

/// Atomic delta: never overwrites an absolute stock count.
async fn bump_inventory(
    tx: &mut Transaction<'static, Postgres>,
    s: &Scope,
    pid: Uuid,
    delta: f64,
    sync_ver: i64,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO inventory_levels (tenant_id, branch_id, product_id, quantity, sync_version, updated_at)
         VALUES ($1,$2,$3,$4::numeric,$5,now())
         ON CONFLICT (branch_id, product_id)
         DO UPDATE SET quantity = inventory_levels.quantity + EXCLUDED.quantity, sync_version = $5, updated_at = now()",
    )
    .bind(s.tenant)
    .bind(s.branch)
    .bind(pid)
    .bind(delta)
    .bind(sync_ver)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn ledger(
    tx: &mut Transaction<'static, Postgres>,
    s: &Scope,
    pid: Uuid,
    delta: f64,
    reason: &str,
    refid: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO inventory_ledger (tenant_id, branch_id, product_id, delta_qty, reason, ref_id, created_by)
         VALUES ($1,$2,$3,$4::numeric,$5,$6,$7)",
    )
    .bind(s.tenant)
    .bind(s.branch)
    .bind(pid)
    .bind(delta)
    .bind(reason)
    .bind(refid)
    .bind(s.user)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Applies one event in its own transaction, rolling back on failure.
async fn process_event(st: &AppState, s: &Scope, ev: &Value) -> anyhow::Result<Outcome> {
    let ctx = RlsCtx { is_super_admin: false, tenant_id: Some(s.tenant), branch_id: Some(s.branch) };
    let mut tx = db::begin_rls(st, &ctx).await?;
    match apply_event(&mut tx, s, ev).await {
        Ok(out) => {
            tx.commit().await?;
            Ok(out)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

/// Writes an unrecoverable event to the dead-letter queue. Errors here are logged only.
async fn dead_letter(st: &AppState, s: &Scope, ev: &Value, msg: &str) {
    let key = text_opt(&ev["idempotencyKey"])
        .unwrap_or_else(|| format!("dlq_{}_{}", Utc::now().timestamp_millis(), rand_hex(3)));
    let payload = if truthy(&ev["payload"]) { ev["payload"].clone() } else { json!({}) };
    let ctx = RlsCtx { is_super_admin: false, tenant_id: Some(s.tenant), branch_id: Some(s.branch) };
    let res = async move {
        let mut tx = db::begin_rls(st, &ctx).await?;
        sqlx::query(
            "INSERT INTO sync_outbox (tenant_id, branch_id, terminal_id, idempotency_key, entity_type, payload, status, error_message, client_ts)
             VALUES ($1,$2,$3,$4,$5,$6,'dlq',$7,COALESCE($8::timestamptz, now()))
             ON CONFLICT (tenant_id, idempotency_key) DO NOTHING",
        )
        .bind(s.tenant)
        .bind(s.branch)
        .bind(&s.terminal)
        .bind(&key)
        .bind(text_or(&ev["entityType"], "unknown"))
        .bind(&payload)
        .bind(trunc(msg.to_string(), 500))
        .bind(text_opt(&ev["clientTimestamp"]))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok::<(), sqlx::Error>(())
    }
    .await;
    if let Err(e) = res {
        eprintln!("DLQ write failed: {e}");
    }
}

// ---------------------------------------------------------------------------
// POST /outbox — bounded batch with per-event idempotency and DLQ routing
// ---------------------------------------------------------------------------

async fn outbox(State(st): State<AppState>, auth: Auth, body: Bytes) -> Result<Json<Value>, ApiError> {
    let b = parse_body(&body);
    let events = b["events"].as_array().cloned().unwrap_or_default();
    if events.is_empty() {
        return Err(ApiError::new(400, "events array is required."));
    }
    if events.len() > MAX_BATCH {
        return Err(ApiError::new(400, format!("Batch size exceeds limit ({MAX_BATCH}).")));
    }

    let branch = auth
        .assert_branch(uuid_of(&b["branchId"]))?
        .ok_or_else(|| ApiError::new(400, "No active branch bound to this session."))?;
    let tenant = auth
        .tenant_id
        .ok_or_else(|| ApiError::new(403, "Tenant context required."))?;
    let terminal = trunc(
        auth.terminal_id
            .clone()
            .or_else(|| text_opt(&b["terminalId"]))
            .unwrap_or_else(|| "web-pos".into()),
        80,
    );
    let scope = Scope { tenant, branch, terminal: terminal.clone(), user: auth.user_uuid() };

    let mut results = Vec::with_capacity(events.len());
    let mut max_sv: i64 = 0;
    for ev in &events {
        match process_event(&st, &scope, ev).await {
            Ok(out) => {
                max_sv = max_sv.max(out.sync_version);
                results.push(json!({
                    "idempotencyKey": ev["idempotencyKey"],
                    "status": out.status,
                    "syncVersion": out.sync_version,
                }));
            }
            Err(e) => {
                let msg = e.to_string();
                dead_letter(&st, &scope, ev, &msg).await;
                results.push(json!({
                    "idempotencyKey": ev["idempotencyKey"],
                    "status": "dlq",
                    "error": msg,
                }));
            }
        }
    }

    if max_sv > 0 {
        st.realtime.broadcast(
            &format!("{tenant}:{branch}"),
            "sync_update",
            &json!({ "tenantId": tenant, "branchId": branch, "syncVersion": max_sv, "updatedBy": terminal }),
        );
    }
    Ok(Json(json!({
        "ok": true,
        "branchId": branch,
        "latestSyncVersion": max_sv,
        "results": results,
    })))
}

// ---------------------------------------------------------------------------
// GET /delta — cursor-based pull
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct DeltaQuery {
    #[serde(rename = "branchId")]
    branch_id: Option<String>,
    cursor: Option<String>,
    limit: Option<String>,
}

fn sv_of(v: &Value) -> i64 {
    match &v["sync_version"] {
        Value::Number(n) => n.as_i64().unwrap_or(0),
        Value::String(s) => s.parse().unwrap_or(0),
        _ => 0,
    }
}

async fn delta(State(st): State<AppState>, auth: Auth, Query(q): Query<DeltaQuery>) -> Result<Json<Value>, ApiError> {
    let requested = opt_uuid(q.branch_id.as_deref())?.or(auth.active_branch_id);
    let branch = auth
        .assert_branch(requested)?
        .ok_or_else(|| ApiError::new(400, "No branch selected."))?;
    let cursor = q.cursor.as_deref().and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(0).max(0);
    let limit = q.limit.as_deref().and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(100).clamp(1, 200);

    let mut tx = db::begin_rls(&st, &auth.rls(Some(Some(branch)))).await?;
    let products: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(p) FROM products p WHERE sync_version > $1 ORDER BY sync_version ASC LIMIT $2",
    )
    .bind(cursor)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    let overrides: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(o) FROM branch_product_overrides o WHERE branch_id=$1 AND sync_version > $2 ORDER BY sync_version ASC LIMIT $3",
    )
    .bind(branch)
    .bind(cursor)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    let inventory: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(i) FROM inventory_levels i WHERE branch_id=$1 AND sync_version > $2 ORDER BY sync_version ASC LIMIT $3",
    )
    .bind(branch)
    .bind(cursor)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    let orders: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(o) FROM orders o WHERE branch_id=$1 AND sync_version > $2 ORDER BY sync_version ASC LIMIT $3",
    )
    .bind(branch)
    .bind(cursor)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    let customers: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(c) FROM customers c WHERE sync_version > $1 ORDER BY sync_version ASC LIMIT $2",
    )
    .bind(cursor)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let next_cursor = [&products, &overrides, &inventory, &orders, &customers]
        .iter()
        .flat_map(|rows| rows.iter().map(sv_of))
        .max()
        .unwrap_or(cursor);
    let limit_hit = |n: usize| n as i64 == limit;
    let has_more = limit_hit(products.len()) || limit_hit(orders.len()) || limit_hit(inventory.len());

    Ok(Json(json!({
        "ok": true,
        "branchId": branch,
        "cursor": cursor,
        "nextCursor": next_cursor,
        "hasMore": has_more,
        "changes": {
            "products": products,
            "branchProductOverrides": overrides,
            "inventoryLevels": inventory,
            "orders": orders,
            "customers": customers,
        },
    })))
}

// ---------------------------------------------------------------------------
// GET /events — SSE for one tenant + branch
// ---------------------------------------------------------------------------

async fn events(State(st): State<AppState>, auth: Auth, Query(q): Query<DeltaQuery>) -> Result<Response, ApiError> {
    let requested = opt_uuid(q.branch_id.as_deref())?.or(auth.active_branch_id);
    let branch = auth
        .assert_branch(requested)?
        .ok_or_else(|| ApiError::new(400, "No branch selected."))?;
    let channel = format!("{}:{}", auth.tenant_id.unwrap_or_default(), branch);
    let sub = st.realtime.subscribe(&channel);
    let ready = json!({ "channel": channel, "connectedAt": Utc::now().to_rfc3339() });
    Ok(sse_response("ready", ready, sub).into_response())
}

// ---------------------------------------------------------------------------
// GET /dlq — admin inspection of dead-lettered events
// ---------------------------------------------------------------------------

async fn dlq(State(st): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    auth.require("sync:dlq:tenant")?;
    let mut tx = db::begin_rls(&st, &auth.rls(Some(None))).await?;
    let items: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(s) FROM sync_outbox s WHERE status='dlq' ORDER BY client_ts DESC LIMIT 100",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "items": items })))
}

