use std::time::Duration;

use sqlx::{postgres::PgPoolOptions, Executor, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{error::ApiError, state::AppState};

/// Row-level-security session context, applied with SET LOCAL inside every transaction.
#[derive(Clone, Debug)]
pub struct RlsCtx {
    pub is_super_admin: bool,
    pub tenant_id: Option<Uuid>,
    pub branch_id: Option<Uuid>,
}

impl RlsCtx {
    pub fn super_admin() -> Self {
        Self { is_super_admin: true, tenant_id: None, branch_id: None }
    }
}

pub async fn connect(url: &str) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(10))
        .connect(url)
        .await
}

/// Starts a transaction with the tenant/branch session variables the RLS policies read.
/// Mirrors `withRLS` in db/rls.js.
pub async fn begin_rls(st: &AppState, ctx: &RlsCtx) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    if !ctx.is_super_admin && ctx.tenant_id.is_none() {
        return Err(sqlx::Error::Protocol(
            "RLS context requires tenantId for non-super-admin queries.".into(),
        ));
    }
    let mut tx = st.pool.begin().await?;
    if st.cfg.enforce_rls_role {
        sqlx::query("SET LOCAL ROLE pos_app_user").execute(&mut *tx).await?;
    }
    sqlx::query("SELECT set_config('app.is_super_admin', $1, true)")
        .bind(if ctx.is_super_admin { "true" } else { "false" })
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.current_tenant_id', $1, true)")
        .bind(ctx.tenant_id.map(|u| u.to_string()).unwrap_or_default())
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.current_branch_id', $1, true)")
        .bind(ctx.branch_id.map(|u| u.to_string()).unwrap_or_default())
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Runs db/schema.sql. Idempotent.
pub async fn run_core(pool: &PgPool) -> Result<(), sqlx::Error> {
    // Multi-statement scripts must use the simple query protocol (`execute` on a &str),
    // not `sqlx::query`, which prepares a single statement.
    pool.execute(include_str!("../db/schema.sql")).await?;
    Ok(())
}

/// Runs the multi-tenant migrations. Idempotent. Non-fatal at startup, as in index.js.
pub async fn run_v2(pool: &PgPool) -> Result<(), sqlx::Error> {
    let files = [
        include_str!("../db/migrations/001_multi_tenant_schema_and_rls.sql"),
        include_str!("../db/migrations/002_backfill_from_legacy_shops.sql"),
    ];
    for sql in files {
        pool.execute(sql).await?;
    }
    Ok(())
}

pub struct Audit<'a> {
    pub tenant: Uuid,
    pub branch: Option<Uuid>,
    pub actor_id: Option<&'a str>,
    pub actor_role: Option<&'a str>,
    pub approver: Option<&'a str>,
    pub request_id: &'a str,
    pub action: &'a str,
    pub details: &'a str,
    pub ip: &'a str,
}

pub async fn write_audit(tx: &mut Transaction<'_, Postgres>, a: Audit<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO audit_logs (tenant_id, branch_id, actor_id, actor_role, approving_manager_id, request_id, action, details, ip_address)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(a.tenant)
    .bind(a.branch)
    .bind(a.actor_id)
    .bind(a.actor_role)
    .bind(a.approver)
    .bind(a.request_id)
    .bind(a.action)
    .bind(a.details)
    .bind(a.ip)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Commits the transaction whether or not the handler succeeded. Failed logins must still
/// be audited and rate-limit side effects kept, which is what Node's `withRLS` did by
/// returning (not throwing) error objects.
pub async fn settle<T>(tx: Transaction<'static, Postgres>, res: Result<T, ApiError>) -> Result<T, ApiError> {
    match res {
        Ok(v) => {
            tx.commit().await?;
            Ok(v)
        }
        Err(e) => {
            let _ = tx.commit().await;
            Err(e)
        }
    }
}

/// Creates or resets the Super Admin from SUPER_ADMIN_EMAIL / SUPER_ADMIN_PASSWORD at boot.
/// Like index.js, it does nothing once credentials have been changed in the app, unless
/// RESET_SUPER_ADMIN=true. There is no built-in default password.
pub async fn seed_super_admin(pool: &PgPool, cfg: &crate::config::Config) -> anyhow::Result<()> {
    let Some(email) = cfg.super_admin_email.as_ref().map(|e| e.trim().to_lowercase()) else {
        return Ok(());
    };
    let customized: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM super_admins WHERE credentials_customized = true)",
    )
    .fetch_one(pool)
    .await?;
    if customized && !cfg.reset_super_admin {
        return Ok(());
    }
    let Some(pw) = cfg.super_admin_password.as_ref() else {
        anyhow::bail!("SUPER_ADMIN_PASSWORD is required to create the Super Admin.");
    };
    if pw.len() < 8 {
        anyhow::bail!("SUPER_ADMIN_PASSWORD must be at least 8 characters.");
    }
    let hash = bcrypt::hash(pw, 12)?;
    sqlx::query(
        "INSERT INTO super_admins (email, password_hash, credentials_customized) VALUES ($1,$2,false)
         ON CONFLICT (email) DO UPDATE SET password_hash = EXCLUDED.password_hash",
    )
    .bind(&email)
    .bind(&hash)
    .execute(pool)
    .await?;
    println!("Super admin ready: {email}");
    Ok(())
}
