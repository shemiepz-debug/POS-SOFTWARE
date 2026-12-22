use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{config::Config, error::ApiError, util::rand_hex};

// ---------------------------------------------------------------------------
// Roles and permissions (services/permissions.js)
// ---------------------------------------------------------------------------

const OWNER_PERMS: &[&str] = &[
    "branches:manage:tenant", "terminals:manage:tenant", "staff:manage:tenant", "staff:manage:branch",
    "products:manage:tenant", "products:price_override:branch", "inventory:adjust:branch",
    "inventory:transfer:tenant", "orders:create:branch", "orders:refund:branch", "orders:void:branch",
    "shifts:manage:branch", "reports:view:branch", "reports:view:assigned_branches", "reports:view:tenant",
    "audit:view:assigned_branches", "audit:view:tenant", "sync:dlq:tenant",
];

const SUPER_PERMS: &[&str] = &[
    "tenants:manage:global", "tenants:suspend:global", "tenants:impersonate:global", "telemetry:view:global",
    "branches:manage:tenant", "terminals:manage:tenant", "staff:manage:tenant", "staff:manage:branch",
    "products:manage:tenant", "products:price_override:branch", "inventory:adjust:branch",
    "inventory:transfer:tenant", "orders:create:branch", "orders:refund:branch", "orders:void:branch",
    "shifts:manage:branch", "reports:view:branch", "reports:view:assigned_branches", "reports:view:tenant",
    "audit:view:assigned_branches", "audit:view:tenant", "sync:dlq:tenant",
];

const REGIONAL_PERMS: &[&str] = &[
    "staff:manage:branch", "products:price_override:branch", "inventory:adjust:branch",
    "inventory:transfer:tenant", "orders:create:branch", "orders:refund:branch", "orders:void:branch",
    "shifts:manage:branch", "reports:view:branch", "reports:view:assigned_branches",
    "audit:view:assigned_branches",
];

const BRANCH_MGR_PERMS: &[&str] = &[
    "staff:manage:branch", "products:price_override:branch", "inventory:adjust:branch",
    "orders:create:branch", "orders:refund:branch", "orders:void:branch", "shifts:manage:branch",
    "reports:view:branch", "audit:view:assigned_branches",
];

pub fn permissions_for(role: &str) -> &'static [&'static str] {
    match role {
        "Super Admin" => SUPER_PERMS,
        "Tenant Owner" => OWNER_PERMS,
        "Regional Manager" => REGIONAL_PERMS,
        "Branch Manager" => BRANCH_MGR_PERMS,
        "Cashier" => &["orders:create:branch", "orders:refund:branch", "shifts:manage:branch"],
        "Inventory Clerk" => &["inventory:adjust:branch", "inventory:transfer:tenant"],
        "Accountant" => &["reports:view:branch", "reports:view:assigned_branches", "audit:view:assigned_branches"],
        _ => &[],
    }
}

/// Roles that see every branch of the tenant.
pub fn is_tenant_wide(role: &str) -> bool {
    role == "Super Admin" || role == "Tenant Owner"
}

/// Roles that may approve a PIN override.
pub fn is_manager_override(role: &str) -> bool {
    matches!(role, "Super Admin" | "Tenant Owner" | "Regional Manager" | "Branch Manager")
}

// ---------------------------------------------------------------------------
// Access tokens (services/tokens.js)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AccessClaims {
    pub sub: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub active_branch_id: Option<String>,
    #[serde(default)]
    pub role_ids: Vec<String>,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub terminal_id: Option<String>,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub impersonated_by: Option<String>,
    #[serde(default)]
    pub impersonation_reason: Option<String>,
    #[serde(default)]
    pub iat: i64,
    pub exp: i64,
}

pub fn user_claims(
    sub: Uuid,
    tenant: Uuid,
    branch: Option<Uuid>,
    role_id: Option<Uuid>,
    role: &str,
    terminal: Option<String>,
    scope: &str,
) -> AccessClaims {
    AccessClaims {
        sub: sub.to_string(),
        tenant_id: Some(tenant.to_string()),
        active_branch_id: branch.map(|b| b.to_string()),
        role_ids: role_id.map(|r| vec![r.to_string()]).unwrap_or_default(),
        role: role.to_string(),
        terminal_id: terminal,
        scope: scope.to_string(),
        impersonated_by: None,
        impersonation_reason: None,
        iat: 0,
        exp: 0,
    }
}

/// Claims for a super-admin or other token that has no tenant.
pub fn bare_claims(sub: &str, role: &str, scope: &str) -> AccessClaims {
    AccessClaims {
        sub: sub.to_string(),
        tenant_id: None,
        active_branch_id: None,
        role_ids: vec![],
        role: role.to_string(),
        terminal_id: None,
        scope: scope.to_string(),
        impersonated_by: None,
        impersonation_reason: None,
        iat: 0,
        exp: 0,
    }
}

pub fn sign_access(cfg: &Config, claims: AccessClaims) -> Result<String, ApiError> {
    sign_claims(cfg, claims, cfg.access_ttl_secs)
}

pub fn sign_claims(cfg: &Config, mut claims: AccessClaims, ttl_secs: i64) -> Result<String, ApiError> {
    let now = Utc::now().timestamp();
    claims.iat = now;
    claims.exp = now + ttl_secs;
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(cfg.jwt_secret.as_bytes()),
    )
    .map_err(|e| ApiError::internal("jwt sign", e))
}

pub fn verify_access(cfg: &Config, token: &str) -> Option<AccessClaims> {
    decode::<AccessClaims>(
        token,
        &DecodingKey::from_secret(cfg.jwt_secret.as_bytes()),
        &Validation::new(Algorithm::HS256),
    )
    .ok()
    .map(|d| d.claims)
}

// ---------------------------------------------------------------------------
// Refresh tokens: rotating, with family-wide revocation on reuse
// ---------------------------------------------------------------------------

pub fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

fn opaque_token() -> String {
    let mut b = [0u8; 36];
    rand::thread_rng().fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

pub struct IssuedRefresh {
    pub raw: String,
    pub id: Uuid,
}

pub async fn issue_refresh(
    tx: &mut Transaction<'_, Postgres>,
    cfg: &Config,
    tenant: Uuid,
    user: Uuid,
    family: Option<Uuid>,
    terminal: Option<String>,
) -> Result<IssuedRefresh, sqlx::Error> {
    let raw = opaque_token();
    let family = family.unwrap_or_else(Uuid::new_v4);
    let expires = Utc::now() + ChronoDuration::days(cfg.refresh_ttl_days);
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO refresh_tokens (tenant_id, user_id, family_id, token_hash, terminal_id, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6) RETURNING id",
    )
    .bind(tenant)
    .bind(user)
    .bind(family)
    .bind(sha256_hex(&raw))
    .bind(terminal)
    .bind(expires)
    .fetch_one(&mut **tx)
    .await?;
    Ok(IssuedRefresh { raw, id })
}

#[derive(sqlx::FromRow)]
struct RefreshRow {
    id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
    family_id: Uuid,
    terminal_id: Option<String>,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    replaced_by: Option<Uuid>,
}

pub struct Rotated {
    pub user_id: Uuid,
    pub tenant_id: Uuid,
    pub terminal_id: Option<String>,
    pub next: IssuedRefresh,
}

pub enum RotateOutcome {
    Rotated(Rotated),
    /// `reuse` carries (tenant, user, family) when a reused token revoked a whole family.
    Rejected {
        status: u16,
        message: &'static str,
        reuse: Option<(Uuid, Uuid, Uuid)>,
    },
}

pub async fn rotate_refresh(
    tx: &mut Transaction<'_, Postgres>,
    cfg: &Config,
    raw: &str,
) -> Result<RotateOutcome, sqlx::Error> {
    let row: Option<RefreshRow> = sqlx::query_as(
        "SELECT id, tenant_id, user_id, family_id, terminal_id, expires_at, revoked_at, replaced_by
         FROM refresh_tokens WHERE token_hash=$1 FOR UPDATE",
    )
    .bind(sha256_hex(raw))
    .fetch_optional(&mut **tx)
    .await?;

    let Some(row) = row else {
        return Ok(RotateOutcome::Rejected { status: 401, message: "Invalid refresh token.", reuse: None });
    };

    if row.revoked_at.is_some() || row.replaced_by.is_some() {
        sqlx::query("UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, now()) WHERE family_id=$1")
            .bind(row.family_id)
            .execute(&mut **tx)
            .await?;
        return Ok(RotateOutcome::Rejected {
            status: 401,
            message: "Refresh token reuse detected. Session family revoked.",
            reuse: Some((row.tenant_id, row.user_id, row.family_id)),
        });
    }

    if row.expires_at < Utc::now() {
        return Ok(RotateOutcome::Rejected { status: 401, message: "Refresh token expired.", reuse: None });
    }

    let next = issue_refresh(tx, cfg, row.tenant_id, row.user_id, Some(row.family_id), row.terminal_id.clone()).await?;
    sqlx::query("UPDATE refresh_tokens SET revoked_at=now(), replaced_by=$1 WHERE id=$2")
        .bind(next.id)
        .bind(row.id)
        .execute(&mut **tx)
        .await?;

    Ok(RotateOutcome::Rotated(Rotated {
        user_id: row.user_id,
        tenant_id: row.tenant_id,
        terminal_id: row.terminal_id,
        next,
    }))
}

// ---------------------------------------------------------------------------
// PIN / pattern hashing (PBKDF2-SHA256, byte-compatible with the Node hashes)
// ---------------------------------------------------------------------------

pub const PIN_ITERATIONS: u32 = 310_000;

pub struct PinHash {
    pub hash: String,
    pub salt: String,
    pub iter: i32,
}

fn derive(secret: &str, salt: &str, iter: u32) -> String {
    let mut out = [0u8; 32];
    // Node passes the hex salt string as UTF-8 bytes, so the same bytes are used here.
    pbkdf2_hmac::<Sha256>(secret.as_bytes(), salt.as_bytes(), iter, &mut out);
    hex::encode(out)
}

pub fn hash_pin(secret: &str) -> PinHash {
    let salt = rand_hex(16);
    PinHash {
        hash: derive(secret, &salt, PIN_ITERATIONS),
        salt,
        iter: PIN_ITERATIONS as i32,
    }
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn verify_pin(secret: &str, hash: &str, salt: &str, iter: i32) -> bool {
    let iter = if iter > 0 { iter as u32 } else { PIN_ITERATIONS };
    constant_eq(derive(secret, salt, iter).as_bytes(), hash.as_bytes())
}

/// Validates a 4–6 digit PIN or a 4+ dot pattern like "pat:0-1-4-5". Returns (value, authType).
pub fn validate_credential(val: &str, auth_type: &str) -> Result<(String, &'static str), String> {
    let s = val.trim().to_string();
    let is_pattern = auth_type == "pattern" || s.starts_with("pat:");
    if is_pattern {
        let body = s.strip_prefix("pat:").unwrap_or("");
        let parts: Vec<&str> = body.split('-').collect();
        let well_formed = s.starts_with("pat:")
            && (4..=9).contains(&parts.len())
            && parts.iter().all(|p| p.len() == 1 && matches!(p.as_bytes()[0], b'0'..=b'8'));
        if !well_formed {
            return Err("Pattern must connect at least 4 dots on the 3x3 grid.".into());
        }
        let mut sorted = parts.clone();
        sorted.sort();
        sorted.dedup();
        if sorted.len() != parts.len() {
            return Err("Pattern must connect at least 4 distinct dots.".into());
        }
        return Ok((s, "pattern"));
    }
    if (4..=6).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) {
        Ok((s, "pin"))
    } else {
        Err("PIN must be 4 to 6 digits (numbers only).".into())
    }
}

// ---------------------------------------------------------------------------
// Login / PIN throttling (exponential backoff, in memory)
// ---------------------------------------------------------------------------

#[derive(Default, Clone, Copy)]
struct Backoff {
    fails: u32,
    level: u32,
    until: Option<Instant>,
}

#[derive(Default)]
pub struct Limiter {
    inner: Mutex<HashMap<String, Backoff>>,
}

impl Limiter {
    /// Returns Some(retry_after_seconds) when the key is currently locked out.
    pub fn check(&self, key: &str) -> Option<u64> {
        let map = self.inner.lock().unwrap();
        let until = map.get(key).and_then(|b| b.until)?;
        let now = Instant::now();
        if until > now {
            Some(((until - now).as_millis() as u64 + 999) / 1000)
        } else {
            None
        }
    }

    pub fn record_failure(&self, key: &str) {
        let mut map = self.inner.lock().unwrap();
        let rec = map.entry(key.to_string()).or_default();
        rec.fails += 1;
        if rec.fails >= 5 {
            rec.level += 1;
            rec.fails = 0;
            let exp = (rec.level - 1).min(20);
            let wait = std::cmp::min(900u64, 30u64 * (1u64 << exp));
            rec.until = Some(Instant::now() + Duration::from_secs(wait));
        }
    }

    pub fn clear(&self, key: &str) {
        self.inner.lock().unwrap().remove(key);
    }
}

// ---------------------------------------------------------------------------
// Resolved-user cache (60 s, like Node's permission cache)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct ResolvedUser {
    pub status: String,
    pub tenant_status: String,
    pub suspend_reason: Option<String>,
    pub username: String,
    pub role: String,
    pub assigned_branch_ids: Vec<Uuid>,
}

#[derive(Default)]
pub struct PermCache {
    inner: Mutex<HashMap<String, (Instant, ResolvedUser)>>,
}

impl PermCache {
    pub fn get(&self, key: &str) -> Option<ResolvedUser> {
        let mut m = self.inner.lock().unwrap();
        let expired = match m.get(key) {
            Some((exp, v)) => {
                if *exp > Instant::now() {
                    return Some(v.clone());
                }
                true
            }
            None => return None,
        };
        if expired {
            m.remove(key);
        }
        None
    }

    pub fn set(&self, key: String, v: ResolvedUser) {
        self.inner
            .lock()
            .unwrap()
            .insert(key, (Instant::now() + Duration::from_secs(60), v));
    }

    pub fn invalidate(&self, key: &str) {
        self.inner.lock().unwrap().remove(key);
    }

    /// Drops every cached user whose key starts with `prefix` ("<tenant-id>:").
    pub fn invalidate_prefix(&self, prefix: &str) {
        self.inner.lock().unwrap().retain(|k, _| !k.starts_with(prefix));
    }
}
