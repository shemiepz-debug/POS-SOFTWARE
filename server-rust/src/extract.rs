use axum::{async_trait, extract::FromRequestParts, http::{header, request::Parts}};
use uuid::Uuid;

use crate::{
    auth::{is_tenant_wide, permissions_for, verify_access, ResolvedUser},
    db::{self, RlsCtx},
    error::ApiError,
    state::AppState,
};

/// The authenticated caller. Equivalent of `req.auth` in middleware/auth-rbac.js.
/// Using it as a handler argument runs the same checks as the Node `authenticate` middleware.
#[derive(Clone, Debug)]
pub struct Auth {
    pub is_super_admin: bool,
    /// JWT subject as sent (a UUID for tenant users).
    pub user_id: String,
    pub username: String,
    pub tenant_id: Option<Uuid>,
    pub active_branch_id: Option<Uuid>,
    pub role: String,
    pub assigned_branch_ids: Vec<Uuid>,
    pub permissions: &'static [&'static str],
    pub terminal_id: Option<String>,
}

impl Auth {
    pub fn user_uuid(&self) -> Option<Uuid> {
        Uuid::parse_str(&self.user_id).ok()
    }

    pub fn is_tenant_wide(&self) -> bool {
        self.is_super_admin || is_tenant_wide(&self.role)
    }

    /// Mirrors `requirePermission`: super admins pass everything.
    pub fn require(&self, perm: &str) -> Result<(), ApiError> {
        if self.is_super_admin || self.permissions.contains(&perm) {
            Ok(())
        } else {
            Err(ApiError::coded(403, format!("Missing required permission: {perm}"), "RBAC_FORBIDDEN"))
        }
    }

    /// Mirrors `rlsContextFor`. `branch_override`: None = default for the role,
    /// Some(None) = explicitly no branch, Some(Some(b)) = that branch.
    pub fn rls(&self, branch_override: Option<Option<Uuid>>) -> RlsCtx {
        if self.is_super_admin && self.tenant_id.is_none() {
            return RlsCtx::super_admin();
        }
        let branch_id = match branch_override {
            Some(b) => b,
            None if self.is_tenant_wide() => None,
            None => self.active_branch_id,
        };
        RlsCtx { is_super_admin: false, tenant_id: self.tenant_id, branch_id }
    }

    /// Mirrors `assertBranchAccess`. None means "the caller's active branch".
    pub fn assert_branch(&self, target: Option<Uuid>) -> Result<Option<Uuid>, ApiError> {
        match target {
            None => Ok(self.active_branch_id),
            Some(b) if self.is_tenant_wide() || self.assigned_branch_ids.contains(&b) => Ok(Some(b)),
            Some(_) => Err(ApiError::coded(
                403,
                "Access denied to the requested branch.",
                "CROSS_BRANCH_FORBIDDEN",
            )),
        }
    }
}

fn bearer_token(parts: &Parts) -> Option<String> {
    if let Some(h) = parts.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(t) = h.strip_prefix("Bearer ") {
            return Some(t.trim().to_string());
        }
    }
    // EventSource cannot set headers, so SSE clients pass ?access_token=.
    parts
        .uri
        .query()?
        .split('&')
        .find_map(|kv| kv.strip_prefix("access_token="))
        .map(str::to_string)
}

#[derive(sqlx::FromRow)]
struct UserRow {
    status: String,
    username: String,
    tenant_status: String,
    suspend_reason: Option<String>,
    role_name: Option<String>,
}

/// Loads a tenant user with their role and branch assignments.
async fn load_user(
    st: &AppState,
    tenant: Uuid,
    user: Uuid,
    fallback_role: &str,
) -> Result<Option<ResolvedUser>, sqlx::Error> {
    let mut tx = db::begin_rls(st, &RlsCtx::super_admin()).await?;
    let row: Option<UserRow> = sqlx::query_as(
        "SELECT u.status, u.username, t.status AS tenant_status, t.suspend_reason,
                r.name AS role_name
         FROM users u
         JOIN tenants t ON t.id = u.tenant_id
         LEFT JOIN roles r ON r.id = u.role_id
         WHERE u.id = $1 AND u.tenant_id = $2",
    )
    .bind(user)
    .bind(tenant)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(u) = row else {
        tx.commit().await?;
        return Ok(None);
    };
    let branches: Vec<Uuid> = sqlx::query_scalar(
        "SELECT branch_id FROM user_branch_assignments WHERE user_id=$1 AND tenant_id=$2",
    )
    .bind(user)
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let fallback = if fallback_role.is_empty() { "Cashier" } else { fallback_role };
    Ok(Some(ResolvedUser {
        status: u.status,
        tenant_status: u.tenant_status,
        suspend_reason: u.suspend_reason,
        username: u.username,
        role: u.role_name.unwrap_or_else(|| fallback.to_string()),
        assigned_branch_ids: branches,
    }))
}

#[async_trait]
impl FromRequestParts<AppState> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Self::Rejection> {
        let token = bearer_token(parts)
            .ok_or_else(|| ApiError::coded(401, "Missing bearer access token.", "AUTH_MISSING"))?;
        let claims = verify_access(&st.cfg, &token)
            .ok_or_else(|| ApiError::coded(401, "Invalid or expired access token.", "AUTH_INVALID"))?;

        // Super Admin platform token
        if claims.role == "super_admin" || claims.role == "Super Admin" {
            return Ok(Auth {
                is_super_admin: true,
                user_id: claims.sub,
                username: String::new(),
                tenant_id: claims.tenant_id.as_deref().and_then(|s| Uuid::parse_str(s).ok()),
                active_branch_id: claims.active_branch_id.as_deref().and_then(|s| Uuid::parse_str(s).ok()),
                role: "Super Admin".into(),
                assigned_branch_ids: vec![],
                permissions: permissions_for("Super Admin"),
                terminal_id: claims.terminal_id,
            });
        }

        let tenant_id = claims
            .tenant_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .filter(|_| !claims.sub.is_empty())
            .ok_or_else(|| ApiError::coded(401, "Token missing tenant or subject claims.", "AUTH_CLAIMS"))?;
        let user_uuid = Uuid::parse_str(&claims.sub)
            .map_err(|_| ApiError::coded(401, "Token missing tenant or subject claims.", "AUTH_CLAIMS"))?;

        let key = format!("{tenant_id}:{}", claims.sub);
        let resolved = match st.perm_cache.get(&key) {
            Some(r) => r,
            None => {
                let loaded = load_user(st, tenant_id, user_uuid, &claims.role)
                    .await
                    .map_err(|e| {
                        eprintln!("session lookup failed: {e}");
                        ApiError::coded(500, "Could not verify session permissions.", "AUTH_DB_ERR")
                    })?;
                let r = loaded.ok_or_else(|| {
                    ApiError::coded(401, "Account is disabled or no longer exists.", "ACCOUNT_DISABLED")
                })?;
                st.perm_cache.set(key, r.clone());
                r
            }
        };

        if resolved.status == "Disabled" {
            return Err(ApiError::coded(401, "Account is disabled or no longer exists.", "ACCOUNT_DISABLED"));
        }
        match resolved.tenant_status.as_str() {
            "suspended" => {
                return Err(ApiError::coded(
                    423,
                    resolved.suspend_reason.clone().unwrap_or_else(|| "Tenant is suspended.".into()),
                    "TENANT_SUSPENDED",
                ))
            }
            "deleted" => return Err(ApiError::coded(404, "Tenant not found.", "TENANT_DELETED")),
            _ => {}
        }

        let active = claims
            .active_branch_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .or_else(|| resolved.assigned_branch_ids.first().copied());
        if !is_tenant_wide(&resolved.role) {
            if let Some(b) = active {
                if !resolved.assigned_branch_ids.contains(&b) {
                    return Err(ApiError::coded(403, "You are not assigned to this branch.", "BRANCH_FORBIDDEN"));
                }
            }
        }

        Ok(Auth {
            is_super_admin: false,
            user_id: claims.sub,
            username: resolved.username.clone(),
            tenant_id: Some(tenant_id),
            active_branch_id: active,
            permissions: permissions_for(&resolved.role),
            role: resolved.role,
            assigned_branch_ids: resolved.assigned_branch_ids,
            terminal_id: claims.terminal_id,
        })
    }
}
