'use strict';
const { verifyAccessToken } = require('../services/tokens');
const { withRLS } = require('../db/rls');
const {
  TENANT_WIDE_ROLES,
  getCachedPermissions,
  setCachedPermissions,
  permissionsForRole,
  hasPermission
} = require('../services/permissions');
const { sendError } = require('./request-id');

function extractBearer(req) {
  const h = req.headers.authorization || '';
  if (h.startsWith('Bearer ')) return h.slice(7).trim();
  // Support query token for EventSource/SSE connections
  if (req.query && req.query.access_token) return String(req.query.access_token).trim();
  return null;
}

/**
 * Authenticates a v2 JWT access token and resolves server-side permissions &
 * assigned branches. Never trusts client-supplied tenant_id or branch_id.
 */
async function authenticate(req, res, next) {
  const token = extractBearer(req);
  if (!token) return sendError(res, 401, 'Missing bearer access token.', 'AUTH_MISSING');

  let payload;
  try {
    payload = verifyAccessToken(token);
  } catch (e) {
    return sendError(res, 401, 'Invalid or expired access token.', 'AUTH_INVALID');
  }

  // Super Admin platform token
  if (payload.role === 'super_admin' || payload.role === 'Super Admin') {
    req.auth = {
      isSuperAdmin: true,
      userId: payload.sub,
      tenantId: payload.tenant_id || null,
      activeBranchId: payload.active_branch_id || null,
      role: 'Super Admin',
      scope: 'global',
      assignedBranchIds: null,
      permissions: permissionsForRole('Super Admin'),
      impersonatedBy: payload.impersonated_by || null,
      terminalId: payload.terminal_id || null
    };
    return next();
  }

  if (!payload.tenant_id || !payload.sub) {
    return sendError(res, 401, 'Token missing tenant or subject claims.', 'AUTH_CLAIMS');
  }

  // Check cached resolved permissions + branch assignments
  const cacheKey = `${payload.tenant_id}:${payload.sub}`;
  let resolved = getCachedPermissions(cacheKey);
  if (!resolved) {
    try {
      resolved = await withRLS({ isSuperAdmin: true }, async (client) => {
        const uRes = await client.query(
          `SELECT u.id, u.tenant_id, u.username, u.full_name, u.status,
                  r.name AS role_name, r.scope AS role_scope,
                  t.status AS tenant_status, t.suspend_reason
           FROM users u
           JOIN tenants t ON t.id = u.tenant_id
           LEFT JOIN roles r ON r.id = u.role_id
           WHERE u.id = $1 AND u.tenant_id = $2`,
          [payload.sub, payload.tenant_id]
        );
        const u = uRes.rows[0];
        if (!u) return null;
        const bRes = await client.query(
          'SELECT branch_id FROM user_branch_assignments WHERE user_id=$1 AND tenant_id=$2',
          [u.id, u.tenant_id]
        );
        return {
          status: u.status,
          tenantStatus: u.tenant_status,
          suspendReason: u.suspend_reason,
          username: u.username,
          fullName: u.full_name,
          role: u.role_name || payload.role || 'Cashier',
          scope: u.role_scope || 'branch',
          permissions: permissionsForRole(u.role_name || payload.role || 'Cashier'),
          assignedBranchIds: bRes.rows.map((r) => r.branch_id)
        };
      });
      if (resolved) setCachedPermissions(cacheKey, resolved);
    } catch (err) {
      return sendError(res, 500, 'Could not verify session permissions.', 'AUTH_DB_ERR');
    }
  }

  if (!resolved || resolved.status === 'Disabled') {
    return sendError(res, 401, 'Account is disabled or no longer exists.', 'ACCOUNT_DISABLED');
  }
  if (resolved.tenantStatus === 'suspended') {
    return sendError(res, 423, resolved.suspendReason || 'Tenant is suspended.', 'TENANT_SUSPENDED');
  }
  if (resolved.tenantStatus === 'deleted') {
    return sendError(res, 404, 'Tenant not found.', 'TENANT_DELETED');
  }

  const activeBranchId = payload.active_branch_id || resolved.assignedBranchIds[0] || null;
  if (!TENANT_WIDE_ROLES.has(resolved.role) && activeBranchId && !resolved.assignedBranchIds.includes(activeBranchId)) {
    return sendError(res, 403, 'You are not assigned to this branch.', 'BRANCH_FORBIDDEN');
  }

  req.auth = {
    isSuperAdmin: false,
    userId: payload.sub,
    username: resolved.username,
    fullName: resolved.fullName,
    tenantId: payload.tenant_id,
    activeBranchId,
    role: resolved.role,
    scope: resolved.scope,
    assignedBranchIds: resolved.assignedBranchIds,
    permissions: resolved.permissions,
    impersonatedBy: payload.impersonated_by || null,
    terminalId: payload.terminal_id || null
  };
  next();
}

function requireSuperAdmin(req, res, next) {
  if (!req.auth || !req.auth.isSuperAdmin) {
    return sendError(res, 403, 'Super Admin access required.', 'SUPER_ADMIN_ONLY');
  }
  const allow = (process.env.SUPER_ADMIN_IP_ALLOWLIST || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (allow.length > 0) {
    const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').toString().split(',')[0].trim();
    if (!allow.includes(ip)) {
      return sendError(res, 403, 'Super Admin access restricted from this IP.', 'IP_BLOCKED');
    }
  }
  next();
}

function requirePermission(permCode) {
  return (req, res, next) => {
    if (!req.auth) return sendError(res, 401, 'Authentication required.', 'AUTH_REQUIRED');
    if (req.auth.isSuperAdmin) return next();
    if (!hasPermission(req.auth.permissions, permCode)) {
      return sendError(res, 403, `Missing required permission: ${permCode}`, 'RBAC_FORBIDDEN');
    }
    next();
  };
}

/**
 * Validates that a target branchId belongs to the user's allowed branch scope.
 * Returns 403 for cross-branch permission violations within the same tenant.
 */
function assertBranchAccess(req, res, targetBranchId) {
  if (!targetBranchId) return req.auth.activeBranchId;
  if (req.auth.isSuperAdmin || TENANT_WIDE_ROLES.has(req.auth.role)) return targetBranchId;
  if (!req.auth.assignedBranchIds.includes(targetBranchId)) {
    sendError(res, 403, 'Access denied to the requested branch.', 'CROSS_BRANCH_FORBIDDEN');
    return null;
  }
  return targetBranchId;
}

/**
 * Builds the exact PostgreSQL RLS context for the authenticated request.
 */
function rlsContextFor(req, branchOverride) {
  if (req.auth.isSuperAdmin && !req.auth.tenantId) {
    return { isSuperAdmin: true, tenantId: null, branchId: null };
  }
  const isTenantWide = req.auth.isSuperAdmin || TENANT_WIDE_ROLES.has(req.auth.role);
  return {
    isSuperAdmin: false,
    tenantId: req.auth.tenantId,
    branchId: branchOverride !== undefined ? branchOverride : (isTenantWide ? null : req.auth.activeBranchId)
  };
}

module.exports = {
  authenticate,
  requireSuperAdmin,
  requirePermission,
  assertBranchAccess,
  rlsContextFor
};
