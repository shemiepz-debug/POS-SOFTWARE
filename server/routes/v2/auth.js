'use strict';
const express = require('express');
const bcrypt = require('bcryptjs');
const { withRLS } = require('../../db/rls');
const {
  sha256,
  signAccessToken,
  verifyPinOrPattern,
  checkRateLimit,
  recordAuthFailure,
  clearAuthFailures,
  issueRefreshToken,
  rotateRefreshToken
} = require('../../services/tokens');
const { MANAGER_OVERRIDE_ROLES } = require('../../services/permissions');
const { authenticate } = require('../../middleware/auth-rbac');
const { sendError } = require('../../middleware/request-id');

const router = express.Router();

function clientIp(req) {
  return (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').toString().split(',')[0].trim();
}

async function verifyUserSecret(user, secret) {
  if (user.pin_hash && user.pin_salt && verifyPinOrPattern(secret, user.pin_hash, user.pin_salt, user.pin_iter)) {
    return true;
  }
  if (user.password_hash && (await bcrypt.compare(String(secret), user.password_hash))) {
    return true;
  }
  return false;
}

// POST /api/v2/auth/login — Tenant-aware login (password, 6-digit PIN, or pattern)
router.post('/login', async (req, res) => {
  const { tenantId, branchId, username, password, pin, terminalId, terminalApiKey } = req.body || {};
  const cleanUser = String(username || '').trim().toLowerCase();
  const secret = pin !== undefined ? String(pin) : String(password || '');
  if (!tenantId || !cleanUser || !secret) {
    return sendError(res, 400, 'tenantId, username, and pin/password are required.', 'VALIDATION_ERROR');
  }

  const limitKey = `login:${tenantId}:${cleanUser}`;
  const rl = checkRateLimit(limitKey);
  if (rl.blocked) {
    return sendError(res, 429, `Too many failed attempts. Retry in ${rl.retryAfterSec}s.`, 'RATE_LIMITED');
  }

  try {
    const out = await withRLS({ isSuperAdmin: true }, async (client) => {
      // Optional terminal binding verification
      let boundBranchId = branchId || null;
      if (terminalId && terminalApiKey) {
        const reg = await client.query(
          'SELECT branch_id, api_key_hash, active, revoked_at FROM registers WHERE tenant_id=$1 AND terminal_id=$2',
          [tenantId, terminalId]
        );
        const term = reg.rows[0];
        if (!term || !term.active || term.revoked_at || term.api_key_hash !== sha256(terminalApiKey)) {
          return { error: 'Invalid or revoked POS terminal credentials.', status: 403 };
        }
        boundBranchId = term.branch_id;
        await client.query('UPDATE registers SET last_seen_at=now() WHERE tenant_id=$1 AND terminal_id=$2', [tenantId, terminalId]);
      }

      const uRes = await client.query(
        `SELECT u.*, r.name AS role_name, r.scope AS role_scope, t.status AS tenant_status, t.suspend_reason
         FROM users u
         JOIN tenants t ON t.id = u.tenant_id
         LEFT JOIN roles r ON r.id = u.role_id
         WHERE u.tenant_id = $1 AND u.username = $2`,
        [tenantId, cleanUser]
      );
      const user = uRes.rows[0];
      if (!user || user.status === 'Disabled') {
        recordAuthFailure(limitKey);
        return { error: 'Incorrect username or PIN/password.', status: 401 };
      }
      if (user.tenant_status === 'suspended') {
        return { error: user.suspend_reason || 'Tenant suspended.', status: 423 };
      }

      const valid = await verifyUserSecret(user, secret);
      if (!valid) {
        recordAuthFailure(limitKey);
        await client.query(
          `INSERT INTO audit_logs (tenant_id, branch_id, actor_id, actor_role, request_id, action, details, ip_address)
           VALUES ($1,$2,$3,$4,$5,'LOGIN_FAILED',$6,$7)`,
          [tenantId, boundBranchId, user.id, user.role_name || 'Cashier', req.requestId, `Failed login for ${cleanUser}`, clientIp(req)]
        );
        return { error: 'Incorrect username or PIN/password.', status: 401 };
      }

      clearAuthFailures(limitKey);
      const bRes = await client.query(
        'SELECT branch_id FROM user_branch_assignments WHERE user_id=$1 AND tenant_id=$2',
        [user.id, tenantId]
      );
      const assigned = bRes.rows.map((r) => r.branch_id);
      const roleName = user.role_name || 'Cashier';
      let activeBranchId = boundBranchId || assigned[0] || null;

      if (roleName !== 'Tenant Owner' && activeBranchId && !assigned.includes(activeBranchId)) {
        return { error: 'User is not assigned to this branch.', status: 403 };
      }

      const accessToken = signAccessToken({
        sub: user.id,
        tenant_id: tenantId,
        active_branch_id: activeBranchId,
        role_ids: user.role_id ? [user.role_id] : [],
        role: roleName,
        terminal_id: terminalId || null,
        scope: user.role_scope || 'branch'
      });
      const refresh = await issueRefreshToken(client, {
        tenantId,
        userId: user.id,
        terminalId: terminalId || null
      });

      await client.query(
        `INSERT INTO audit_logs (tenant_id, branch_id, actor_id, actor_role, request_id, action, details, ip_address)
         VALUES ($1,$2,$3,$4,$5,'LOGIN_SUCCESS',$6,$7)`,
        [tenantId, activeBranchId, user.id, roleName, req.requestId, `Signed in (${user.auth_type})`, clientIp(req)]
      );

      return {
        ok: true,
        accessToken,
        refreshToken: refresh.rawToken,
        user: {
          id: user.id,
          username: user.username,
          fullName: user.full_name,
          role: roleName,
          authType: user.auth_type,
          tenantId,
          activeBranchId,
          assignedBranchIds: assigned
        }
      };
    });

    if (out.error) return sendError(res, out.status || 400, out.error);
    res.json(out);
  } catch (err) {
    console.error('v2 login error:', err);
    return sendError(res, 500, 'Login error.');
  }
});

// POST /api/v2/auth/switch-cashier — Fast 4-6 digit PIN or Pattern switch on registered branch terminal
router.post('/switch-cashier', authenticate, async (req, res) => {
  const { username, pin } = req.body || {};
  const cleanUser = String(username || '').trim().toLowerCase();
  if (!cleanUser || !pin) return sendError(res, 400, 'username and pin/pattern are required.');
  if (!req.auth.activeBranchId) return sendError(res, 400, 'No active branch bound to this session.');

  const limitKey = `pin:${req.auth.tenantId}:${req.auth.activeBranchId}:${cleanUser}`;
  const rl = checkRateLimit(limitKey);
  if (rl.blocked) return sendError(res, 429, `PIN locked. Try again in ${rl.retryAfterSec}s.`, 'PIN_LOCKED');

  try {
    const out = await withRLS({ isSuperAdmin: true }, async (client) => {
      const r = await client.query(
        `SELECT u.*, rl.name AS role_name, rl.scope AS role_scope
         FROM users u
         JOIN user_branch_assignments uba ON uba.user_id = u.id AND uba.branch_id = $3
         LEFT JOIN roles rl ON rl.id = u.role_id
         WHERE u.tenant_id = $1 AND u.username = $2 AND u.status = 'Active'`,
        [req.auth.tenantId, cleanUser, req.auth.activeBranchId]
      );
      const target = r.rows[0];
      if (!target || !(await verifyUserSecret(target, pin))) {
        recordAuthFailure(limitKey);
        return { error: 'Incorrect PIN/Pattern or user not assigned to this branch.', status: 401 };
      }
      clearAuthFailures(limitKey);
      const roleName = target.role_name || 'Cashier';
      const accessToken = signAccessToken({
        sub: target.id,
        tenant_id: req.auth.tenantId,
        active_branch_id: req.auth.activeBranchId,
        role_ids: target.role_id ? [target.role_id] : [],
        role: roleName,
        terminal_id: req.auth.terminalId,
        scope: target.role_scope || 'branch'
      });
      await client.query(
        `INSERT INTO audit_logs (tenant_id, branch_id, actor_id, actor_role, request_id, action, details, ip_address)
         VALUES ($1,$2,$3,$4,$5,'CASHIER_SWITCH',$6,$7)`,
        [req.auth.tenantId, req.auth.activeBranchId, target.id, roleName, req.requestId, `Switched from ${req.auth.username} to ${target.username}`, clientIp(req)]
      );
      return {
        ok: true,
        accessToken,
        user: {
          id: target.id,
          username: target.username,
          fullName: target.full_name,
          role: roleName,
          activeBranchId: req.auth.activeBranchId
        }
      };
    });
    if (out.error) return sendError(res, out.status, out.error);
    res.json(out);
  } catch (err) {
    return sendError(res, 500, 'Cashier switch failed.');
  }
});

// POST /api/v2/auth/pin-override — Manager PIN/Pattern approval for sensitive POS actions
router.post('/pin-override', authenticate, async (req, res) => {
  const { managerUsername, pin, action, referenceId, reason } = req.body || {};
  const cleanMgr = String(managerUsername || '').trim().toLowerCase();
  if (!cleanMgr || !pin || !action) {
    return sendError(res, 400, 'managerUsername, pin/pattern, and action are required.');
  }
  const limitKey = `override:${req.auth.tenantId}:${cleanMgr}`;
  const rl = checkRateLimit(limitKey);
  if (rl.blocked) return sendError(res, 429, `Override locked. Retry in ${rl.retryAfterSec}s.`);

  try {
    const out = await withRLS({ isSuperAdmin: true }, async (client) => {
      const r = await client.query(
        `SELECT u.*, rl.name AS role_name
         FROM users u
         LEFT JOIN roles rl ON rl.id = u.role_id
         WHERE u.tenant_id = $1 AND u.username = $2 AND u.status = 'Active'`,
        [req.auth.tenantId, cleanMgr]
      );
      const mgr = r.rows[0];
      if (!mgr || !MANAGER_OVERRIDE_ROLES.has(mgr.role_name) || !(await verifyUserSecret(mgr, pin))) {
        recordAuthFailure(limitKey);
        return { error: 'Invalid Manager PIN/Pattern or insufficient role.', status: 403 };
      }
      clearAuthFailures(limitKey);
      await client.query(
        `INSERT INTO audit_logs (tenant_id, branch_id, actor_id, actor_role, approving_manager_id, request_id, action, details, ip_address)
         VALUES ($1,$2,$3,$4,$5,$6,'PIN_OVERRIDE',$7,$8)`,
        [
          req.auth.tenantId,
          req.auth.activeBranchId,
          req.auth.userId,
          req.auth.role,
          mgr.id,
          req.requestId,
          `${action}${referenceId ? ' ref=' + referenceId : ''}${reason ? ' reason=' + reason : ''}`,
          clientIp(req)
        ]
      );
      return {
        ok: true,
        approvedBy: { id: mgr.id, username: mgr.username, fullName: mgr.full_name, role: mgr.role_name },
        action
      };
    });
    if (out.error) return sendError(res, out.status, out.error);
    res.json(out);
  } catch (err) {
    return sendError(res, 500, 'PIN override verification failed.');
  }
});

// POST /api/v2/auth/refresh — Rotating opaque refresh token with reuse detection
router.post('/refresh', async (req, res) => {
  const { refreshToken } = req.body || {};
  if (!refreshToken) return sendError(res, 400, 'refreshToken is required.');

  try {
    const out = await withRLS({ isSuperAdmin: true }, async (client) => {
      const rot = await rotateRefreshToken(client, refreshToken);
      if (rot.error) {
        if (rot.reuseDetected && rot.row) {
          await client.query(
            `INSERT INTO audit_logs (tenant_id, actor_id, request_id, action, details, ip_address)
             VALUES ($1,$2,$3,'REFRESH_TOKEN_REUSE_REVOKED',$4,$5)`,
            [rot.row.tenant_id, rot.row.user_id, req.requestId, `Family ${rot.row.family_id} revoked`, clientIp(req)]
          );
        }
        return rot;
      }

      const uRes = await client.query(
        `SELECT u.*, r.name AS role_name, r.scope AS role_scope
         FROM users u LEFT JOIN roles r ON r.id = u.role_id
         WHERE u.id=$1 AND u.tenant_id=$2 AND u.status='Active'`,
        [rot.userId, rot.tenantId]
      );
      const user = uRes.rows[0];
      if (!user) return { error: 'User disabled.', status: 401 };

      const bRes = await client.query(
        'SELECT branch_id FROM user_branch_assignments WHERE user_id=$1 AND tenant_id=$2 LIMIT 1',
        [user.id, rot.tenantId]
      );
      const accessToken = signAccessToken({
        sub: user.id,
        tenant_id: rot.tenantId,
        active_branch_id: bRes.rows[0] ? bRes.rows[0].branch_id : null,
        role_ids: user.role_id ? [user.role_id] : [],
        role: user.role_name || 'Cashier',
        terminal_id: rot.terminalId,
        scope: user.role_scope || 'branch'
      });
      return { ok: true, accessToken, refreshToken: rot.next.rawToken };
    });

    if (out.error) return sendError(res, out.status || 401, out.error, out.reuseDetected ? 'TOKEN_REUSE' : 'REFRESH_FAILED');
    res.json(out);
  } catch (err) {
    return sendError(res, 500, 'Token refresh failed.');
  }
});

// POST /api/v2/auth/logout
router.post('/logout', authenticate, async (req, res) => {
  const { refreshToken } = req.body || {};
  try {
    await withRLS({ isSuperAdmin: true }, async (client) => {
      if (refreshToken) {
        const h = sha256(refreshToken);
        await client.query(
          'UPDATE refresh_tokens SET revoked_at=now() WHERE family_id IN (SELECT family_id FROM refresh_tokens WHERE token_hash=$1)',
          [h]
        );
      }
      if (req.auth.tenantId) {
        await client.query(
          `INSERT INTO audit_logs (tenant_id, branch_id, actor_id, actor_role, request_id, action, details, ip_address)
           VALUES ($1,$2,$3,$4,$5,'LOGOUT','User signed out',$6)`,
          [req.auth.tenantId, req.auth.activeBranchId, req.auth.userId, req.auth.role, req.requestId, clientIp(req)]
        );
      }
    });
    res.json({ ok: true });
  } catch (err) {
    return sendError(res, 500, 'Logout error.');
  }
});

module.exports = router;
