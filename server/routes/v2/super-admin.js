'use strict';
const express = require('express');
const bcrypt = require('bcryptjs');
const pool = require('../../db/pool');
const { withRLS } = require('../../db/rls');
const { signAccessToken, hashPinOrPattern, validatePinOrPattern } = require('../../services/tokens');
const { authenticate, requireSuperAdmin } = require('../../middleware/auth-rbac');
const { sendError } = require('../../middleware/request-id');

const router = express.Router();

function clientIp(req) {
  return (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').toString().split(',')[0].trim();
}

// POST /api/v2/super-admin/login
router.post('/login', async (req, res) => {
  const ident = String(req.body.username || req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!ident || !password) return sendError(res, 400, 'Username/email and password required.');
  const r = await pool.query('SELECT * FROM super_admins WHERE LOWER(email)=$1', [ident]);
  const row = r.rows[0];
  const ok = row && (await bcrypt.compare(password, row.password_hash));
  if (!ok) return sendError(res, 401, 'Incorrect username or password.');

  const accessToken = signAccessToken({ sub: row.email, role: 'Super Admin', scope: 'global' }, '4h');
  res.json({ ok: true, accessToken, username: row.email, email: row.email });
});

router.use(authenticate, requireSuperAdmin);


// POST /api/v2/super-admin/credentials — Reset Super Admin Username & Password
router.post('/credentials', async (req, res) => {
  const currentPassword = String(req.body.currentPassword || '');
  const rawNewUser = String(req.body.newUsername || req.body.newEmail || req.auth.userId || '').trim().toLowerCase();
  const newPassword = String(req.body.newPassword || '');

  if (!currentPassword) return sendError(res, 400, 'Current password is required.');
  if (!rawNewUser || !/^[a-z0-9._@+-]{3,100}$/.test(rawNewUser)) {
    return sendError(res, 400, 'New username/email must be at least 3 valid characters.');
  }
  if (newPassword && newPassword.length < 8) {
    return sendError(res, 400, 'New password must be at least 8 characters.');
  }

  const r = await pool.query('SELECT * FROM super_admins WHERE LOWER(email)=$1', [String(req.auth.userId).toLowerCase()]);
  const cur = r.rows[0];
  if (!cur || !(await bcrypt.compare(currentPassword, cur.password_hash))) {
    return sendError(res, 401, 'Current password is incorrect.');
  }
  const nextHash = newPassword ? await bcrypt.hash(newPassword, 12) : cur.password_hash;
  await pool.query(
    'UPDATE super_admins SET email=$1, password_hash=$2, credentials_customized=true WHERE id=$3',
    [rawNewUser, nextHash, cur.id]
  );
  const accessToken = signAccessToken({ sub: rawNewUser, role: 'Super Admin', scope: 'global' }, '4h');
  res.json({ ok: true, username: rawNewUser, accessToken });
});

// GET /api/v2/super-admin/telemetry — Cross-tenant aggregate health (zero customer PII)
router.get('/telemetry', async (req, res) => {
  const data = await withRLS({ isSuperAdmin: true }, async (client) => {
    const q = await client.query(`
      SELECT
        (SELECT count(*)::int FROM tenants WHERE status != 'deleted') AS total_tenants,
        (SELECT count(*)::int FROM tenants WHERE status = 'active') AS active_tenants,
        (SELECT count(*)::int FROM tenants WHERE status = 'suspended') AS suspended_tenants,
        (SELECT count(*)::int FROM branches WHERE active = true) AS active_branches,
        (SELECT count(*)::int FROM registers WHERE active = true AND revoked_at IS NULL) AS active_terminals,
        (SELECT count(*)::int FROM sync_outbox WHERE status = 'pending') AS pending_sync_events,
        (SELECT count(*)::int FROM sync_outbox WHERE status = 'dlq') AS dlq_sync_events,
        (SELECT count(*)::int FROM orders WHERE created_at > now() - interval '24 hours') AS orders_last_24h
    `);
    return q.rows[0];
  });
  res.json({ ok: true, telemetry: data });
});

// GET /api/v2/super-admin/tenants
router.get('/tenants', async (req, res) => {
  const tenants = await withRLS({ isSuperAdmin: true }, async (client) => {
    const r = await client.query(`
      SELECT t.*,
             (SELECT count(*)::int FROM branches b WHERE b.tenant_id = t.id) AS branch_count,
             (SELECT count(*)::int FROM registers g WHERE g.tenant_id = t.id AND g.revoked_at IS NULL) AS terminal_count,
             (SELECT count(*)::int FROM users u WHERE u.tenant_id = t.id) AS user_count,
             (SELECT count(*)::int FROM orders o WHERE o.tenant_id = t.id) AS order_count
      FROM tenants t
      WHERE t.status != 'deleted'
      ORDER BY t.created_at DESC
    `);
    return r.rows;
  });
  res.json({ ok: true, tenants });
});

// POST /api/v2/super-admin/tenants — Provision a new Tenant + default Branch + Tenant Owner
router.post('/tenants', async (req, res) => {
  const { name, nameAr, plan, branchLimit, terminalLimit, defaultBranchName, ownerName, ownerUsername, ownerPin, ownerAuthType } = req.body || {};
  if (!name || !String(name).trim()) return sendError(res, 400, 'Tenant name is required.');

  let cred = null;
  if (ownerUsername) {
    cred = validatePinOrPattern(ownerPin || '123456', ownerAuthType || 'pin');
    if (cred.error) return sendError(res, 400, cred.error);
  }

  try {
    const created = await withRLS({ isSuperAdmin: true }, async (client) => {
      const tRes = await client.query(
        `INSERT INTO tenants (name, name_ar, plan, branch_limit, terminal_limit)
         VALUES ($1,$2,$3,$4,$5) RETURNING *`,
        [String(name).trim(), nameAr || name, plan || 'standard', Number(branchLimit) || 20, Number(terminalLimit) || 50]
      );
      const tenant = tRes.rows[0];

      const bRes = await client.query(
        `INSERT INTO branches (tenant_id, code, name, active) VALUES ($1,'br-1',$2,true) RETURNING *`,
        [tenant.id, String(defaultBranchName || (tenant.name + ' — Main Branch')).trim()]
      );
      const branch = bRes.rows[0];
      await client.query('INSERT INTO branch_settings (tenant_id, branch_id, currency) VALUES ($1,$2,$3)', [tenant.id, branch.id, 'KWD']);

      const roleRows = await client.query(
        `INSERT INTO roles (tenant_id, name, scope, is_system)
         SELECT $1, r.name, r.scope, true
         FROM (VALUES
           ('Tenant Owner','tenant'),
           ('Regional Manager','assigned_branches'),
           ('Branch Manager','branch'),
           ('Cashier','branch'),
           ('Inventory Clerk','branch'),
           ('Accountant','assigned_branches')
         ) AS r(name, scope)
         RETURNING *`,
        [tenant.id]
      );
      const ownerRole = roleRows.rows.find((r) => r.name === 'Tenant Owner');

      let owner = null;
      if (ownerUsername && cred) {
        const cleanU = String(ownerUsername).trim().toLowerCase();
        const h = hashPinOrPattern(cred.value);
        const uRes = await client.query(
          `INSERT INTO users (tenant_id, username, full_name, pin_hash, pin_salt, pin_iter, auth_type, role_id, status)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'Active')
           RETURNING id, username, full_name, auth_type, status`,
          [tenant.id, cleanU, String(ownerName || cleanU).trim(), h.hash, h.salt, h.iter, cred.authType, ownerRole.id]
        );
        owner = uRes.rows[0];
        await client.query(
          'INSERT INTO user_branch_assignments (tenant_id, user_id, branch_id) VALUES ($1,$2,$3)',
          [tenant.id, owner.id, branch.id]
        );
      }

      await client.query(
        `INSERT INTO audit_logs (tenant_id, branch_id, actor_id, actor_role, request_id, action, details, ip_address)
         VALUES ($1,$2,$3,'Super Admin',$4,'TENANT_CREATED',$5,$6)`,
        [tenant.id, branch.id, req.auth.userId, req.requestId, `${tenant.name} (plan=${tenant.plan})`, clientIp(req)]
      );

      return { tenant, defaultBranch: branch, owner };
    });
    res.status(201).json({ ok: true, ...created });
  } catch (err) {
    return sendError(res, 500, err.message || 'Could not create tenant.');
  }
});

// PATCH /api/v2/super-admin/tenants/:tenantId — Update plan, limits, flags, suspend/soft-delete
router.patch('/tenants/:tenantId', async (req, res) => {
  const { status, suspendReason, plan, branchLimit, terminalLimit, featureFlags } = req.body || {};
  const updated = await withRLS({ isSuperAdmin: true }, async (client) => {
    const cur = await client.query('SELECT * FROM tenants WHERE id=$1', [req.params.tenantId]);
    if (!cur.rows[0]) return null;
    const t = cur.rows[0];
    const nextStatus = ['active', 'suspended', 'deleted'].includes(status) ? status : t.status;
    const r = await client.query(
      `UPDATE tenants
       SET status=$1,
           suspend_reason=$2,
           plan=$3,
           branch_limit=$4,
           terminal_limit=$5,
           feature_flags=$6,
           deleted_at=CASE WHEN $1='deleted' THEN COALESCE(deleted_at, now()) ELSE NULL END,
           updated_at=now()
       WHERE id=$7 RETURNING *`,
      [
        nextStatus,
        suspendReason !== undefined ? suspendReason : t.suspend_reason,
        plan || t.plan,
        branchLimit !== undefined ? Number(branchLimit) : t.branch_limit,
        terminalLimit !== undefined ? Number(terminalLimit) : t.terminal_limit,
        featureFlags && typeof featureFlags === 'object' ? featureFlags : t.feature_flags,
        req.params.tenantId
      ]
    );
    await client.query(
      `INSERT INTO audit_logs (tenant_id, actor_id, actor_role, request_id, action, details, ip_address)
       VALUES ($1,$2,'Super Admin',$3,'TENANT_UPDATED',$4,$5)`,
      [req.params.tenantId, req.auth.userId, req.requestId, `status=${nextStatus} plan=${r.rows[0].plan}`, clientIp(req)]
    );
    return r.rows[0];
  });
  if (!updated) return sendError(res, 404, 'Tenant not found.');
  res.json({ ok: true, tenant: updated });
});

// POST /api/v2/super-admin/impersonate — Controlled 15-min Tenant Admin impersonation
router.post('/impersonate', async (req, res) => {
  const { tenantId, reason, ticketId } = req.body || {};
  if (!tenantId) return sendError(res, 400, 'tenantId is required.');
  if (!reason || String(reason).trim().length < 5) {
    return sendError(res, 400, 'A mandatory impersonation reason (5+ chars) is required.', 'REASON_REQUIRED');
  }

  const out = await withRLS({ isSuperAdmin: true }, async (client) => {
    const tRes = await client.query('SELECT * FROM tenants WHERE id=$1 AND status != $2', [tenantId, 'deleted']);
    if (!tRes.rows[0]) return { error: 'Tenant not found.', status: 404 };

    const uRes = await client.query(
      `SELECT u.id, u.username, u.full_name, r.id AS role_id, r.name AS role_name
       FROM users u
       JOIN roles r ON r.id = u.role_id
       WHERE u.tenant_id=$1 AND r.name='Tenant Owner' AND u.status='Active'
       ORDER BY u.created_at ASC LIMIT 1`,
      [tenantId]
    );
    const owner = uRes.rows[0];
    if (!owner) return { error: 'No active Tenant Owner found to impersonate.', status: 404 };

    const bRes = await client.query('SELECT id FROM branches WHERE tenant_id=$1 ORDER BY created_at ASC LIMIT 1', [tenantId]);
    const activeBranchId = bRes.rows[0] ? bRes.rows[0].id : null;

    const token = signAccessToken({
      sub: owner.id,
      tenant_id: tenantId,
      active_branch_id: activeBranchId,
      role_ids: [owner.role_id],
      role: 'Tenant Owner',
      scope: 'tenant',
      impersonated_by: req.auth.userId,
      impersonation_reason: String(reason).trim()
    }, '15m');

    await client.query(
      `INSERT INTO audit_logs (tenant_id, branch_id, actor_id, actor_role, impersonated_by, request_id, action, details, ip_address)
       VALUES ($1,$2,$3,'Tenant Owner',$4,$5,'SUPER_ADMIN_IMPERSONATE',$6,$7)`,
      [
        tenantId,
        activeBranchId,
        owner.id,
        req.auth.userId,
        req.requestId,
        `reason=${String(reason).trim()}${ticketId ? ' ticket=' + String(ticketId).trim() : ''}`,
        clientIp(req)
      ]
    );

    return { ok: true, accessToken: token, expiresInSeconds: 900, impersonatedUser: owner, tenant: tRes.rows[0] };
  });

  if (out.error) return sendError(res, out.status, out.error);
  res.json(out);
});

// POST /api/v2/super-admin/tenants/:tenantId/terminals/:terminalId/revoke
router.post('/tenants/:tenantId/terminals/:terminalId/revoke', async (req, res) => {
  const revoked = await withRLS({ isSuperAdmin: true }, async (client) => {
    const r = await client.query(
      'UPDATE registers SET active=false, revoked_at=now() WHERE tenant_id=$1 AND terminal_id=$2 RETURNING *',
      [req.params.tenantId, req.params.terminalId]
    );
    if (!r.rows[0]) return null;
    await client.query(
      `INSERT INTO audit_logs (tenant_id, branch_id, actor_id, actor_role, request_id, action, details, ip_address)
       VALUES ($1,$2,$3,'Super Admin',$4,'TERMINAL_REVOKED',$5,$6)`,
      [req.params.tenantId, r.rows[0].branch_id, req.auth.userId, req.requestId, req.params.terminalId, clientIp(req)]
    );
    return r.rows[0];
  });
  if (!revoked) return sendError(res, 404, 'Terminal not found.');
  res.json({ ok: true, terminal: revoked });
});

// GET /api/v2/super-admin/audit-logs
router.get('/audit-logs', async (req, res) => {
  const entries = await withRLS({ isSuperAdmin: true }, async (client) => {
    const r = await client.query('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 200');
    return r.rows;
  });
  res.json({ ok: true, entries });
});

module.exports = router;
