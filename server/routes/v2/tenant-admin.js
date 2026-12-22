'use strict';
const express = require('express');
const crypto = require('crypto');
const { withRLS } = require('../../db/rls');
const { sha256, hashPinOrPattern, validatePinOrPattern } = require('../../services/tokens');
const { invalidateUserPermissions, TENANT_WIDE_ROLES } = require('../../services/permissions');
const { authenticate, requirePermission, assertBranchAccess, rlsContextFor } = require('../../middleware/auth-rbac');
const { sendError } = require('../../middleware/request-id');

const router = express.Router();
router.use(authenticate);

// -----------------------------------------------------------------------------
// Branches
// -----------------------------------------------------------------------------
router.get('/branches', async (req, res) => {
  const branches = await withRLS(rlsContextFor(req, null), async (client) => {
    if (req.auth.isSuperAdmin || TENANT_WIDE_ROLES.has(req.auth.role)) {
      const r = await client.query('SELECT * FROM branches ORDER BY created_at ASC');
      return r.rows;
    }
    const r = await client.query('SELECT * FROM branches WHERE id = ANY($1::uuid[]) ORDER BY created_at ASC', [req.auth.assignedBranchIds]);
    return r.rows;
  });
  res.json({ ok: true, branches });
});

router.post('/branches', requirePermission('branches:manage:tenant'), async (req, res) => {
  const { code, name, city, phone, address } = req.body || {};
  if (!code || !name) return sendError(res, 400, 'Branch code and name are required.');
  try {
    const out = await withRLS({ isSuperAdmin: true }, async (client) => {
      const lim = await client.query(
        'SELECT t.branch_limit, (SELECT count(*)::int FROM branches b WHERE b.tenant_id=t.id) AS cur FROM tenants t WHERE t.id=$1',
        [req.auth.tenantId]
      );
      if (lim.rows[0] && lim.rows[0].cur >= lim.rows[0].branch_limit) {
        return { error: `Branch limit (${lim.rows[0].branch_limit}) reached for this tenant plan.`, status: 403 };
      }
      const bRes = await client.query(
        `INSERT INTO branches (tenant_id, code, name, city, phone, address, active)
         VALUES ($1,$2,$3,$4,$5,$6,true) RETURNING *`,
        [req.auth.tenantId, String(code).trim(), String(name).trim(), city || '', phone || '', address || '']
      );
      await client.query(
        'INSERT INTO branch_settings (tenant_id, branch_id, currency) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING',
        [req.auth.tenantId, bRes.rows[0].id, 'KWD']
      );
      return { ok: true, branch: bRes.rows[0] };
    });
    if (out.error) return sendError(res, out.status, out.error);
    res.status(201).json(out);
  } catch (err) {
    return sendError(res, 409, err.message || 'Branch code already exists.');
  }
});

// -----------------------------------------------------------------------------
// Branch Terminal Provisioning
// -----------------------------------------------------------------------------
router.post('/terminals', requirePermission('terminals:manage:tenant'), async (req, res) => {
  const { branchId, name } = req.body || {};
  if (!branchId || !name) return sendError(res, 400, 'branchId and terminal name are required.');
  const terminalId = 'term_' + crypto.randomBytes(6).toString('hex');
  const apiKey = crypto.randomBytes(24).toString('hex');

  const out = await withRLS({ isSuperAdmin: true }, async (client) => {
    const bChk = await client.query('SELECT id FROM branches WHERE id=$1 AND tenant_id=$2', [branchId, req.auth.tenantId]);
    if (!bChk.rows[0]) return { error: 'Branch not found in tenant.', status: 404 };

    const lim = await client.query(
      'SELECT t.terminal_limit, (SELECT count(*)::int FROM registers g WHERE g.tenant_id=t.id AND g.revoked_at IS NULL) AS cur FROM tenants t WHERE t.id=$1',
      [req.auth.tenantId]
    );
    if (lim.rows[0] && lim.rows[0].cur >= lim.rows[0].terminal_limit) {
      return { error: `Terminal limit (${lim.rows[0].terminal_limit}) reached.`, status: 403 };
    }

    const r = await client.query(
      `INSERT INTO registers (tenant_id, branch_id, terminal_id, name, api_key_hash, active)
       VALUES ($1,$2,$3,$4,$5,true) RETURNING id, tenant_id, branch_id, terminal_id, name, active, created_at`,
      [req.auth.tenantId, branchId, terminalId, String(name).trim(), sha256(apiKey)]
    );
    return { ok: true, terminal: r.rows[0], terminalApiKey: apiKey };
  });
  if (out.error) return sendError(res, out.status, out.error);
  res.status(201).json(out);
});

// -----------------------------------------------------------------------------
// Staff & Multi-Branch Role Assignments
// -----------------------------------------------------------------------------
router.get('/staff', requirePermission('staff:manage:branch'), async (req, res) => {
  const list = await withRLS(rlsContextFor(req, null), async (client) => {
    const r = await client.query(`
      SELECT u.id, u.username, u.full_name, u.email, u.phone, u.auth_type, u.status, u.hourly_rate,
             rl.name AS role,
             COALESCE(array_agg(uba.branch_id) FILTER (WHERE uba.branch_id IS NOT NULL), '{}') AS branch_ids
      FROM users u
      LEFT JOIN roles rl ON rl.id = u.role_id
      LEFT JOIN user_branch_assignments uba ON uba.user_id = u.id
      GROUP BY u.id, rl.name
      ORDER BY u.created_at DESC
    `);
    return r.rows;
  });
  res.json({ ok: true, staff: list });
});

router.post('/staff', requirePermission('staff:manage:branch'), async (req, res) => {
  const { username, fullName, email, phone, role, pin, authType, branchIds, hourlyRate } = req.body || {};
  const cleanUser = String(username || '').trim().toLowerCase();
  if (!cleanUser || !fullName) return sendError(res, 400, 'username and fullName are required.');
  const cred = validatePinOrPattern(pin, authType || 'pin');
  if (cred.error) return sendError(res, 400, cred.error);

  const assignList = Array.isArray(branchIds) && branchIds.length ? branchIds : [req.auth.activeBranchId].filter(Boolean);
  for (const bid of assignList) {
    if (!assertBranchAccess(req, res, bid)) return;
  }

  try {
    const created = await withRLS(rlsContextFor(req, null), async (client) => {
      const rlRes = await client.query('SELECT id, name FROM roles WHERE tenant_id=$1 AND name=$2', [req.auth.tenantId, role || 'Cashier']);
      const roleRow = rlRes.rows[0];
      if (!roleRow) return { error: `Unknown role: ${role}`, status: 400 };

      const h = hashPinOrPattern(cred.value);
      const uRes = await client.query(
        `INSERT INTO users (tenant_id, username, full_name, email, phone, pin_hash, pin_salt, pin_iter, auth_type, role_id, status, hourly_rate)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'Active',$11)
         RETURNING id, username, full_name, email, phone, auth_type, status, hourly_rate`,
        [req.auth.tenantId, cleanUser, String(fullName).trim(), email || null, phone || null, h.hash, h.salt, h.iter, cred.authType, roleRow.id, Number(hourlyRate) || 0]
      );
      const user = uRes.rows[0];
      for (const bid of assignList) {
        await client.query(
          'INSERT INTO user_branch_assignments (tenant_id, user_id, branch_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING',
          [req.auth.tenantId, user.id, bid]
        );
      }
      return { ok: true, staff: { ...user, role: roleRow.name, branchIds: assignList } };
    });
    if (created.error) return sendError(res, created.status, created.error);
    invalidateUserPermissions(`${req.auth.tenantId}:${created.staff.id}`);
    res.status(201).json(created);
  } catch (err) {
    return sendError(res, 409, err.message || 'Username already taken in this tenant.');
  }
});

// -----------------------------------------------------------------------------
// Products & Branch Price/Availability Overrides
// -----------------------------------------------------------------------------
router.get('/products', async (req, res) => {
  const branchId = assertBranchAccess(req, res, req.query.branchId || req.auth.activeBranchId);
  if (req.query.branchId && !branchId) return;

  const products = await withRLS(rlsContextFor(req, null), async (client) => {
    const r = await client.query(`
      SELECT p.id, p.sku, p.name, p.name_ar, p.category_name, p.cost,
             COALESCE(o.price_override, p.price) AS price,
             COALESCE(o.tax_override, p.tax_pct) AS tax_pct,
             COALESCE(o.available, p.available) AS available,
             COALESCE(il.quantity, 0) AS stock,
             p.sync_version
      FROM products p
      LEFT JOIN branch_product_overrides o ON o.product_id = p.id AND o.branch_id = $1
      LEFT JOIN inventory_levels il ON il.product_id = p.id AND il.branch_id = $1
      ORDER BY p.name ASC
    `, [branchId]);
    return r.rows;
  });
  res.json({ ok: true, branchId, products });
});

router.post('/products', requirePermission('products:manage:tenant'), async (req, res) => {
  const { sku, name, nameAr, categoryName, cost, price, taxPct } = req.body || {};
  if (!sku || !name) return sendError(res, 400, 'sku and name are required.');
  try {
    const product = await withRLS(rlsContextFor(req, null), async (client) => {
      const r = await client.query(
        `INSERT INTO products (tenant_id, sku, name, name_ar, category_name, cost, price, tax_pct)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
        [req.auth.tenantId, String(sku).trim(), String(name).trim(), nameAr || '', categoryName || 'Food', Number(cost) || 0, Number(price) || 0, Number(taxPct) || 0]
      );
      return r.rows[0];
    });
    res.status(201).json({ ok: true, product });
  } catch (err) {
    return sendError(res, 409, 'SKU already exists in this tenant.');
  }
});

router.put('/branches/:branchId/products/:productId/override', requirePermission('products:price_override:branch'), async (req, res) => {
  const branchId = assertBranchAccess(req, res, req.params.branchId);
  if (!branchId) return;
  const { priceOverride, taxOverride, available } = req.body || {};

  const override = await withRLS(rlsContextFor(req, branchId), async (client) => {
    const pChk = await client.query('SELECT id FROM products WHERE id=$1', [req.params.productId]);
    if (!pChk.rows[0]) return null;
    const r = await client.query(
      `INSERT INTO branch_product_overrides (tenant_id, branch_id, product_id, price_override, tax_override, available, sync_version, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,nextval('sync_version_seq'),now())
       ON CONFLICT (branch_id, product_id)
       DO UPDATE SET price_override=EXCLUDED.price_override, tax_override=EXCLUDED.tax_override, available=EXCLUDED.available, sync_version=nextval('sync_version_seq'), updated_at=now()
       RETURNING *`,
      [req.auth.tenantId, branchId, req.params.productId, priceOverride ?? null, taxOverride ?? null, available ?? null]
    );
    return r.rows[0];
  });
  if (!override) return sendError(res, 404, 'Product not found.');
  res.json({ ok: true, override });
});

// -----------------------------------------------------------------------------
// Branch-Scoped Orders Lookup (Returns 404 for cross-tenant, 403 for cross-branch)
// -----------------------------------------------------------------------------
router.get('/orders', async (req, res) => {
  const requestedBranch = req.query.branchId || req.auth.activeBranchId;
  const branchId = assertBranchAccess(req, res, requestedBranch);
  if (requestedBranch && !branchId) return;

  const orders = await withRLS(rlsContextFor(req, branchId), async (client) => {
    const r = await client.query(
      'SELECT * FROM orders WHERE ($1::uuid IS NULL OR branch_id=$1) ORDER BY created_at DESC LIMIT 200',
      [branchId]
    );
    return r.rows;
  });
  res.json({ ok: true, branchId, orders });
});

router.get('/orders/:orderId', async (req, res) => {
  const order = await withRLS(rlsContextFor(req, null), async (client) => {
    const r = await client.query('SELECT * FROM orders WHERE id=$1', [req.params.orderId]);
    return r.rows[0] || null;
  });
  // Anti-enumeration: 404 for missing or cross-tenant records
  if (!order) return sendError(res, 404, 'Order not found.', 'NOT_FOUND');
  if (!assertBranchAccess(req, res, order.branch_id)) return;
  res.json({ ok: true, order });
});

// -----------------------------------------------------------------------------
// Consolidated & Branch Reports
// -----------------------------------------------------------------------------
router.get('/reports/summary', requirePermission('reports:view:branch'), async (req, res) => {
  const requestedBranch = req.query.branchId || null;
  if (requestedBranch && !assertBranchAccess(req, res, requestedBranch)) return;

  const summary = await withRLS(rlsContextFor(req, requestedBranch), async (client) => {
    const allowedBranches = (req.auth.isSuperAdmin || TENANT_WIDE_ROLES.has(req.auth.role))
      ? null
      : req.auth.assignedBranchIds;
    const r = await client.query(`
      SELECT
        b.id AS branch_id,
        b.name AS branch_name,
        COUNT(o.id)::int AS order_count,
        COALESCE(SUM(CASE WHEN o.record_type='sale' AND o.status != 'Voided' THEN o.total ELSE 0 END), 0)::numeric(12,3) AS gross_sales,
        COALESCE(SUM(CASE WHEN o.record_type='refund' THEN o.total ELSE 0 END), 0)::numeric(12,3) AS refunds
      FROM branches b
      LEFT JOIN orders o ON o.branch_id = b.id
      WHERE ($1::uuid IS NULL OR b.id = $1)
        AND ($2::uuid[] IS NULL OR b.id = ANY($2::uuid[]))
      GROUP BY b.id, b.name
      ORDER BY b.name ASC
    `, [requestedBranch, allowedBranches]);
    return r.rows;
  });
  res.json({ ok: true, branches: summary });
});

module.exports = router;
