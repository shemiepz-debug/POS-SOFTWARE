'use strict';
const express = require('express');
const { withRLS } = require('../../db/rls');
const { authenticate, requirePermission, assertBranchAccess, rlsContextFor } = require('../../middleware/auth-rbac');
const { sendError } = require('../../middleware/request-id');
const realtime = require('../../services/realtime');

const router = express.Router();
router.use(authenticate);

// Prevent browser/WebView caching of sync endpoints
router.use((req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  next();
});

const MAX_BATCH = 100;

async function applyOutboxEvent(client, tenantId, branchId, userId, terminalId, ev) {
  const { idempotencyKey, entityType, payload } = ev;
  if (!idempotencyKey || !entityType || !payload || typeof payload !== 'object') {
    throw new Error('Malformed outbox event: missing idempotencyKey, entityType, or payload.');
  }

  // Idempotency guard: UNIQUE (tenant_id, idempotency_key)
  const dup = await client.query(
    'SELECT id, status, sync_version FROM sync_outbox WHERE tenant_id=$1 AND idempotency_key=$2',
    [tenantId, idempotencyKey]
  );
  if (dup.rows[0]) {
    return { status: 'duplicate', syncVersion: Number(dup.rows[0].sync_version || 0) };
  }

  const seqRes = await client.query("SELECT nextval('sync_version_seq') AS v");
  const syncVer = Number(seqRes.rows[0].v);

  if (entityType === 'order.create') {
    const receipt = String(payload.receiptNumber || payload.id || idempotencyKey).slice(0, 80);
    const items = Array.isArray(payload.items) ? payload.items : [];
    const oRes = await client.query(
      `INSERT INTO orders (
         tenant_id, branch_id, receipt_number, record_type, salesperson, customer_name,
         payment_method, status, subtotal, discount, tax, tip, total, paid_amount,
         terminal_id, idempotency_key, sync_version, created_at
       ) VALUES ($1,$2,$3,'sale',$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,COALESCE($17::timestamptz, now()))
       RETURNING id`,
      [
        tenantId, branchId, receipt,
        payload.salesperson || '', payload.customerName || 'Walk-in Customer',
        payload.paymentMethod || 'Cash', payload.status || 'Paid',
        Number(payload.subtotal) || 0, Number(payload.discount) || 0,
        Number(payload.tax) || 0, Number(payload.tip) || 0,
        Number(payload.total) || 0, Number(payload.paidAmount) || 0,
        terminalId, idempotencyKey, syncVer, payload.createdAt || null
      ]
    );
    const orderId = oRes.rows[0].id;

    for (const it of items) {
      const qty = Number(it.qty || 1);
      await client.query(
        `INSERT INTO order_items (tenant_id, branch_id, order_id, product_id, name, qty, unit_price, unit_cost, sides)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [tenantId, branchId, orderId, it.productId || null, String(it.name || 'Item'), qty, Number(it.unitPrice || it.price || 0), Number(it.unitCost || it.cost || 0), JSON.stringify(it.sides || [])]
      );
      // Atomic delta stock deduction (never overwrites absolute stock counts)
      if (it.productId) {
        await client.query(
          `INSERT INTO inventory_levels (tenant_id, branch_id, product_id, quantity, sync_version, updated_at)
           VALUES ($1,$2,$3,$4,$5,now())
           ON CONFLICT (branch_id, product_id)
           DO UPDATE SET quantity = inventory_levels.quantity + EXCLUDED.quantity, sync_version = $5, updated_at = now()`,
          [tenantId, branchId, it.productId, -Math.abs(qty), syncVer]
        );
        await client.query(
          `INSERT INTO inventory_ledger (tenant_id, branch_id, product_id, delta_qty, reason, ref_id, created_by)
           VALUES ($1,$2,$3,$4,'sale',$5,$6)`,
          [tenantId, branchId, it.productId, -Math.abs(qty), receipt, userId]
        );
      }
    }

    await client.query(
      `INSERT INTO payments (tenant_id, branch_id, order_id, method, amount, idempotency_key)
       VALUES ($1,$2,$3,$4,$5,$6)`,
      [tenantId, branchId, orderId, payload.paymentMethod || 'Cash', Number(payload.paidAmount || payload.total || 0), `${idempotencyKey}:pay`]
    );
  } else if (entityType === 'order.refund' || entityType === 'order.void') {
    const recType = entityType === 'order.refund' ? 'refund' : 'void';
    const receipt = String(payload.receiptNumber || `${recType.toUpperCase()}-${Date.now()}`).slice(0, 80);
    await client.query(
      `INSERT INTO orders (
         tenant_id, branch_id, receipt_number, record_type, parent_order_id, salesperson,
         customer_name, payment_method, status, total, paid_amount, terminal_id, idempotency_key, sync_version
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
      [
        tenantId, branchId, receipt, recType, payload.parentOrderId || null,
        payload.salesperson || '', payload.customerName || 'Walk-in Customer',
        payload.paymentMethod || 'Cash', recType === 'refund' ? 'Returned' : 'Voided',
        -Math.abs(Number(payload.total) || 0), -Math.abs(Number(payload.total) || 0),
        terminalId, idempotencyKey, syncVer
      ]
    );
    const items = Array.isArray(payload.items) ? payload.items : [];
    for (const it of items) {
      const qty = Math.abs(Number(it.qty || 1));
      if (it.productId) {
        await client.query(
          `INSERT INTO inventory_levels (tenant_id, branch_id, product_id, quantity, sync_version, updated_at)
           VALUES ($1,$2,$3,$4,$5,now())
           ON CONFLICT (branch_id, product_id)
           DO UPDATE SET quantity = inventory_levels.quantity + EXCLUDED.quantity, sync_version = $5, updated_at = now()`,
          [tenantId, branchId, it.productId, qty, syncVer]
        );
        await client.query(
          `INSERT INTO inventory_ledger (tenant_id, branch_id, product_id, delta_qty, reason, ref_id, created_by)
           VALUES ($1,$2,$3,$4,$5,$6,$7)`,
          [tenantId, branchId, it.productId, qty, recType, receipt, userId]
        );
      }
    }
  } else if (entityType === 'inventory.adjust') {
    const delta = Number(payload.deltaQty);
    if (!payload.productId || Number.isNaN(delta)) throw new Error('inventory.adjust requires productId and numeric deltaQty.');
    await client.query(
      `INSERT INTO inventory_levels (tenant_id, branch_id, product_id, quantity, sync_version, updated_at)
       VALUES ($1,$2,$3,$4,$5,now())
       ON CONFLICT (branch_id, product_id)
       DO UPDATE SET quantity = inventory_levels.quantity + EXCLUDED.quantity, sync_version = $5, updated_at = now()`,
      [tenantId, branchId, payload.productId, delta, syncVer]
    );
    await client.query(
      `INSERT INTO inventory_ledger (tenant_id, branch_id, product_id, delta_qty, reason, ref_id, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [tenantId, branchId, payload.productId, delta, payload.reason || 'adjustment', payload.refId || idempotencyKey, userId]
    );
  } else {
    throw new Error(`Unsupported entityType: ${entityType}`);
  }

  await client.query(
    `INSERT INTO sync_outbox (tenant_id, branch_id, terminal_id, idempotency_key, entity_type, payload, status, sync_version, client_ts, processed_at)
     VALUES ($1,$2,$3,$4,$5,$6,'applied',$7,COALESCE($8::timestamptz, now()),now())`,
    [tenantId, branchId, terminalId, idempotencyKey, entityType, JSON.stringify(payload), syncVer, ev.clientTimestamp || null]
  );

  return { status: 'applied', syncVersion: syncVer };
}

// POST /api/v2/sync/outbox — Bounded batch ingestion with idempotency & DLQ routing
router.post('/outbox', async (req, res) => {
  const events = Array.isArray(req.body && req.body.events) ? req.body.events : [];
  if (events.length === 0) return sendError(res, 400, 'events array is required.');
  if (events.length > MAX_BATCH) return sendError(res, 400, `Batch size exceeds limit (${MAX_BATCH}).`);

  const branchId = assertBranchAccess(req, res, req.body.branchId || req.auth.activeBranchId);
  if (!branchId) return;

  const terminalId = String(req.auth.terminalId || req.body.terminalId || 'web-pos').slice(0, 80);
  const results = [];
  let maxSyncVersion = 0;

  for (const ev of events) {
    try {
      const r = await withRLS(rlsContextFor(req, branchId), (client) =>
        applyOutboxEvent(client, req.auth.tenantId, branchId, req.auth.userId, terminalId, ev)
      );
      if (r.syncVersion > maxSyncVersion) maxSyncVersion = r.syncVersion;
      results.push({ idempotencyKey: ev.idempotencyKey, ...r });
    } catch (err) {
      // Route unrecoverable event to Dead-Letter Queue (DLQ) without aborting the batch
      try {
        await withRLS(rlsContextFor(req, branchId), async (client) => {
          await client.query(
            `INSERT INTO sync_outbox (tenant_id, branch_id, terminal_id, idempotency_key, entity_type, payload, status, error_message, client_ts)
             VALUES ($1,$2,$3,$4,$5,$6,'dlq',$7,COALESCE($8::timestamptz, now()))
             ON CONFLICT (tenant_id, idempotency_key) DO NOTHING`,
            [
              req.auth.tenantId, branchId, terminalId,
              String(ev.idempotencyKey || ('dlq_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7))),
              String(ev.entityType || 'unknown'),
              JSON.stringify(ev.payload || {}),
              String(err.message || err).slice(0, 500),
              ev.clientTimestamp || null
            ]
          );
        });
      } catch (_) {}
      results.push({ idempotencyKey: ev.idempotencyKey, status: 'dlq', error: err.message });
    }
  }

  if (maxSyncVersion > 0) {
    realtime.broadcastChannel(`${req.auth.tenantId}:${branchId}`, 'sync_update', {
      tenantId: req.auth.tenantId,
      branchId,
      syncVersion: maxSyncVersion,
      updatedBy: terminalId
    });
  }

  res.json({ ok: true, branchId, latestSyncVersion: maxSyncVersion, results });
});

// GET /api/v2/sync/delta?cursor=0&limit=100 — Cursor-based monotonic delta pull
router.get('/delta', async (req, res) => {
  const branchId = assertBranchAccess(req, res, req.query.branchId || req.auth.activeBranchId);
  if (!branchId) return;

  const cursor = Math.max(0, Number(req.query.cursor || 0));
  const limit = Math.min(200, Math.max(1, Number(req.query.limit || 100)));

  const delta = await withRLS(rlsContextFor(req, branchId), async (client) => {
    const [products, overrides, inventory, orders, customers] = await Promise.all([
      client.query('SELECT * FROM products WHERE sync_version > $1 ORDER BY sync_version ASC LIMIT $2', [cursor, limit]),
      client.query('SELECT * FROM branch_product_overrides WHERE branch_id=$1 AND sync_version > $2 ORDER BY sync_version ASC LIMIT $3', [branchId, cursor, limit]),
      client.query('SELECT * FROM inventory_levels WHERE branch_id=$1 AND sync_version > $2 ORDER BY sync_version ASC LIMIT $3', [branchId, cursor, limit]),
      client.query('SELECT * FROM orders WHERE branch_id=$1 AND sync_version > $2 ORDER BY sync_version ASC LIMIT $3', [branchId, cursor, limit]),
      client.query('SELECT * FROM customers WHERE sync_version > $1 ORDER BY sync_version ASC LIMIT $2', [cursor, limit])
    ]);

    const allVersions = [
      ...products.rows, ...overrides.rows, ...inventory.rows, ...orders.rows, ...customers.rows
    ].map((r) => Number(r.sync_version || 0));
    const nextCursor = allVersions.length ? Math.max(...allVersions) : cursor;

    return {
      cursor,
      nextCursor,
      hasMore: products.rows.length === limit || orders.rows.length === limit || inventory.rows.length === limit,
      changes: {
        products: products.rows,
        branchProductOverrides: overrides.rows,
        inventoryLevels: inventory.rows,
        orders: orders.rows,
        customers: customers.rows
      }
    };
  });

  res.json({ ok: true, branchId, ...delta });
});

// GET /api/v2/sync/events — Scoped SSE stream for tenantId:branchId
router.get('/events', (req, res) => {
  const branchId = assertBranchAccess(req, res, req.query.branchId || req.auth.activeBranchId);
  if (!branchId) return;

  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  if (typeof res.flushHeaders === 'function') res.flushHeaders();

  const channel = `${req.auth.tenantId}:${branchId}`;
  const unsub = realtime.subscribeChannel(channel, res, { userId: req.auth.userId, terminalId: req.auth.terminalId });
  res.write(`event: ready\ndata: ${JSON.stringify({ channel, connectedAt: new Date().toISOString() })}\n\n`);

  const keepAlive = setInterval(() => {
    try { res.write(': ping\n\n'); } catch (_) {}
  }, 20000);

  req.on('close', () => {
    clearInterval(keepAlive);
    unsub();
  });
});

// GET /api/v2/sync/dlq — Admin DLQ inspection
router.get('/dlq', requirePermission('sync:dlq:tenant'), async (req, res) => {
  const rows = await withRLS(rlsContextFor(req, null), async (client) => {
    const r = await client.query(
      "SELECT * FROM sync_outbox WHERE status='dlq' ORDER BY client_ts DESC LIMIT 100"
    );
    return r.rows;
  });
  res.json({ ok: true, items: rows });
});

module.exports = router;
