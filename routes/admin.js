'use strict';
const express = require('express');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const pool = require('../db/pool');
const { signAdminToken, requireAdmin } = require('./auth-helpers');

const router = express.Router();

router.post('/login', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!email || !password) return res.status(400).json({ error: 'Email and password required.' });
  const r = await pool.query('SELECT * FROM super_admins WHERE email=$1', [email]);
  const row = r.rows[0];
  const ok = row && (await bcrypt.compare(password, row.password_hash));
  if (!ok) return res.status(401).json({ error: 'Incorrect email or password.' });
  res.json({ token: signAdminToken(email) });
});

router.use(requireAdmin);

async function audit(adminEmail, action, shopId, details) {
  await pool.query('INSERT INTO admin_audit_log (admin_email, action, shop_id, details) VALUES ($1,$2,$3,$4)', [adminEmail, action, shopId || null, details || null]);
}

// List every shop with a light summary - never the full data blob (keeps this endpoint fast and avoids
// pulling potentially large JSON across the wire just to render a table).
router.get('/shops', async (req, res) => {
  const r = await pool.query(`
    SELECT id, name, suspended, suspend_reason, force_update, created_at, updated_at, last_synced_at,
           jsonb_array_length(COALESCE(data->'sales','[]'::jsonb)) AS sales_count,
           jsonb_array_length(COALESCE(data->'products','[]'::jsonb)) AS product_count
    FROM shops ORDER BY created_at DESC`);
  res.json({ shops: r.rows });
});

router.post('/shops/:id/suspend', async (req, res) => {
  const { suspended, reason } = req.body;
  const r = await pool.query('UPDATE shops SET suspended=$1, suspend_reason=$2 WHERE id=$3 RETURNING id,name,suspended', [!!suspended, reason || null, req.params.id]);
  if (!r.rows[0]) return res.status(404).json({ error: 'Shop not found.' });
  await audit(req.adminEmail, suspended ? 'SUSPEND' : 'UNSUSPEND', req.params.id, reason || '');
  res.json({ ok: true, shop: r.rows[0] });
});

router.post('/shops/:id/force-update', async (req, res) => {
  const { forceUpdate } = req.body;
  const r = await pool.query('UPDATE shops SET force_update=$1 WHERE id=$2 RETURNING id,name,force_update', [!!forceUpdate, req.params.id]);
  if (!r.rows[0]) return res.status(404).json({ error: 'Shop not found.' });
  await audit(req.adminEmail, forceUpdate ? 'FORCE_UPDATE_ON' : 'FORCE_UPDATE_OFF', req.params.id, '');
  res.json({ ok: true, shop: r.rows[0] });
});

router.delete('/shops/:id', async (req, res) => {
  const r = await pool.query('DELETE FROM shops WHERE id=$1 RETURNING id,name', [req.params.id]);
  if (!r.rows[0]) return res.status(404).json({ error: 'Shop not found.' });
  await audit(req.adminEmail, 'DELETE_SHOP', req.params.id, r.rows[0].name);
  res.json({ ok: true });
});

router.get('/audit-log', async (req, res) => {
  const r = await pool.query('SELECT * FROM admin_audit_log ORDER BY created_at DESC LIMIT 200');
  res.json({ entries: r.rows });
});

module.exports = router;
