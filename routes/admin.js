'use strict';
const express = require('express');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const pool = require('../db/pool');
const { signAdminToken, requireAdmin } = require('./auth-helpers');
const realtime = require('../services/realtime');

const router = express.Router();

const ALLOWED_ROLES = ['Admin', 'Manager', 'Purchase Manager', 'Cashier'];

// Matches web/index.html PBKDF2-SHA256 hashing (ws = 310000 iterations)
function hashStaffCredential(secretValue) {
  const salt = crypto.randomBytes(16).toString('hex');
  const iter = 310000;
  const passHash = crypto.pbkdf2Sync(String(secretValue), salt, iter, 32, 'sha256').toString('hex');
  return { salt, iter, passHash };
}

function validateShopCredential(val, authType) {
  const s = String(val || '').trim();
  const isPat = authType === 'pattern' || s.startsWith('pat:');
  if (isPat) {
    if (!/^pat:[0-8](-[0-8]){3,8}$/.test(s)) {
      return { error: 'Pattern must connect at least 4 dots on the 3x3 grid.' };
    }
    const pts = s.slice(4).split('-');
    if (new Set(pts).size !== pts.length || pts.length < 4) {
      return { error: 'Pattern must connect at least 4 distinct dots.' };
    }
    return { ok: true, authType: 'pattern', value: s };
  }
  if (!/^\d{6}$/.test(s)) {
    return { error: 'PIN must be exactly 6 digits (numbers only, e.g. 123456).' };
  }
  return { ok: true, authType: 'pin', value: s };
}

function stripSecrets(emp) {
  if (!emp || typeof emp !== 'object') return emp;
  const { passHash, salt, iter, ...safe } = emp;
  return safe;
}

router.post('/login', async (req, res) => {
  const ident = String(req.body.username || req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!ident || !password) return res.status(400).json({ error: 'Username/email and password required.' });
  const r = await pool.query('SELECT * FROM super_admins WHERE LOWER(email)=$1', [ident]);
  const row = r.rows[0];
  const ok = row && (await bcrypt.compare(password, row.password_hash));
  if (!ok) return res.status(401).json({ error: 'Incorrect username or password.' });
  res.json({ token: signAdminToken(row.email), username: row.email });
});

router.use(requireAdmin);

async function audit(adminEmail, action, shopId, details) {
  await pool.query(
    'INSERT INTO admin_audit_log (admin_email, action, shop_id, details) VALUES ($1,$2,$3,$4)',
    [adminEmail, action, shopId || null, details || null]
  );
}


// Reset / Change Super Admin Username & Password
router.post('/credentials', async (req, res) => {
  const currentPassword = String(req.body.currentPassword || '');
  const rawNewUser = String(req.body.newUsername || req.body.newEmail || req.adminEmail || '').trim().toLowerCase();
  const newPassword = String(req.body.newPassword || '');

  if (!currentPassword) return res.status(400).json({ error: 'Current password is required.' });
  if (!rawNewUser || !/^[a-z0-9._@+-]{3,100}$/.test(rawNewUser)) {
    return res.status(400).json({ error: 'New username/email must be at least 3 valid characters.' });
  }
  if (newPassword && newPassword.length < 8) {
    return res.status(400).json({ error: 'New password must be at least 8 characters.' });
  }

  const r = await pool.query('SELECT * FROM super_admins WHERE LOWER(email)=$1', [req.adminEmail.toLowerCase()]);
  const cur = r.rows[0];
  if (!cur || !(await bcrypt.compare(currentPassword, cur.password_hash))) {
    return res.status(401).json({ error: 'Current password is incorrect.' });
  }

  if (rawNewUser !== cur.email.toLowerCase()) {
    const dup = await pool.query('SELECT id FROM super_admins WHERE LOWER(email)=$1 AND id != $2', [rawNewUser, cur.id]);
    if (dup.rows.length > 0) return res.status(409).json({ error: 'That username/email is already in use.' });
  }

  const nextHash = newPassword ? await bcrypt.hash(newPassword, 12) : cur.password_hash;
  await pool.query(
    'UPDATE super_admins SET email=$1, password_hash=$2, credentials_customized=true WHERE id=$3',
    [rawNewUser, nextHash, cur.id]
  );
  await audit(rawNewUser, 'CREDENTIALS_RESET', null, `Super Admin updated (${cur.email} -> ${rawNewUser}${newPassword ? ', password changed' : ''})`);
  res.json({ ok: true, username: rawNewUser, token: signAdminToken(rawNewUser) });
});

router.get('/shops', async (req, res) => {
  const r = await pool.query(`
    SELECT id, name, suspended, suspend_reason, force_update, created_at, updated_at, last_synced_at,
           jsonb_array_length(COALESCE(data->'sales','[]'::jsonb)) AS sales_count,
           jsonb_array_length(COALESCE(data->'products','[]'::jsonb)) AS product_count,
           jsonb_array_length(COALESCE(data->'employees','[]'::jsonb)) AS staff_count
    FROM shops ORDER BY created_at DESC`);
  res.json({ shops: r.rows });
});

router.post('/shops/:id/suspend', async (req, res) => {
  const { suspended, reason } = req.body;
  const r = await pool.query(
    'UPDATE shops SET suspended=$1, suspend_reason=$2 WHERE id=$3 RETURNING id,name,suspended,suspend_reason,force_update,version',
    [!!suspended, reason || null, req.params.id]
  );
  if (!r.rows[0]) return res.status(404).json({ error: 'Shop not found.' });
  await audit(req.adminEmail, suspended ? 'SUSPEND' : 'UNSUSPEND', req.params.id, reason || '');
  realtime.broadcast(req.params.id, {
    version: Number(r.rows[0].version),
    updatedBy: 'super_admin',
    suspended: !!r.rows[0].suspended,
    suspendReason: r.rows[0].suspend_reason || '',
    forceUpdate: !!r.rows[0].force_update
  });
  res.json({ ok: true, shop: r.rows[0] });
});

router.post('/shops/:id/force-update', async (req, res) => {
  const { forceUpdate } = req.body;
  const r = await pool.query(
    'UPDATE shops SET force_update=$1 WHERE id=$2 RETURNING id,name,suspended,suspend_reason,force_update,version',
    [!!forceUpdate, req.params.id]
  );
  if (!r.rows[0]) return res.status(404).json({ error: 'Shop not found.' });
  await audit(req.adminEmail, forceUpdate ? 'FORCE_UPDATE_ON' : 'FORCE_UPDATE_OFF', req.params.id, '');
  realtime.broadcast(req.params.id, {
    version: Number(r.rows[0].version),
    updatedBy: 'super_admin',
    suspended: !!r.rows[0].suspended,
    suspendReason: r.rows[0].suspend_reason || '',
    forceUpdate: !!r.rows[0].force_update
  });
  res.json({ ok: true, shop: r.rows[0] });
});

// List staff + branches for a shop
router.get('/shops/:id/staff', async (req, res) => {
  const r = await pool.query('SELECT id, name, data, version FROM shops WHERE id=$1', [req.params.id]);
  const shop = r.rows[0];
  if (!shop) return res.status(404).json({ error: 'Shop not found.' });
  const data = shop.data && typeof shop.data === 'object' ? shop.data : {};
  const staff = (Array.isArray(data.employees) ? data.employees : []).map(stripSecrets);
  const branches = Array.isArray(data.branches) ? data.branches : [];
  res.json({ shopId: shop.id, shopName: shop.name, version: Number(shop.version), staff, branches });
});

// Add staff member (6-Digit PIN or Pattern) and broadcast real-time SSE update
router.post('/shops/:id/staff', async (req, res) => {
  const { name, username, password, pin, authType, role, phone, email, hourlyRate, branchId } = req.body || {};
  const cleanName = String(name || '').trim();
  const cleanUser = String(username || '').trim().toLowerCase();
  const cleanRole = ALLOWED_ROLES.includes(role) ? role : 'Cashier';

  if (!cleanName) return res.status(400).json({ error: 'Staff full name is required.' });
  if (!/^[a-z0-9._-]{3,}$/.test(cleanUser)) {
    return res.status(400).json({ error: 'Username needs 3+ letters, numbers, dot, dash, or underscore.' });
  }
  const cred = validateShopCredential(pin !== undefined ? pin : password, authType);
  if (cred.error) return res.status(400).json({ error: cred.error });

  const r = await pool.query('SELECT * FROM shops WHERE id=$1', [req.params.id]);
  const shop = r.rows[0];
  if (!shop) return res.status(404).json({ error: 'Shop not found.' });

  const data = shop.data && typeof shop.data === 'object' ? { ...shop.data } : {};
  const employees = Array.isArray(data.employees) ? [...data.employees] : [];
  if (employees.some(e => String(e.username || '').toLowerCase() === cleanUser)) {
    return res.status(409).json({ error: 'That username is already taken in this shop.' });
  }

  const newEmp = {
    id: `emp-${Date.now()}`,
    name: cleanName,
    username: cleanUser,
    email: String(email || `${cleanUser}@postracker.kw`).trim(),
    phone: String(phone || '').trim(),
    role: cleanRole,
    status: 'Active',
    authType: cred.authType,
    hourlyRate: Number(hourlyRate) || 0,
    branchId: branchId || (Array.isArray(data.branches) && data.branches[0] ? data.branches[0].id : 'br-1'),
    shifts: 0,
    hours: 0,
    tips: 0,
    ...hashStaffCredential(cred.value),
    pwDefault: false
  };

  data.employees = [...employees, newEmp];
  const upd = await pool.query(
    'UPDATE shops SET data=$1, version=version+1, updated_at=now(), last_synced_at=now() WHERE id=$2 RETURNING version',
    [data, req.params.id]
  );
  const newVersion = Number(upd.rows[0].version);
  await audit(req.adminEmail, 'STAFF_ADDED', req.params.id, `${cleanUser} (${cleanRole}, ${cred.authType})`);
  realtime.broadcast(req.params.id, {
    version: newVersion,
    updatedBy: 'super_admin',
    suspended: !!shop.suspended,
    suspendReason: shop.suspend_reason || '',
    forceUpdate: !!shop.force_update
  });
  res.json({ ok: true, staff: stripSecrets(newEmp), version: newVersion });
});

// Update staff details, status, or reset 6-Digit PIN / Pattern
router.patch('/shops/:id/staff/:empId', async (req, res) => {
  const r = await pool.query('SELECT * FROM shops WHERE id=$1', [req.params.id]);
  const shop = r.rows[0];
  if (!shop) return res.status(404).json({ error: 'Shop not found.' });

  const data = shop.data && typeof shop.data === 'object' ? { ...shop.data } : {};
  const employees = Array.isArray(data.employees) ? [...data.employees] : [];
  const idx = employees.findIndex(e => e.id === req.params.empId);
  if (idx === -1) return res.status(404).json({ error: 'Staff member not found.' });

  const cur = { ...employees[idx] };
  const activeAdmins = employees.filter(e => e.role === 'Admin' && e.status !== 'Disabled');

  const nextRole = req.body.role && ALLOWED_ROLES.includes(req.body.role) ? req.body.role : cur.role;
  const nextStatus = req.body.status === 'Disabled' ? 'Disabled' : (req.body.status === 'Active' ? 'Active' : (cur.status || 'Active'));
  if (cur.role === 'Admin' && cur.status !== 'Disabled' && (nextRole !== 'Admin' || nextStatus === 'Disabled') && activeAdmins.length <= 1) {
    return res.status(400).json({ error: 'At least one active Admin is required for this shop.' });
  }

  if (req.body.name !== undefined) {
    const nm = String(req.body.name).trim();
    if (!nm) return res.status(400).json({ error: 'Name cannot be empty.' });
    cur.name = nm;
  }
  if (req.body.username !== undefined) {
    const un = String(req.body.username).trim().toLowerCase();
    if (!/^[a-z0-9._-]{3,}$/.test(un)) {
      return res.status(400).json({ error: 'Username needs 3+ letters, numbers, dot, dash, or underscore.' });
    }
    if (employees.some((e, i) => i !== idx && String(e.username || '').toLowerCase() === un)) {
      return res.status(409).json({ error: 'That username is already taken in this shop.' });
    }
    cur.username = un;
  }
  if (req.body.phone !== undefined) cur.phone = String(req.body.phone).trim();
  if (req.body.hourlyRate !== undefined) cur.hourlyRate = Number(req.body.hourlyRate) || 0;
  if (req.body.branchId !== undefined) cur.branchId = String(req.body.branchId);
  cur.role = nextRole;
  cur.status = nextStatus;

  let detail = `${cur.username} (${cur.role}, ${cur.status})`;
  const newSecret = req.body.pin !== undefined ? req.body.pin : req.body.password;
  if (newSecret) {
    const cred = validateShopCredential(newSecret, req.body.authType);
    if (cred.error) return res.status(400).json({ error: cred.error });
    Object.assign(cur, hashStaffCredential(cred.value), { authType: cred.authType, pwDefault: false });
    detail += ` + ${cred.authType} reset`;
  }

  employees[idx] = cur;
  data.employees = employees;
  const upd = await pool.query(
    'UPDATE shops SET data=$1, version=version+1, updated_at=now(), last_synced_at=now() WHERE id=$2 RETURNING version',
    [data, req.params.id]
  );
  const newVersion = Number(upd.rows[0].version);
  await audit(req.adminEmail, 'STAFF_UPDATED', req.params.id, detail);
  realtime.broadcast(req.params.id, {
    version: newVersion,
    updatedBy: 'super_admin',
    suspended: !!shop.suspended,
    suspendReason: shop.suspend_reason || '',
    forceUpdate: !!shop.force_update
  });
  res.json({ ok: true, staff: stripSecrets(cur), version: newVersion });
});

// Delete staff member from a shop
router.delete('/shops/:id/staff/:empId', async (req, res) => {
  const r = await pool.query('SELECT * FROM shops WHERE id=$1', [req.params.id]);
  const shop = r.rows[0];
  if (!shop) return res.status(404).json({ error: 'Shop not found.' });

  const data = shop.data && typeof shop.data === 'object' ? { ...shop.data } : {};
  const employees = Array.isArray(data.employees) ? [...data.employees] : [];
  const target = employees.find(e => e.id === req.params.empId);
  if (!target) return res.status(404).json({ error: 'Staff member not found.' });

  const activeAdmins = employees.filter(e => e.role === 'Admin' && e.status !== 'Disabled');
  if (target.role === 'Admin' && target.status !== 'Disabled' && activeAdmins.length <= 1) {
    return res.status(400).json({ error: 'At least one active Admin is required for this shop.' });
  }

  data.employees = employees.filter(e => e.id !== req.params.empId);
  const upd = await pool.query(
    'UPDATE shops SET data=$1, version=version+1, updated_at=now(), last_synced_at=now() WHERE id=$2 RETURNING version',
    [data, req.params.id]
  );
  const newVersion = Number(upd.rows[0].version);
  await audit(req.adminEmail, 'STAFF_DELETED', req.params.id, target.username || target.name);
  realtime.broadcast(req.params.id, {
    version: newVersion,
    updatedBy: 'super_admin',
    suspended: !!shop.suspended,
    suspendReason: shop.suspend_reason || '',
    forceUpdate: !!shop.force_update
  });
  res.json({ ok: true, version: newVersion });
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
