'use strict';
// Usage: node db/seed-admin.js (resets Super Admin to SUPER_ADMIN_USERNAME / SUPER_ADMIN_PASSWORD or defaults)
const bcrypt = require('bcryptjs');
const pool = require('./pool');
(async () => {
  const username = (process.env.SUPER_ADMIN_USERNAME || process.env.SUPER_ADMIN_EMAIL || 'superadmin').trim().toLowerCase();
  const password = process.env.SUPER_ADMIN_PASSWORD || 'Admin@2026';
  if (!username || username.length < 3 || password.length < 8) {
    console.error('SUPER_ADMIN_USERNAME (3+ chars) and SUPER_ADMIN_PASSWORD (8+ chars) are required.');
    process.exit(1);
  }
  const hash = await bcrypt.hash(password, 12);
  await pool.query('ALTER TABLE super_admins ADD COLUMN IF NOT EXISTS credentials_customized BOOLEAN NOT NULL DEFAULT false');
  await pool.query('DELETE FROM super_admins WHERE email != $1 AND credentials_customized = false', [username]);
  await pool.query(
    `INSERT INTO super_admins (email, password_hash, credentials_customized)
     VALUES ($1,$2,false)
     ON CONFLICT (email) DO UPDATE SET password_hash = EXCLUDED.password_hash`,
    [username, hash]
  );
  console.log('Super admin ready:', username);
  await pool.end();
})().catch((e) => { console.error('Seeding failed:', e.message); process.exit(1); });
