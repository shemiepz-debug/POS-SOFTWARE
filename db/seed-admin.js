'use strict';
// Usage: SUPER_ADMIN_EMAIL=you@example.com SUPER_ADMIN_PASSWORD='Str0ngPass!' node db/seed-admin.js
const bcrypt = require('bcryptjs');
const pool = require('./pool');
(async () => {
  const email = (process.env.SUPER_ADMIN_EMAIL || '').trim().toLowerCase();
  const password = process.env.SUPER_ADMIN_PASSWORD || '';
  if (!email || password.length < 8) {
    console.error('Set SUPER_ADMIN_EMAIL and SUPER_ADMIN_PASSWORD (8+ chars) as environment variables first.');
    process.exit(1);
  }
  const hash = await bcrypt.hash(password, 12);
  await pool.query(
    'INSERT INTO super_admins (email, password_hash) VALUES ($1,$2) ON CONFLICT (email) DO UPDATE SET password_hash = EXCLUDED.password_hash',
    [email, hash]
  );
  console.log('Super admin ready:', email);
  await pool.end();
})().catch((e) => { console.error('Seeding failed:', e.message); process.exit(1); });
