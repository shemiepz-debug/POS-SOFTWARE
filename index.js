'use strict';
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json({ limit: '15mb' }));

const PUBLIC_SERVER_URL = process.env.PUBLIC_SERVER_URL || 'https://pos-software-production-2ea4918b.up.railway.app';
app.get('/health', (req, res) => res.json({ ok: true, serverUrl: PUBLIC_SERVER_URL }));
app.get('/api/client-config', (req, res) => res.json({ ok: true, serverUrl: PUBLIC_SERVER_URL, suspended: false, forceUpdate: false }));
app.use('/api/shops', require('./routes/shops'));
app.use('/api/admin', require('./routes/admin'));

// Serves the Super Admin Panel at /admin and the Unified POS + Super Admin Web App at /
app.use('/admin', express.static(path.join(__dirname, 'public')));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'app.html')));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Server error.' });
});

const port = process.env.PORT || 8080;
app.listen(port, () => console.log('POS Tracker server listening on port ' + port));

// Create the super admin from env vars on boot, only if that email doesn't exist yet.
(async () => {
  const email = (process.env.SUPER_ADMIN_EMAIL || '').trim().toLowerCase();
  const password = process.env.SUPER_ADMIN_PASSWORD || '';
  if (!email || password.length < 8) return;
  try {
    const pool = require('./db/pool');
    const bcrypt = require('bcryptjs');
    const hash = await bcrypt.hash(password, 12);
    const r = await pool.query('INSERT INTO super_admins (email, password_hash) VALUES ($1,$2) ON CONFLICT (email) DO NOTHING', [email, hash]);
    console.log(r.rowCount ? 'Super admin created: ' + email : 'Super admin already exists: ' + email);
  } catch (e) { console.error('Super admin seed failed:', e.message); }
})();
