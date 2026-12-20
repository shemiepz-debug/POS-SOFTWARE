'use strict';
require('dotenv').config();
const path = require('path');
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const pool = require('./db/pool');
const { runMigrations } = require('./db/migrate');
const { requestIdMiddleware, sendError } = require('./middleware/request-id');

const app = express();
app.use(requestIdMiddleware);
app.use(cors());
app.use(express.json({ limit: '15mb' }));

const BUILD_VERSION = 'v6.0-unified';
const PUBLIC_SERVER_URL = process.env.PUBLIC_SERVER_URL || 'https://pos-software-production-2ea4918b.up.railway.app';
const DEFAULT_SA_USER = (process.env.SUPER_ADMIN_USERNAME || process.env.SUPER_ADMIN_EMAIL || 'superadmin').trim().toLowerCase();
const DEFAULT_SA_PASSWORD = process.env.SUPER_ADMIN_PASSWORD || 'Admin@2026';

let dbReady = false;
let dbError = null;

function setNoCache(res) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('Surrogate-Control', 'no-store');
}

async function bootstrapDatabase() {
  try {
    await runMigrations();
    await pool.query('ALTER TABLE super_admins ADD COLUMN IF NOT EXISTS credentials_customized BOOLEAN NOT NULL DEFAULT false');
    const customCheck = await pool.query('SELECT id FROM super_admins WHERE credentials_customized = true LIMIT 1');
    const forceReset = process.env.RESET_SUPER_ADMIN === 'true';

    if (forceReset || customCheck.rows.length === 0) {
      const hash = await bcrypt.hash(DEFAULT_SA_PASSWORD, 12);
      await pool.query("DELETE FROM super_admins WHERE email = 'shamiepz@gmail.com' AND email != $1", [DEFAULT_SA_USER]);
      await pool.query(
        `INSERT INTO super_admins (email, password_hash, credentials_customized)
         VALUES ($1,$2,false)
         ON CONFLICT (email) DO UPDATE SET password_hash = EXCLUDED.password_hash`,
        [DEFAULT_SA_USER, hash]
      );
      console.log('Database ready & Super Admin initialized/reset:', DEFAULT_SA_USER);
    } else {
      console.log('Database ready (preserving custom Super Admin credentials).');
    }
    dbReady = true;
    dbError = null;
  } catch (err) {
    dbReady = false;
    dbError = err.message || String(err);
    console.error('Database bootstrap warning:', dbError);
  }
}

app.get('/health', (req, res) => {
  setNoCache(res);
  res.json({
    ok: true,
    buildVersion: BUILD_VERSION,
    serverUrl: PUBLIC_SERVER_URL,
    multiTenantV2: true,
    dbReady,
    dbError,
    uptimeSec: Math.round(process.uptime()),
    requestId: req.requestId
  });
});

app.get('/api/client-config', (req, res) => {
  setNoCache(res);
  res.json({
    ok: true,
    buildVersion: BUILD_VERSION,
    serverUrl: PUBLIC_SERVER_URL,
    multiTenantV2: true,
    suspended: false,
    forceUpdate: false
  });
});

// Legacy v1 single-store JSONB sync routes (100% backward compatible)
app.use('/api/shops', require('./routes/shops'));
app.use('/api/admin', require('./routes/admin'));

// Multi-Tenant / Multi-Branch v2 API routes (PostgreSQL RLS + RBAC + Outbox/Delta Sync)
app.use('/api/v2/auth', require('./routes/v2/auth'));
app.use('/api/v2/super-admin', require('./routes/v2/super-admin'));
app.use('/api/v2', require('./routes/v2/tenant-admin'));
app.use('/api/v2/sync', require('./routes/v2/sync'));

// Serves the Super Admin Panel at /admin and the Unified POS + Super Admin Web App at / with NO-CACHE headers
app.use('/admin', (req, res, next) => { setNoCache(res); next(); }, express.static(path.join(__dirname, 'public'), { etag: false, lastModified: false, maxAge: 0 }));
app.get('/', (req, res) => {
  setNoCache(res);
  res.sendFile(path.join(__dirname, 'public', 'app.html'));
});

app.use((err, req, res, next) => {
  console.error(`[${req.requestId || '-'}]`, err);
  sendError(res, 500, 'Server error.', 'INTERNAL_ERROR');
});

if (require.main === module) {
  const port = Number(process.env.PORT) || 8080;
  app.listen(port, '0.0.0.0', () => {
    console.log(`POS Tracker server (${BUILD_VERSION}) listening on 0.0.0.0:${port}`);
    bootstrapDatabase();
  });
}

module.exports = { app, bootstrapDatabase };
