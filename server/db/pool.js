'use strict';
require('dotenv').config();
const { Pool } = require('pg');

const connectionString = (process.env.DATABASE_URL || '').trim();
if (!connectionString) {
  console.error('DATABASE_URL is not set. Attach a PostgreSQL service on Railway or set DATABASE_URL in Variables.');
}

function resolveSsl(urlStr) {
  if (process.env.PGSSL === 'false') return false;
  if (process.env.PGSSL === 'true') return { rejectUnauthorized: false };
  if (!urlStr) return false;
  const lower = urlStr.toLowerCase();
  if (lower.includes('sslmode=disable')) return false;
  if (lower.includes('.railway.internal') || lower.includes('localhost') || lower.includes('127.0.0.1')) {
    return false;
  }
  if (
    lower.includes('sslmode=require') ||
    lower.includes('sslmode=verify') ||
    lower.includes('proxy.rlwy.net') ||
    lower.includes('neon.tech') ||
    lower.includes('supabase') ||
    lower.includes('render.com') ||
    process.env.NODE_ENV === 'production'
  ) {
    return { rejectUnauthorized: false };
  }
  return false;
}

const pool = new Pool({
  connectionString: connectionString || undefined,
  ssl: resolveSsl(connectionString),
  connectionTimeoutMillis: 10000,
  idleTimeoutMillis: 30000
});

pool.on('error', (err) => {
  console.error('PostgreSQL pool background error:', err.message);
});

module.exports = pool;
