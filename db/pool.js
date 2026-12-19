'use strict';
require('dotenv').config();
const { Pool } = require('pg');

// Railway (and most managed Postgres hosts) provide DATABASE_URL directly.
const connectionString = process.env.DATABASE_URL;
if (!connectionString) {
  console.error('DATABASE_URL is not set. On Railway this is provided automatically once you add a Postgres plugin to the project.');
}
const pool = new Pool({
  connectionString,
  ssl: process.env.PGSSL === 'false' ? false : (process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false)
});
module.exports = pool;
