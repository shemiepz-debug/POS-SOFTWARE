'use strict';
const fs = require('fs');
const path = require('path');
const pool = require('./pool');
(async () => {
  const sql = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');
  await pool.query(sql);
  console.log('Migration complete: shops, super_admins, admin_audit_log, email_report_logs tables ready.');
  await pool.end();
})().catch((e) => { console.error('Migration failed:', e.message); process.exit(1); });
