'use strict';
const fs = require('fs');
const path = require('path');
const pool = require('./pool');

async function runCoreMigrations() {
  const coreSql = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');
  await pool.query(coreSql);
}

async function runV2Migrations() {
  const files = [
    path.join(__dirname, 'migrations', '001_multi_tenant_schema_and_rls.sql'),
    path.join(__dirname, 'migrations', '002_backfill_from_legacy_shops.sql')
  ];
  for (const file of files) {
    const sql = fs.readFileSync(file, 'utf8');
    await pool.query(sql);
  }
}

async function runMigrations(opts) {
  const rollback = opts && opts.rollback;
  if (rollback) {
    const rbSql = fs.readFileSync(path.join(__dirname, 'migrations', 'rollback_001_multi_tenant.sql'), 'utf8');
    await pool.query(rbSql);
    console.log('Rollback complete: multi-tenant tables removed (legacy shops preserved).');
    return;
  }

  await runCoreMigrations();
  try {
    await runV2Migrations();
    console.log('Migration complete: core + multi-tenant/multi-branch RLS schema ready.');
  } catch (v2Err) {
    console.error('Multi-tenant v2 migration warning (core tables are ready):', v2Err.message);
  }
}

if (require.main === module) {
  const isRollback = process.argv.includes('--rollback');
  runMigrations({ rollback: isRollback })
    .then(() => pool.end())
    .catch((e) => {
      console.error('Migration failed:', e.message);
      process.exit(1);
    });
}

module.exports = { runMigrations, runCoreMigrations, runV2Migrations };
