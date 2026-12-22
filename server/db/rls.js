'use strict';
const pool = require('./pool');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function assertUuidOrNull(val, label) {
  if (val === null || val === undefined || val === '') return null;
  const s = String(val).trim();
  if (!UUID_RE.test(s)) throw new Error(`Invalid UUID for ${label}`);
  return s;
}

/**
 * Executes a callback inside a PostgreSQL transaction with strictly scoped
 * Row-Level Security (RLS) session variables set via SET LOCAL.
 *
 * @param {object} ctx
 * @param {boolean} [ctx.isSuperAdmin=false]
 * @param {string|null} [ctx.tenantId=null]
 * @param {string|null} [ctx.branchId=null]
 * @param {(client: import('pg').PoolClient) => Promise<T>} fn
 */
async function withRLS(ctx, fn) {
  const isSuperAdmin = !!(ctx && ctx.isSuperAdmin);
  const tenantId = assertUuidOrNull(ctx && ctx.tenantId, 'tenantId');
  const branchId = assertUuidOrNull(ctx && ctx.branchId, 'branchId');

  if (!isSuperAdmin && !tenantId) {
    throw new Error('RLS context requires tenantId for non-super-admin queries.');
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Optionally drop to non-superuser pos_app_user so RLS is always enforced even on default Postgres superuser URLs
    if (process.env.ENFORCE_RLS_ROLE === 'true') {
      await client.query('SET LOCAL ROLE pos_app_user');
    }
    await client.query(`SELECT set_config('app.is_super_admin', $1, true)`, [isSuperAdmin ? 'true' : 'false']);
    await client.query(`SELECT set_config('app.current_tenant_id', $1, true)`, [tenantId || '']);
    await client.query(`SELECT set_config('app.current_branch_id', $1, true)`, [branchId || '']);

    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    throw err;
  } finally {
    client.release();
  }
}

module.exports = { withRLS, UUID_RE };
