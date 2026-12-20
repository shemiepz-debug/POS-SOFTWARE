'use strict';
const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const ACCESS_TTL = process.env.JWT_ACCESS_TTL || '15m';
const REFRESH_TTL_DAYS = Number(process.env.REFRESH_TOKEN_DAYS || 14);

function jwtSecret() {
  return process.env.JWT_SECRET || 'pos-tracker-jwt-secret-shamiepz-2026';
}

function sha256(str) {
  return crypto.createHash('sha256').update(String(str)).digest('hex');
}

function generateOpaqueToken() {
  return crypto.randomBytes(36).toString('base64url');
}

function signAccessToken(claims, expiresIn) {
  const payload = {
    sub: claims.sub,
    tenant_id: claims.tenant_id || null,
    active_branch_id: claims.active_branch_id || null,
    role_ids: Array.isArray(claims.role_ids) ? claims.role_ids : [],
    role: claims.role || 'Cashier',
    terminal_id: claims.terminal_id || null,
    scope: claims.scope || 'branch'
  };
  if (claims.impersonated_by) {
    payload.impersonated_by = claims.impersonated_by;
    payload.impersonation_reason = claims.impersonation_reason || '';
  }
  return jwt.sign(payload, jwtSecret(), { expiresIn: expiresIn || ACCESS_TTL });
}

function verifyAccessToken(token) {
  return jwt.verify(token, jwtSecret());
}

function hashPinOrPattern(secret) {
  const salt = crypto.randomBytes(16).toString('hex');
  const iter = 310000;
  const hash = crypto.pbkdf2Sync(String(secret), salt, iter, 32, 'sha256').toString('hex');
  return { salt, iter, hash };
}

function verifyPinOrPattern(secret, hash, salt, iter) {
  if (!hash || !salt) return false;
  const derived = crypto.pbkdf2Sync(String(secret), salt, Number(iter) || 310000, 32, 'sha256').toString('hex');
  const a = Buffer.from(derived, 'hex');
  const b = Buffer.from(String(hash), 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function validatePinOrPattern(val, authType) {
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
  if (!/^\d{4,6}$/.test(s)) {
    return { error: 'PIN must be 4 to 6 digits (numbers only).' };
  }
  return { ok: true, authType: 'pin', value: s };
}

// In-memory exponential backoff limiter for failed login / PIN attempts
const backoffMap = new Map();
function checkRateLimit(key) {
  const rec = backoffMap.get(key);
  if (!rec) return { blocked: false };
  if (rec.until > Date.now()) {
    return { blocked: true, retryAfterSec: Math.ceil((rec.until - Date.now()) / 1000) };
  }
  return { blocked: false };
}

function recordAuthFailure(key) {
  const rec = backoffMap.get(key) || { fails: 0, level: 0, until: 0 };
  rec.fails += 1;
  if (rec.fails >= 5) {
    rec.level += 1;
    rec.fails = 0;
    const waitSec = Math.min(900, 30 * Math.pow(2, rec.level - 1));
    rec.until = Date.now() + waitSec * 1000;
  }
  backoffMap.set(key, rec);
  return rec;
}

function clearAuthFailures(key) {
  backoffMap.delete(key);
}

/**
 * Issues a new rotating refresh token inside an existing RLS transaction.
 */
async function issueRefreshToken(client, { tenantId, userId, familyId, terminalId }) {
  const raw = generateOpaqueToken();
  const tokenHash = sha256(raw);
  const fam = familyId || crypto.randomUUID();
  const expiresAt = new Date(Date.now() + REFRESH_TTL_DAYS * 86400 * 1000);
  const r = await client.query(
    `INSERT INTO refresh_tokens (tenant_id, user_id, family_id, token_hash, terminal_id, expires_at)
     VALUES ($1,$2,$3,$4,$5,$6) RETURNING id, family_id, expires_at`,
    [tenantId, userId, fam, tokenHash, terminalId || null, expiresAt]
  );
  return { rawToken: raw, id: r.rows[0].id, familyId: r.rows[0].family_id, expiresAt: r.rows[0].expires_at };
}

/**
 * Rotates a refresh token. If an already-revoked/rotated token is presented,
 * revokes the entire token family (reuse detection).
 */
async function rotateRefreshToken(client, rawToken) {
  const tokenHash = sha256(rawToken);
  const found = await client.query('SELECT * FROM refresh_tokens WHERE token_hash=$1 FOR UPDATE', [tokenHash]);
  const row = found.rows[0];
  if (!row) return { error: 'Invalid refresh token.', status: 401 };

  if (row.revoked_at || row.replaced_by) {
    // Token reuse detected! Revoke entire token family immediately.
    await client.query(
      'UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, now()) WHERE family_id=$1',
      [row.family_id]
    );
    return { error: 'Refresh token reuse detected. Session family revoked.', status: 401, reuseDetected: true, row };
  }

  if (new Date(row.expires_at).getTime() < Date.now()) {
    return { error: 'Refresh token expired.', status: 401 };
  }

  const next = await issueRefreshToken(client, {
    tenantId: row.tenant_id,
    userId: row.user_id,
    familyId: row.family_id,
    terminalId: row.terminal_id
  });

  await client.query(
    'UPDATE refresh_tokens SET revoked_at=now(), replaced_by=$1 WHERE id=$2',
    [next.id, row.id]
  );

  return { ok: true, userId: row.user_id, tenantId: row.tenant_id, terminalId: row.terminal_id, next };
}

module.exports = {
  sha256,
  signAccessToken,
  verifyAccessToken,
  hashPinOrPattern,
  verifyPinOrPattern,
  validatePinOrPattern,
  checkRateLimit,
  recordAuthFailure,
  clearAuthFailures,
  issueRefreshToken,
  rotateRefreshToken
};
