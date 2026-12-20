'use strict';
const jwt = require('jsonwebtoken');

function secret() {
  return process.env.JWT_SECRET || 'pos-tracker-jwt-secret-shamiepz-2026';
}
function signAdminToken(email) {
  return jwt.sign({ sub: email, role: 'super_admin' }, secret(), { expiresIn: '12h' });
}
function requireAdmin(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Missing token.' });
  try {
    const payload = jwt.verify(token, secret());
    if (payload.role !== 'super_admin') return res.status(403).json({ error: 'Not a super admin token.' });
    req.adminEmail = payload.sub;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Invalid or expired token.' });
  }
}
module.exports = { signAdminToken, requireAdmin };
