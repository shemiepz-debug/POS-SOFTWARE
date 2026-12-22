'use strict';
const crypto = require('crypto');

function requestIdMiddleware(req, res, next) {
  const incoming = req.headers['x-request-id'];
  const rid = (incoming && String(incoming).trim().slice(0, 80)) || crypto.randomUUID();
  req.requestId = rid;
  res.setHeader('X-Request-ID', rid);
  next();
}

function sendError(res, status, message, code) {
  const rid = res.getHeader('X-Request-ID') || '';
  return res.status(status).json({
    ok: false,
    error: message,
    code: code || `HTTP_${status}`,
    requestId: rid
  });
}

module.exports = { requestIdMiddleware, sendError };
