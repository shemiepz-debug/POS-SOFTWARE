'use strict';
const express = require('express');
const crypto = require('crypto');
const pool = require('../db/pool');
const { sendOwnerEmail, parseRecipients } = require('../services/mailer');
const realtime = require('../services/realtime');

const router = express.Router();

// Prevent browsers and mobile WebViews from caching live sync responses.
router.use((req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');
  next();
});

function newId(prefix) { return prefix + '_' + crypto.randomBytes(9).toString('hex'); }

async function requireShopKey(req, res, next) {
  const key = req.headers['x-api-key'] || req.query.apiKey;
  if (!key) return res.status(401).json({ error: 'Missing x-api-key header.' });
  const r = await pool.query('SELECT * FROM shops WHERE id=$1', [req.params.id]);
  const shop = r.rows[0];
  if (!shop || shop.api_key !== key) return res.status(403).json({ error: 'Invalid shop id or API key.' });
  req.shop = shop;
  next();
}

// Register a brand-new shop and return its id + secret apiKey.
router.post('/', async (req, res) => {
  const name = String(req.body.name || 'New Shop').slice(0, 200);
  const data = req.body.data && typeof req.body.data === 'object' ? req.body.data : {};
  const id = newId('shop');
  const apiKey = crypto.randomBytes(24).toString('hex');
  await pool.query(
    'INSERT INTO shops (id, name, api_key, data, version, last_synced_at) VALUES ($1,$2,$3,$4,1,now())',
    [id, name, apiKey, data]
  );
  res.json({ id, apiKey, version: 1 });
});

// Real-time Server-Sent Events (SSE) stream for instant multi-device sync (< 1s).
router.get('/:id/events', requireShopKey, (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  if (typeof res.flushHeaders === 'function') res.flushHeaders();

  const deviceId = String(req.query.deviceId || '').slice(0, 80);
  const unsub = realtime.subscribe(req.params.id, res, deviceId);

  const readyPayload = {
    version: Number(req.shop.version),
    suspended: !!req.shop.suspended,
    suspendReason: req.shop.suspend_reason || '',
    forceUpdate: !!req.shop.force_update
  };
  res.write(`event: ready\ndata: ${JSON.stringify(readyPayload)}\n\n`);

  const keepAlive = setInterval(() => {
    try { res.write(': ping\n\n'); } catch (e) {}
  }, 20000);

  req.on('close', () => {
    clearInterval(keepAlive);
    unsub();
  });
});

// Pull the latest version of a shop's data.
router.get('/:id/sync', requireShopKey, async (req, res) => {
  res.json({
    data: req.shop.data,
    version: Number(req.shop.version),
    suspended: req.shop.suspended,
    suspendReason: req.shop.suspend_reason,
    forceUpdate: req.shop.force_update,
    updatedAt: req.shop.updated_at
  });
});

// Push local changes with optimistic locking and real-time broadcast to all other devices.
router.post('/:id/sync', requireShopKey, async (req, res) => {
  const { data, clientVersion, deviceId, force } = req.body || {};
  if (!data || typeof data !== 'object') return res.status(400).json({ error: 'Missing data.' });
  if (req.shop.suspended) {
    return res.status(423).json({
      error: 'Shop suspended.',
      suspended: true,
      suspendReason: req.shop.suspend_reason
    });
  }
  if (!force && Number(clientVersion) !== Number(req.shop.version)) {
    return res.status(409).json({
      error: 'Someone else saved changes since your last sync.',
      data: req.shop.data,
      version: Number(req.shop.version)
    });
  }
  const shopName = (data.settings && data.settings.storeName)
    ? String(data.settings.storeName).slice(0, 200)
    : req.shop.name;
  const r = await pool.query(
    'UPDATE shops SET name=$1, data=$2, version=version+1, updated_at=now(), last_synced_at=now() WHERE id=$3 RETURNING version',
    [shopName, data, req.params.id]
  );
  const newVersion = Number(r.rows[0].version);
  realtime.broadcast(req.params.id, {
    version: newVersion,
    updatedBy: String(deviceId || ''),
    suspended: !!req.shop.suspended,
    suspendReason: req.shop.suspend_reason || '',
    forceUpdate: !!req.shop.force_update
  });
  res.json({
    ok: true,
    version: newVersion,
    suspended: req.shop.suspended,
    forceUpdate: req.shop.force_update
  });
});

// Lightweight poll fallback: check version + suspended/force-update flags.
router.get('/:id/status', requireShopKey, async (req, res) => {
  res.json({
    suspended: req.shop.suspended,
    suspendReason: req.shop.suspend_reason,
    forceUpdate: req.shop.force_update,
    version: Number(req.shop.version),
    updatedAt: req.shop.updated_at,
    connectedClients: realtime.activeCount(req.params.id)
  });
});

// Send a Daily Closing or Monthly Closing report email to shop owners.
router.post('/:id/send-report', requireShopKey, async (req, res) => {
  const { recipients, reportType, periodKey, subject, html, text, force } = req.body || {};
  const type = ['daily', 'monthly', 'test'].includes(reportType) ? reportType : 'daily';
  const period = String(periodKey || new Date().toISOString().slice(0, 10)).slice(0, 32);
  const toList = parseRecipients(recipients);

  if (!toList.length) return res.status(400).json({ error: 'Enter at least one valid owner email address.' });
  if (!subject || (!html && !text)) return res.status(400).json({ error: 'Missing report subject or body.' });

  if (type === 'monthly' && !force) {
    const dup = await pool.query(
      `SELECT id, sent_at FROM email_report_logs
       WHERE shop_id=$1 AND report_type='monthly' AND period_key=$2 AND status='sent'
       LIMIT 1`,
      [req.params.id, period]
    );
    if (dup.rows[0]) {
      return res.json({ ok: true, skipped: true, alreadySentAt: dup.rows[0].sent_at });
    }
  }

  try {
    const result = await sendOwnerEmail({ to: toList, subject, html, text });
    await pool.query(
      `INSERT INTO email_report_logs (shop_id, report_type, period_key, recipients, subject, status)
       VALUES ($1,$2,$3,$4,$5,'sent')`,
      [req.params.id, type, period, result.recipients.join(', '), String(subject).slice(0, 300)]
    );
    res.json({ ok: true, messageId: result.messageId, sentAt: new Date().toISOString() });
  } catch (err) {
    await pool.query(
      `INSERT INTO email_report_logs (shop_id, report_type, period_key, recipients, subject, status, error_message)
       VALUES ($1,$2,$3,$4,$5,'failed',$6)`,
      [req.params.id, type, period, toList.join(', '), String(subject).slice(0, 300), String(err.message || err).slice(0, 500)]
    );
    res.status(502).json({ error: err.message || 'Failed to send email.' });
  }
});

// Send a test email to confirm SMTP / Resend works.
router.post('/:id/test-email', requireShopKey, async (req, res) => {
  const toList = parseRecipients(req.body && req.body.recipients);
  if (!toList.length) return res.status(400).json({ error: 'Enter at least one valid owner email address.' });
  const subject = `[Test] POS Tracker Owner Email — ${req.shop.name}`;
  const text = `Owner email reporting is connected for ${req.shop.name}. Daily closing reports and last-day-of-month monthly reports will be delivered to this inbox.`;
  const html = `<div style="font-family:Arial,sans-serif;max-width:560px;margin:0 auto;border:1px solid #E6DCD8;border-radius:12px;overflow:hidden">
    <div style="background:#4A181D;color:#fff;padding:16px 20px"><h2 style="margin:0;font-size:18px">${req.shop.name}</h2><div style="font-size:12px;opacity:.85">Owner Email Reporting Test</div></div>
    <div style="padding:20px;color:#2B1715;font-size:14px;line-height:1.6"><p>${text}</p><p style="font-size:12px;color:#7A5C58">Sent at ${new Date().toLocaleString('en-GB')}</p></div>
  </div>`;
  try {
    const result = await sendOwnerEmail({ to: toList, subject, html, text });
    await pool.query(
      `INSERT INTO email_report_logs (shop_id, report_type, period_key, recipients, subject, status)
       VALUES ($1,'test',$2,$3,$4,'sent')`,
      [req.params.id, new Date().toISOString().slice(0, 10), result.recipients.join(', '), subject]
    );
    res.json({ ok: true, messageId: result.messageId, sentAt: new Date().toISOString() });
  } catch (err) {
    res.status(502).json({ error: err.message || 'Test email failed.' });
  }
});

// Return recent email delivery history for this shop.
router.get('/:id/email-logs', requireShopKey, async (req, res) => {
  const r = await pool.query(
    `SELECT id, report_type, period_key, recipients, subject, status, error_message, sent_at
     FROM email_report_logs WHERE shop_id=$1 ORDER BY sent_at DESC LIMIT 50`,
    [req.params.id]
  );
  res.json({ logs: r.rows });
});

module.exports = router;
