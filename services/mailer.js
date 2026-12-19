'use strict';
const nodemailer = require('nodemailer');

let cachedTransporter = null;

function getTransporter() {
  if (cachedTransporter) return cachedTransporter;
  const host = process.env.SMTP_HOST;
  const port = Number(process.env.SMTP_PORT || 465);
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;
  if (!host || !user || !pass) return null;

  cachedTransporter = nodemailer.createTransport({
    host,
    port,
    secure: process.env.SMTP_SECURE ? process.env.SMTP_SECURE === 'true' : port === 465,
    auth: { user, pass }
  });
  return cachedTransporter;
}

function parseRecipients(input) {
  const list = Array.isArray(input) ? input : String(input || '').split(/[,;]+/);
  return list
    .map((s) => s.trim())
    .filter((s) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s));
}

async function sendOwnerEmail({ to, subject, html, text }) {
  const recipients = parseRecipients(to);
  if (!recipients.length) throw new Error('No valid owner email recipient provided.');
  const from = process.env.SMTP_FROM || process.env.SMTP_USER || 'POS Tracker <noreply@postracker.local>';

  // Option 1: Resend HTTP API (if RESEND_API_KEY is configured)
  if (process.env.RESEND_API_KEY) {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ from, to: recipients, subject, html, text })
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.message || body.error || `Resend failed (${res.status})`);
    return { messageId: body.id || 'resend-ok', recipients };
  }

  // Option 2: Standard SMTP via Nodemailer (Gmail App Password / Zoho / Outlook / Custom)
  const transporter = getTransporter();
  if (!transporter) {
    throw new Error('Email is not configured on the server. Set SMTP_HOST, SMTP_USER, SMTP_PASS (or RESEND_API_KEY) in environment variables.');
  }
  const info = await transporter.sendMail({
    from,
    to: recipients.join(', '),
    subject,
    text,
    html
  });
  return { messageId: info.messageId || 'smtp-ok', recipients };
}

module.exports = { sendOwnerEmail, parseRecipients };
