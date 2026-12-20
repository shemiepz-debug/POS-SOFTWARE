// Shared license crypto: Ed25519 sign/verify. Used by BOTH the offline
// license-generator (keeps the private key) and the Electron app (ships
// only the public key). Node's built-in crypto module - no dependencies.
'use strict';
const crypto = require('crypto');

function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function fromB64url(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  return Buffer.from(str, 'base64');
}

function generateKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
  };
}

// payload: { branch, machineId, issuedAt, expires (optional ISO date), features (optional array) }
function signLicense(payload, privateKeyPem) {
  const key = crypto.createPrivateKey(privateKeyPem);
  const payloadBuf = Buffer.from(JSON.stringify(payload), 'utf8');
  const sig = crypto.sign(null, payloadBuf, key); // Ed25519: no hash algo needed
  return `${b64url(payloadBuf)}.${b64url(sig)}`;
}

function verifyLicense(licenseKey, publicKeyPem) {
  try {
    const parts = String(licenseKey).trim().split('.');
    if (parts.length !== 2) return { valid: false, error: 'Malformed license key.' };
    const payloadBuf = fromB64url(parts[0]);
    const sig = fromB64url(parts[1]);
    const key = crypto.createPublicKey(publicKeyPem);
    const ok = crypto.verify(null, payloadBuf, key, sig);
    if (!ok) return { valid: false, error: 'Signature does not match. The key is invalid or was altered.' };
    const payload = JSON.parse(payloadBuf.toString('utf8'));
    if (payload.expires && new Date(payload.expires).getTime() < Date.now()) {
      return { valid: false, error: `License expired on ${payload.expires}.`, payload };
    }
    return { valid: true, payload };
  } catch (e) {
    return { valid: false, error: 'Could not read license key: ' + e.message };
  }
}

module.exports = { generateKeyPair, signLicense, verifyLicense };
