'use strict';
const fs = require('fs');
const path = require('path');
const { verifyLicense } = require('../license-generator/license-core');

function licensePath(userDataDir) { return path.join(userDataDir, 'license.key'); }

function readPublicKey() {
  // Packaged app: public.pem is copied next to the app via extraResources.
  // Dev run: read it straight from electron/public.pem.
  const candidates = [
    path.join(process.resourcesPath || '', 'public.pem'),
    path.join(__dirname, 'public.pem')
  ];
  for (const p of candidates) { if (p && fs.existsSync(p)) return fs.readFileSync(p, 'utf8'); }
  throw new Error('public.pem not found - the app was packaged without its license public key.');
}

function getStatus(userDataDir, machineId) {
  const publicKeyPem = readPublicKey();
  const p = licensePath(userDataDir);
  if (!fs.existsSync(p)) return { activated: false };
  const licenseKey = fs.readFileSync(p, 'utf8');
  const r = verifyLicense(licenseKey, publicKeyPem);
  if (!r.valid) return { activated: false, error: r.error };
  if (r.payload.machineId !== machineId) return { activated: false, error: 'This license was issued for a different computer.' };
  return { activated: true, branch: r.payload.branch, expires: r.payload.expires };
}

function activate(userDataDir, machineId, branchName, licenseKey) {
  const publicKeyPem = readPublicKey();
  const r = verifyLicense(licenseKey, publicKeyPem);
  if (!r.valid) return { ok: false, error: r.error };
  if (r.payload.machineId !== machineId) return { ok: false, error: 'This license key was issued for a different computer (Machine ID does not match).' };
  fs.writeFileSync(licensePath(userDataDir), licenseKey, { mode: 0o600 });
  return { ok: true, branch: r.payload.branch || branchName };
}

function deactivate(userDataDir) {
  const p = licensePath(userDataDir);
  if (fs.existsSync(p)) fs.unlinkSync(p);
}

module.exports = { getStatus, activate, deactivate };
