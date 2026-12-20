#!/usr/bin/env node
// Usage:
//   node generate-license.js --branch "Salmiya Branch" --machine <machine-id-from-customer> [--expires 2027-12-31]
// The customer gets the Machine ID from the app's Activation screen and
// sends it to you; you run this and send back the License Key.
'use strict';
const fs = require('fs');
const path = require('path');
const { signLicense } = require('./license-core');

function arg(name, def) {
  const i = process.argv.indexOf('--' + name);
  return i !== -1 ? process.argv[i + 1] : def;
}
const branch = arg('branch');
const machineId = arg('machine');
const expires = arg('expires', null);
if (!branch || !machineId) {
  console.error('Required: --branch "<name>" --machine <machine-id>   Optional: --expires YYYY-MM-DD');
  process.exit(1);
}
const keyPath = path.join(__dirname, 'keys', 'private.pem');
if (!fs.existsSync(keyPath)) {
  console.error('No signing key found. Run "node generate-keys.js" first (once, and keep it safe).');
  process.exit(1);
}
const privateKeyPem = fs.readFileSync(keyPath, 'utf8');
const payload = { branch, machineId, issuedAt: new Date().toISOString(), expires: expires || null };
const licenseKey = signLicense(payload, privateKeyPem);

console.log('\nLicense Key for ' + branch + ':\n');
console.log(licenseKey);
console.log('\nSend this string to the branch. They paste it into the Activation screen together with the Branch Name above (names don\'t have to match exactly, it\'s just a label).\n');

const ledgerPath = path.join(__dirname, 'licenses_issued.json');
const ledger = fs.existsSync(ledgerPath) ? JSON.parse(fs.readFileSync(ledgerPath, 'utf8')) : [];
ledger.push({ branch, machineId, issuedAt: payload.issuedAt, expires: payload.expires, licenseKey });
fs.writeFileSync(ledgerPath, JSON.stringify(ledger, null, 2));
console.log('Logged in license-generator/licenses_issued.json (your local record of every key you\'ve issued).');
