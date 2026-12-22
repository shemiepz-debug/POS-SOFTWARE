#!/usr/bin/env node
// Run ONCE, by you (the vendor), on your own machine - never on a customer PC.
// Produces keys/private.pem (keep secret, back it up, never commit it) and
// keys/public.pem (this is the only one that gets bundled into the app).
'use strict';
const fs = require('fs');
const path = require('path');
const { generateKeyPair } = require('./license-core');

const dir = path.join(__dirname, 'keys');
if (fs.existsSync(path.join(dir, 'private.pem'))) {
  console.error('keys/private.pem already exists. Refusing to overwrite your signing key.');
  process.exit(1);
}
fs.mkdirSync(dir, { recursive: true });
const { publicKeyPem, privateKeyPem } = generateKeyPair();
fs.writeFileSync(path.join(dir, 'private.pem'), privateKeyPem, { mode: 0o600 });
fs.writeFileSync(path.join(dir, 'public.pem'), publicKeyPem);
console.log('Created license-generator/keys/private.pem  (SECRET - back this up, keep offline, never share)');
console.log('Created license-generator/keys/public.pem   (copy this into electron/public.pem - safe to ship)');
