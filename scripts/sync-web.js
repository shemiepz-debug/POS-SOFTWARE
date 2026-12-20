#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const src = path.join(root, 'web', 'index.html');
const targets = [
  'android/app/src/main/assets/index.html',
  'ios/www/index.html',
  'desktop-electron/app/index.html',
  'server/public/app.html'
];

if (!fs.existsSync(src)) {
  console.error('Missing source file:', src);
  process.exit(1);
}

const content = fs.readFileSync(src, 'utf8');
for (const rel of targets) {
  const dest = path.join(root, rel);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, content, 'utf8');
  console.log('Synced ->', rel);
}
console.log('All platforms synced from web/index.html (' + content.length + ' bytes).');
