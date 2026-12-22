'use strict';
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const serverDir = path.join(__dirname, 'server');
if (fs.existsSync(path.join(serverDir, 'index.js'))) {
  if (!fs.existsSync(path.join(serverDir, 'node_modules', 'express'))) {
    console.log('Installing server dependencies...');
    execSync('npm install --omit=dev', { cwd: serverDir, stdio: 'inherit' });
  }
  process.chdir(serverDir);
  require(path.join(serverDir, 'index.js')).start();
} else {
  require('./index.js');
}
