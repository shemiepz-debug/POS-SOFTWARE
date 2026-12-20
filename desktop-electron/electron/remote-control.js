'use strict';
// Optional kill-switch / force-update hook, ready for when a real backend
// (Supabase/Neon) exists. With no remoteControlUrl configured this always
// reports {suspended:false, forceUpdate:false} and the app behaves exactly
// as if this feature didn't exist.
const fs = require('fs');
const path = require('path');
const https = require('https');

function localPath(userDataDir) { return path.join(userDataDir, 'remote-control.json'); }

function readLocal(userDataDir) {
  try { return JSON.parse(fs.readFileSync(localPath(userDataDir), 'utf8')); }
  catch (e) { return { suspended: false, forceUpdate: false }; }
}

const DEFAULT_REMOTE_URL = 'https://pos-software-production-2ea4918b.up.railway.app/api/client-config';

function refresh(userDataDir, remoteControlUrl) {
  remoteControlUrl = remoteControlUrl || DEFAULT_REMOTE_URL;
  return new Promise((resolve) => {
    const current = readLocal(userDataDir);
    if (!remoteControlUrl) return resolve(current);
    try {
      const req = https.get(remoteControlUrl, { timeout: 5000 }, (res) => {
        let data = '';
        res.on('data', (c) => { data += c; });
        res.on('end', () => {
          try {
            const parsed = JSON.parse(data);
            const clean = { suspended: !!parsed.suspended, forceUpdate: !!parsed.forceUpdate, reason: parsed.reason || '' };
            fs.writeFileSync(localPath(userDataDir), JSON.stringify(clean));
            resolve(clean);
          } catch (e) { resolve(current); }
        });
      });
      req.on('error', () => resolve(current));
      req.on('timeout', () => { req.destroy(); resolve(current); });
    } catch (e) { resolve(current); }
  });
}

module.exports = { readLocal, refresh };
