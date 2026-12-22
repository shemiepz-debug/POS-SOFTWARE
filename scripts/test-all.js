#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const FIXED_URL = 'https://pos-software-production-2ea4918b.up.railway.app';
const root = path.resolve(__dirname, '..');

function assert(cond, msg) {
  if (!cond) {
    console.error('[FAIL]', msg);
    process.exit(1);
  }
  console.log('[PASS]', msg);
}

// 1. Verify web/index.html and parity across all platforms
const webHtml = fs.readFileSync(path.join(root, 'web', 'index.html'), 'utf8');
assert(webHtml.includes(FIXED_URL), 'web/index.html contains fixed Railway server URL');
assert(!webHtml.includes('your-app.' + 'up.railway.app'), 'web/index.html has no leftover placeholder URLs');
assert(webHtml.includes('window.iOSBridge'), 'web/index.html supports window.iOSBridge');
assert(webHtml.includes('window.AndroidBridge'), 'web/index.html supports window.AndroidBridge');
assert(webHtml.includes('window.ElectronBridge'), 'web/index.html supports window.ElectronBridge');
assert(webHtml.includes('/events?apiKey='), 'web/index.html includes SSE real-time sync stream');
assert(webHtml.includes('_mergeShopData'), 'web/index.html includes conflict auto-merge');
assert(webHtml.includes('_encodeSyncCode'), 'web/index.html includes multi-device Sync Code pairing');
assert(webHtml.includes('pos_tracker_offline_v1'), 'web/index.html includes IndexedDB offline vault');
assert(webHtml.includes('_getPending'), 'web/index.html includes persistent offline pending sync queue');
assert(webHtml.includes('Owner Staff & Access Panel'), 'web/index.html includes Owner Admin Staff panel');
assert(webHtml.includes('addShopStaff'), 'web/index.html includes Super Admin Add Staff modal');
assert(webHtml.includes('_PinPad') && webHtml.includes('_PatternPad'), 'web/index.html includes 6-Digit PIN and Pattern lock');
assert(webHtml.includes('superadmin'), 'web/index.html configures reset Super Admin username');
assert(!webHtml.includes('shamiepz@gmail.com'), 'legacy Super Admin email removed from web/index.html');
assert(webHtml.includes('_SuperAdminPortal'), 'web/index.html includes unified Super Admin portal');
assert(webHtml.includes('_setServerUrl'), 'web/index.html includes editable Server URL config');
assert(webHtml.includes('onSwipeStart'), 'web/index.html includes swipeable staff login selector');
assert(webHtml.includes('handleCreateBrand'), 'web/index.html moves Brand/Shop creation inside Super Admin');
assert(fs.existsSync(path.join(root, 'railway.json')), 'Root railway.json exists for unified monorepo deploy');
assert(fs.existsSync(path.join(root, 'package.json')), 'Root package.json exists for unified monorepo deploy');
assert(fs.existsSync(path.join(root, 'start-server.js')), 'Root start-server.js exists');
assert(webHtml.includes('id="pos-sa-v7-css"'), 'web/index.html includes supplemental Super Admin v7 CSS');

// Parse every inline <script> block using Node's V8 compiler
const scriptRegex = /<script>([\s\S]*?)<\/script>/g;
let match;
let scriptCount = 0;
while ((match = scriptRegex.exec(webHtml)) !== null) {
  scriptCount++;
  new vm.Script(match[1], { filename: `index.html#script-${scriptCount}` });
}
assert(scriptCount >= 3, `All ${scriptCount} inline JS bundles parsed cleanly in V8`);

for (const rel of [
  'android/app/src/main/assets/index.html',
  'ios/www/index.html',
  'desktop-electron/app/index.html',
  'server/public/app.html'
]) {
  const copy = fs.readFileSync(path.join(root, rel), 'utf8');
  assert(copy === webHtml, `Exact HTML parity verified for ${rel}`);
}

// 2. Verify Android & iOS native files reference fixed server URL
const kt = fs.readFileSync(path.join(root, 'android/app/src/main/java/kw/postracker/MainActivity.kt'), 'utf8');
assert(kt.includes(FIXED_URL), 'Android MainActivity.kt has fixed Railway server URL');

const swift = fs.readFileSync(path.join(root, 'ios/Sources/WebViewController.swift'), 'utf8');
assert(swift.includes(FIXED_URL), 'iOS WebViewController.swift has fixed Railway server URL');

const serverJs = fs.readFileSync(path.join(root, 'server/index.js'), 'utf8');
assert(serverJs.includes(FIXED_URL), 'Server index.js has fixed Railway server URL');

const electronMain = fs.readFileSync(path.join(root, 'desktop-electron/electron/main.js'), 'utf8');
assert(electronMain.includes(FIXED_URL), 'Electron main.js has fixed Railway server URL');

// 3. Validate JSON files
for (const rel of [
  'server/package.json',
  'desktop-electron/package.json',
  'ios/Assets.xcassets/Contents.json',
  'ios/Assets.xcassets/AppIcon.appiconset/Contents.json',
  'ios/Assets.xcassets/LaunchBackground.colorset/Contents.json'
]) {
  JSON.parse(fs.readFileSync(path.join(root, rel), 'utf8'));
  assert(true, `Valid JSON: ${rel}`);
}

// 4. Verify Multi-Tenant / Multi-Branch v2 Architecture files & JS syntax
for (const rel of [
  'server/db/rls.js',
  'server/db/migrate.js',
  'server/services/permissions.js',
  'server/services/tokens.js',
  'server/services/realtime.js',
  'server/middleware/async-patch.js',
  'server/middleware/request-id.js',
  'server/middleware/auth-rbac.js',
  'server/routes/v2/auth.js',
  'server/routes/v2/super-admin.js',
  'server/routes/v2/tenant-admin.js',
  'server/routes/v2/sync.js',
  'server/tests/multi-tenant.test.js'
]) {
  const code = fs.readFileSync(path.join(root, rel), 'utf8');
  new vm.Script(code, { filename: rel });
  assert(true, `V8 parsed multi-tenant module: ${rel}`);
}
for (const rel of [
  'server/db/migrations/001_multi_tenant_schema_and_rls.sql',
  'server/db/migrations/002_backfill_from_legacy_shops.sql',
  'server/db/migrations/rollback_001_multi_tenant.sql',
  'server/MULTI_TENANT_RUNBOOK.md'
]) {
  assert(fs.existsSync(path.join(root, rel)), `Exists: ${rel}`);
}
console.log('\nALL CHECKS PASSED SUCCESSFULLY.');
