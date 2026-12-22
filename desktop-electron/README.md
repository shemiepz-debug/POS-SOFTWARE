# POS Tracker — Desktop (Electron) + Offline Licensing

## What this is
A desktop wrapper around the same POS Tracker web app, plus a self-contained,
offline license system you control yourself — no cloud account needed for
this part.

## ⚠️ First thing to do: generate YOUR OWN keys
The `license-generator/keys/` folder in this project currently holds a
**test keypair I generated while building this**, and the private key passed
through this chat session. Treat it as already-compromised. Before issuing
any real licenses:

```
cd license-generator
rm -rf keys
node generate-keys.js
cp keys/public.pem ../electron/public.pem
```

Back up `license-generator/keys/private.pem` somewhere safe and offline
(e.g. an encrypted USB drive). **If you lose it, you can never issue new
licenses for this app again** (old installs keep working, since
verification only needs the public key). **If someone else gets a copy of
it, they can generate valid licenses for your software.** Never commit it
to git, never put it on a customer's machine, never email it.

## Selling to a new shop (vendor workflow)
1. Install the app on the shop's computer. It shows an **Activation
   screen** with that computer's Machine ID.
2. They send you that Machine ID (phone/WhatsApp/email).
3. You run:
   ```
   cd license-generator
   node generate-license.js --branch "Salmiya Branch" --machine <their-machine-id>
   ```
   Optionally add `--expires 2027-12-31` for a time-limited license.
4. Send them the printed License Key. They paste it into the Activation
   screen with a branch name and the app unlocks — permanently, offline,
   tied to that one computer.
5. Every key you issue is logged in `license-generator/licenses_issued.json`
   (your own local ledger until you have a real backend).

## Running it yourself
```
npm install
npm start
```
I wrote and syntax-checked all of this code and tested the licensing logic
directly with Node, and tested the activation screen / exit flow / native
bridge with a mocked `ElectronBridge` in a headless browser. **I have not
run the actual Electron GUI in this environment** — installing the real
Electron binary here would mean a large download I didn't want to force on
your behalf. Please run `npm start` locally and confirm the window opens,
the activation screen appears, and a generated key activates it, before
relying on this.

## Packaging an installer
```
npm run dist
```
This uses `electron-builder` (see the `build` field in `package.json`).
Before this works for real:
- Replace `YOUR_GITHUB_ORG`/`pos-tracker-releases` in `package.json` with a
  real GitHub repo you own, **containing only built installers, never
  source code** — that's the "release-only repo" the update checker
  (`electron-updater`) downloads from.
- For a trustworthy install on Windows, you'll want a real code-signing
  certificate (electron-builder supports this via `win.certificateFile` /
  env vars) — I haven't set one up since that requires a certificate you
  purchase yourself.

## What's real security here, and what isn't
- **Real:** the license is cryptographically signed (Ed25519) and bound to
  a specific Machine ID. Copying the license file to another computer does
  nothing — verification re-checks the machine ID every launch. Tampering
  with the key even slightly invalidates the signature.
- **Real:** Electron's main process truly intercepts the window close (X
  button, Alt+F4, Cmd+Q) before the window is allowed to close — this is a
  real OS-level hook, not a browser best-effort warning.
- **Not real "DRM":** anyone with full access to the compiled app and
  enough skill could, in principle, patch the binary to skip the license
  check entirely (this is true of essentially all client-side licensing —
  Adobe, games with cracks, etc. all face the same limit). This setup
  stops casual copying and gives you a clean way to issue/revoke trust; it
  will not stop a determined reverse engineer.
- **Not yet built:** the remote kill-switch / force-update / suspended
  screen are wired up in the code (`electron/remote-control.js`,
  `SuspendedScreen` in the app) but do nothing until you point
  `remoteControlUrl` at a real backend (Supabase, your own API, etc.) that
  returns `{ "suspended": false, "forceUpdate": false }` as JSON. Say the
  word when you're ready to set that up and I'll wire the other end.

## Files
- `electron/main.js` — window creation, real close-interception, IPC handlers
- `electron/preload.js` — exposes `window.ElectronBridge` to the app (same
  shape as the Android bridge, so the same web app code runs on both)
- `electron/license-store.js` — reads/writes/verifies the local license file
- `electron/remote-control.js` — kill-switch/force-update stub, no-op until configured
- `license-generator/` — your own offline tool, never ships to customers
- `app/index.html` — the compiled POS Tracker web app (copy a newer build here to update)
