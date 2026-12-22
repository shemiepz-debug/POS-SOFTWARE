# POS Tracker — Multi-Tenant / Multi-Branch All-Platform Repository

Production-grade **Multi-Tenant, Multi-Branch POS Platform** with PostgreSQL Row-Level Security (RLS), granular RBAC, rotating refresh tokens, offline-first outbox/delta sync, Super Admin governance, and automated builds for **Web, Android APK, iOS IPA, and Windows Desktop EXE**.

**Cloud Server URL:** `https://pos-software-production-2ea4918b.up.railway.app`

---

## Repository Structure

| Path | Description |
| :--- | :--- |
| `.github/workflows/build-all.yml` | Builds Android `.apk`, iOS `.ipa`, and Windows `.exe` in one run |
| `.github/workflows/build-android.yml` | Builds Android Debug & Release `.apk` only |
| `.github/workflows/build-ios.yml` | Builds unsigned iOS `.ipa` via XcodeGen on macOS runner |
| `.github/workflows/test-multi-tenant.yml` | Spins up PostgreSQL 16 and runs RLS, RBAC, Sync & latency tests on every push |
| `server/` | Node.js + Express + PostgreSQL v1 (legacy) & v2 (Multi-Tenant RLS) backend + `/admin` UI |
| `web/index.html` | Single-file Web POS + Super Admin portal (source of truth for all clients) |
| `android/` | Native Android Kotlin WebView project |
| `ios/` | Native iOS Swift WKWebView + XcodeGen project |
| `desktop-electron/` | Windows / macOS / Linux Electron app + license generator |
| `scripts/` | `sync-web.js` (copies `web/index.html` to all targets) & `test-all.js` (syntax/integrity checks) |

---

## How to Upload All Files to GitHub

### Method A: Windows PowerShell / CMD (Recommended — Uploads All Files Including `.github/`)
1. Extract `POSTracker-GitHub-Complete.zip` into a folder (e.g. `C:\POS-Tracker`).
2. Create an empty repository on GitHub (do **not** add a README or `.gitignore`).
3. Open **PowerShell** inside `C:\POS-Tracker` and run:
   ```powershell
   git init
   git add .
   git commit -m "Multi-Tenant POS Tracker v2 (All Platforms + RLS + Actions)"
   git branch -M main
   git remote add origin https://github.com/<YOUR_USERNAME>/<YOUR_REPO>.git
   git push -u origin main
   ```

### Method B: GitHub Web Browser (Drag-and-Drop)
> **Important:** Browser drag-and-drop often skips hidden folders starting with a dot (`.github`, `.gitignore`) and limits uploads to 100 files at a time.
1. Extract `POSTracker-GitHub-Complete.zip` on your PC.
2. In your GitHub repo, click **uploading an existing file** (or **Add file -> Upload files**).
3. Drag and drop **`android`**, **`desktop-electron`**, **`ios`**, **`scripts`**, **`server`**, **`web`**, and **`README.md`** into the upload box (under 100 files total), then click **Commit changes**.
4. To add the 4 workflow files inside `.github/workflows/`:
   * Click **Add file -> Create new file**.
   * Type `.github/workflows/build-all.yml` as the filename, paste its contents from the extracted folder, and click **Commit changes**.
   * Repeat for `.github/workflows/build-android.yml`, `.github/workflows/build-ios.yml`, and `.github/workflows/test-multi-tenant.yml`.

---

## Railway Cloud Server Deployment

1. Open your Railway project -> connect your GitHub repository.
2. Go to **Service Settings -> Source -> Root Directory** and set it to:
   ```text
   server
   ```
3. Attach a **PostgreSQL** service in the same Railway project (`DATABASE_URL` is injected automatically).
4. Add these **Variables** to your server service:
   * `JWT_SECRET` — a long random string (32+ characters)
   * `ENFORCE_RLS_ROLE` — `true` (drops query privileges to `pos_app_user` with `NOBYPASSRLS`)
   * `SUPER_ADMIN_EMAIL` — your Super Admin login email
   * `SUPER_ADMIN_PASSWORD` — your strong Super Admin password
   * `PUBLIC_SERVER_URL` — your Railway public domain URL
5. Deploy! On boot, `server/index.js` runs `001_multi_tenant_schema_and_rls.sql` and `002_backfill_from_legacy_shops.sql` automatically with zero downtime.

---

## Building Android APK, iOS IPA & Windows EXE on GitHub Actions

1. Open your GitHub repository -> click the **Actions** tab.
2. Select **Build All Platforms (Android APK + iOS IPA + Windows EXE)** -> click **Run workflow**.
3. Wait ~5-8 minutes for all jobs to turn green, then scroll to **Artifacts** to download:
   * `POS-Tracker-Android-APK` (`Debug.apk` & `Release.apk`)
   * `POS-Tracker-iOS-IPA` (`POS-Tracker-iOS-Unsigned.ipa`)
   * `POS-Tracker-Windows-EXE` (Windows NSIS installer `.exe`)

---

## Running Tests & Updating the Frontend Locally

```bash
# Sync web/index.html into android/, ios/, desktop-electron/, and server/public/app.html
node scripts/sync-web.js

# Run static verification across all HTML & server modules
node scripts/test-all.js

# Run full PostgreSQL RLS, RBAC, Sync & p95 latency tests
cd server
npm install
DATABASE_URL="postgres://..." npm run test:mt
```

## Android APK (GitHub Actions)

1. Push this repository to GitHub.
2. Open **Actions → Build Android APK → Run workflow**.
3. Download **POS-Tracker-APK** from the run's Artifacts. It contains one file, `POS-Tracker.apk`.

The APK is signed with the debug key unless you add these repository secrets: `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`. Install it on Android 10 or newer.

The app loads the POS from its bundled HTML and talks to the server URL in `MainActivity.kt`. The Rust backend lives in `server-rust/`. Deploy it to that URL before using the app.
