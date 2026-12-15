# POS Tracker Kuwait — Railway Server & Owner Live Dashboard

## 1. Deploy on Railway (Recommended)
1. Upload this folder to a **GitHub repository** (e.g., `pos-tracker-server`).
2. Open **Railway.app** -> **New Project** -> **Deploy from GitHub repo** -> select `pos-tracker-server`.
3. (Recommended) Add a **PostgreSQL** database in the same Railway project. Railway automatically injects `DATABASE_URL`.
   - *Note:* If you don't add PostgreSQL, the server automatically saves data to `/data/pos_store.json` (attach a Railway Volume at `/data`).
4. Go to **Variables** tab in Railway and set:
   - `API_KEY` = (your secret key, e.g., `pos_kuwait_secret_2026`)
   - `OWNER_PASSWORD` = (password for the Owner Live Dashboard)
5. Go to **Settings -> Networking -> Generate Domain** to get your live URL (e.g. `https://pos-tracker-production.up.railway.app`).

## 2. Connect from POS App
In the POS App -> **Settings -> Offline & Server Sync**:
- **Server Endpoint URL:** `https://your-railway-domain.up.railway.app`
- **API Key:** (same `API_KEY` you set in Railway)
- Click **Test Connection** and enable **Auto-Sync**.

## 3. Future Server Migration (Render / VPS / Any Host)
1. Open the Owner Live Dashboard (`https://your-old-server/`) and click **Download Server Backup (.json)**.
2. Deploy this exact same folder on your new server (Render, VPS, etc.).
3. Restore the backup via `POST /api/owner/import`, then simply update the **Server Endpoint URL** inside POS App Settings.
