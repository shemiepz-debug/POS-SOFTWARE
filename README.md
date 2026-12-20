# POS Tracker — Cloud Server (Super Admin Panel + Multi-Device Sync)

Deploy this on Railway (or any host that gives you a Postgres database and
runs Node). It does two jobs:
1. Lets every shop's data be reached from more than one device (phone +
   tablet + desktop all seeing the same sales/products/customers).
2. Gives you a Super Admin Panel to see every shop, suspend one (kill
   switch), and flag it for a required update.

## Deploy to Railway
1. Push this `server/` folder to its own GitHub repo.
2. railway.app → New Project → Deploy from GitHub repo → pick that repo.
3. In the same project: **+ New → Database → Add PostgreSQL**. Railway
   automatically sets `DATABASE_URL` on your service — you don't need to
   copy/paste it yourself.
4. On your service, add these Variables:
   - `JWT_SECRET` — any long random string (used to sign admin login tokens)
   - `SUPER_ADMIN_EMAIL` / `SUPER_ADMIN_PASSWORD` — only needed once, for seeding (see below)
5. Railway gives your service a public URL like `https://pos-software-production-2ea4918b.up.railway.app`.
   That's the "Server Address" you paste into the POS app's
   Settings → Offline & Future Sync → Cloud Server Connection.
6. Run the one-time setup commands (Railway's dashboard has a "Run a
   command" / shell option, or run locally against `DATABASE_URL` from
   Railway's Variables tab):
   ```
   npm install
   npm run migrate        # creates the tables
   npm run seed-admin     # creates your super-admin login (reads SUPER_ADMIN_EMAIL/PASSWORD)
   ```
7. Open `https://pos-software-production-2ea4918b.up.railway.app/admin/` and sign in with the
   super-admin email/password you just seeded.

## What I actually tested (not just wrote)
I ran a real Postgres database and this server locally and tested, through
real HTTP requests and a real browser:
- Admin login (right/wrong password), shop list, suspend/unsuspend,
  force-update toggle, delete, audit log — all through the Super Admin
  Panel's UI.
- A shop created on "Device A", its data pushed to the server, and
  "Device B" (after restoring Device A's backup, which carries the same
  server shop-id and key) pulling that same data on open.
- Suspending a shop from the Super Admin Panel actually locked "Device B"
  out within one manual sync (and it polls automatically every 20s even
  with no local changes).

## Honest limits of this v1
- **Conflict handling is "last write wins"**, not a real merge. If two
  devices are both used at the same time for the same shop and both go
  offline-then-online, whichever pushes last overwrites the other's
  changes from that session. Fine for "one active register, synced to the
  cloud for backup/reporting", not yet safe for "two cashiers ringing up
  sales simultaneously on two devices". Tell me if you need real
  multi-device-at-once support — it's a bigger change (per-record syncing
  instead of one big blob).
- **"Force Update" has no real update mechanism for the web/Android
  build** — there's no app store or installer to push through. Turning it
  on just blocks the terminal with a message asking the shop to contact
  you; you'd still need to manually get them a newer `POS_Tracker.html` or
  APK. The Electron desktop build is the only one with a true auto-updater
  (via `electron-updater`), covered in its own README.
- **The whole shop's data moves as one JSON blob**, not individual tables
  per sale/product. This was a deliberate choice to keep the server a thin
  sync layer rather than rewriting the entire app's data model — it works
  well up to a reasonably large shop's history, but isn't built for
  reporting across thousands of shops' worth of data on the server side.
- No rate limiting, no email verification, no password-reset-by-email for
  the super admin (if you lose that password, reseed it from the Railway
  shell with `npm run seed-admin` again).

## Owner Email Reports (Daily Closing & Last-Day-of-Month Closing)
After deploying, run `npm install` and `npm run migrate` (creates `email_report_logs`), then add either SMTP variables OR a Resend API key to Railway Variables:

### Option A: Gmail / Zoho / Outlook / Custom SMTP
- `SMTP_HOST` = `smtp.gmail.com`
- `SMTP_PORT` = `465`
- `SMTP_SECURE` = `true`
- `SMTP_USER` = `yourshop@gmail.com`
- `SMTP_PASS` = your 16-character Google App Password
- `SMTP_FROM` = `POS Tracker <yourshop@gmail.com>`

### Option B: Resend API
- `RESEND_API_KEY` = `re_xxxxxxxxx`
- `SMTP_FROM` = `POS Tracker <reports@yourdomain.com>`
