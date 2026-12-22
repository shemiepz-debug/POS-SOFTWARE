# POS Tracker Server (Rust port)

A Rust port of `server/` from POS Tracker v7: Axum 0.7, sqlx 0.7 (Postgres), jsonwebtoken, PBKDF2 and bcrypt.

It runs the same database schema and migrations, issues tokens that the Node server can verify with the same `JWT_SECRET`, and reads PIN hashes that the Node server wrote.

## Requirements

- Rust 1.85 or newer. Built and tested with Rust 1.91.
- PostgreSQL 13 or newer (tested on 16)

## Run

```bash
cp .env.example .env          # then fill in DATABASE_URL and JWT_SECRET
cp ../server/public/app.html ./public/   # the web POS (public/admin.html ships with this project)
cargo run --release
```

On start, the server runs `db/schema.sql`, then the two multi-tenant migrations. Both are idempotent, the same as the Node boot sequence.

Behind Railway, set the root directory to this folder, attach Postgres, and set `DATABASE_URL`, `JWT_SECRET`, and `PUBLIC_SERVER_URL`.

## Ported endpoints

| Area | Routes |
| --- | --- |
| Health and config | `GET /health`, `GET /api/client-config`, `GET /` (app.html), `GET /admin` (Super Admin console, public/admin.html) |
| Legacy shop sync (used by the web POS) | `POST /api/shops`, `GET /api/shops/:id/sync`, `POST /api/shops/:id/sync`, `GET /api/shops/:id/status`, `GET /api/shops/:id/events` (SSE) |
| v2 auth | `POST /api/v2/auth/login`, `switch-cashier`, `pin-override`, `refresh`, `logout` |
| v2 sync | `POST /api/v2/sync/outbox`, `GET /api/v2/sync/delta`, `GET /api/v2/sync/events` (SSE), `GET /api/v2/sync/dlq` |
| v2 tenant admin | branches, terminals, staff, products, branch price/availability overrides, orders, `reports/summary` |

Row-level security works the same way as in Node. Every transaction sets `app.is_super_admin`, `app.current_tenant_id` and `app.current_branch_id`. With `ENFORCE_RLS_ROLE=true`, each transaction also runs `SET LOCAL ROLE pos_app_user`.

## Super Admin console

Open `/admin` on the server. The console covers the Dashboard (fleet KPIs, items needing attention, sales by brand, health), Shops and staff, Tenants, Activity and audit, and Account and server.

It is a single HTML file with no build step. Sessions last 12 hours and stay in the browser tab.

## Super Admin

One server handles both kinds of login. Super Admin tokens and POS tokens are signed with the same `JWT_SECRET`, so tokens issued by the Node server keep working.

| Area | Routes |
| --- | --- |
| Legacy Super Admin (`/admin` UI) | `POST /api/admin/login`, `credentials`, `shops` (list/create/rename/delete), `shops/:id/bootstrap`, `shops/:id/branches`, `shops/:id/suspend`, `shops/:id/force-update`, `shops/:id/staff` (list/add/patch/delete), `audit-log` |
| v2 Super Admin | `POST /api/v2/super-admin/login`, `credentials`, `telemetry`, `tenants` (list/create/patch), `tenants/:id` (detail with branches, terminals, users, 14-day sales, audit), `impersonate`, `tenants/:id/terminals/:tid/revoke`, `audit-logs` |

The Super Admin account is created from the environment at startup:

- `SUPER_ADMIN_EMAIL` and `SUPER_ADMIN_PASSWORD` (at least 8 characters). There is no default password.
- Once the password has been changed in the app, startup no longer resets it. Set `RESET_SUPER_ADMIN=true` once to force a reset.
- `SUPER_ADMIN_IP_ALLOWLIST` (comma-separated) restricts the v2 Super Admin API to listed client IPs. It is optional.

Creating a tenant requires an owner PIN when an owner username is given. The Node server defaulted to `123456`.

## Not yet ported

- **Owner email reports:** `POST /api/shops/:id/send-report`, `/test-email`, `GET /email-logs`. The web POS calls `send-report` for daily and monthly closing emails. This needs an SMTP client (lettre) or the Resend HTTP API.

## Intentional differences from the Node server

- **Backfill migration fixed.** `db/migrations/002_backfill_from_legacy_shops.sql` joined every user to every branch of their tenant, and it runs on every boot. Each restart silently gave every cashier access to all branches. It now assigns only users who have no branch yet, and only to their first branch. The Node server runs the original file, so it has the same bug until it is patched.
- **Permission cache cleared on tenant changes.** Suspending or reactivating a tenant takes effect immediately, not after the 60-second cache expires.
- **`JWT_SECRET` is required.** The Node server fell back to a hard-coded secret (`pos-tracker-jwt-secret-shamiepz-2026`) when the variable was unset. That makes forged tokens possible. This server refuses to start without a secret of 32+ characters.
- **No default Super Admin password.** The Node server seeded `Admin@2026` if no password was set. This port needs `SUPER_ADMIN_PASSWORD` in the environment.
- **NUMERIC columns serialise as JSON numbers.** The Node `pg` driver returned them as strings. Code that calls `Number(x)` on them works either way.
- **Unique-constraint errors** return 409 only for real constraint violations. Other database errors return 500. Node returned 409 for every error in those routes.
- **SSL:** sqlx uses `sslmode=prefer` by default, so it works with local, Railway-internal and proxy URLs. The Node SSL heuristics are not copied.
- **Cache-Control headers** on the sync routes are not set.

## Layout

```
src/
  main.rs            router, startup, health, static files
  config.rs          environment variables
  db.rs              pool, RLS transactions, migrations, audit writes
  auth.rs            roles, JWT, refresh rotation, PIN hashing, rate limiting
  extract.rs         Auth extractor (the authenticate + RBAC middleware)
  realtime.rs        SSE fan-out, one channel per shop or tenant:branch
  error.rs           ApiError (same JSON shape as sendError), request ids
  util.rs            JS-compatible parsing helpers
  routes/            legacy.rs, admin.rs, super_admin.rs, v2_auth.rs, v2_sync.rs, v2_admin.rs
db/                  schema.sql and migrations, embedded at compile time
```
