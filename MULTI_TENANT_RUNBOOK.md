# POS Tracker — Multi-Tenant & Multi-Branch Runbook (v2)

## 1. Architecture Summary
* **Multi-Tenancy Model:** Shared PostgreSQL database & schema enforced by PostgreSQL **Row-Level Security (RLS)** on `tenant_id` (UUID) and `branch_id` (UUID).
* **Zero-Downtime Compatibility:** Legacy single-store routes (`/api/shops`, `/api/admin`) remain active while all new multi-tenant / multi-branch APIs run under `/api/v2/*`.
* **Application Role:** Migration `001` creates a `NOBYPASSRLS` role (`pos_app_user`). Set `ENFORCE_RLS_ROLE=true` in production so every `withRLS()` transaction drops privileges to `pos_app_user`.

## 2. Environment Variables (Railway / Local)
| Variable | Required | Description |
| :--- | :--- | :--- |
| `DATABASE_URL` | Yes | PostgreSQL connection string (auto-provided by Railway Postgres) |
| `JWT_SECRET` | Yes | Long random string signing access tokens |
| `SUPER_ADMIN_EMAIL` | No | Default: `superadmin` |
| `SUPER_ADMIN_PASSWORD` | No | Default: `Admin@2026` (change in production!) |
| `ENFORCE_RLS_ROLE` | Prod | Set `true` to run queries as `pos_app_user` (`NOBYPASSRLS`) |
| `SUPER_ADMIN_IP_ALLOWLIST` | Optional | Comma-separated IPs allowed for `/api/v2/super-admin/*` |

## 3. Running Migrations, Backfill & Rollback
```bash
cd server
npm install
npm run migrate            # Runs legacy schema + 001 RLS schema + 002 backfill from shops
npm run seed-admin         # Seeds Super Admin credentials
npm run migrate:rollback   # Rolls back multi-tenant tables (legacy shops untouched)
```

## 4. Key API Endpoints (v2)
* **Auth & Terminal Switching:**
  * `POST /api/v2/auth/login` — Tenant-aware login (password, 6-digit PIN, or pattern) returning 15m JWT + rotating refresh token
  * `POST /api/v2/auth/switch-cashier` — Fast PIN/Pattern switch on a registered branch terminal
  * `POST /api/v2/auth/pin-override` — Manager PIN/Pattern approval logged with cashier + manager IDs
  * `POST /api/v2/auth/refresh` — Rotating refresh token with reuse-detection family revocation
* **Super Admin Governance:**
  * `POST /api/v2/super-admin/login`
  * `GET /api/v2/super-admin/telemetry`
  * `GET / POST / PATCH /api/v2/super-admin/tenants`
  * `POST /api/v2/super-admin/impersonate` (mandatory reason + 15m token + audit log)
  * `POST /api/v2/super-admin/tenants/:tenantId/terminals/:terminalId/revoke`
* **Tenant & Branch Operations:**
  * `GET / POST /api/v2/branches`
  * `POST /api/v2/terminals`
  * `GET / POST /api/v2/staff`
  * `GET / POST /api/v2/products` & `PUT /api/v2/branches/:branchId/products/:productId/override`
  * `GET /api/v2/orders`, `GET /api/v2/orders/:orderId`, `GET /api/v2/reports/summary`
* **Offline-First Outbox & Delta Sync:**
  * `POST /api/v2/sync/outbox` — Bounded batch (<=100), idempotent (`UNIQUE (tenant_id, idempotency_key)`), atomic inventory delta, DLQ routing
  * `GET /api/v2/sync/delta?cursor=<sync_version>&limit=100` — Cursor-based monotonic pull
  * `GET /api/v2/sync/events?branchId=<uuid>` — Scoped `tenantId:branchId` SSE stream
  * `GET /api/v2/sync/dlq` — Dead-letter queue inspection

## 5. Automated Security & Sync Test Suite
```bash
DATABASE_URL="postgres://..." npm run test:mt
```
Verifies tenant isolation (404 + PostgreSQL RLS), branch isolation (403), RBAC & impersonation audit logs, manager PIN override, refresh token reuse revocation, idempotent outbox retries, concurrent atomic stock deductions, DLQ routing, and p95 < 150ms latency.
