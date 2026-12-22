-- =============================================================================
-- POS Tracker — Phase 1: Multi-Tenant / Multi-Branch Schema + PostgreSQL RLS
-- Idempotent migration (safe to run multiple times).
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Sequence for monotonic cursor-based delta sync versions
CREATE SEQUENCE IF NOT EXISTS sync_version_seq START WITH 1;

-- Non-superuser application role so RLS cannot be bypassed accidentally
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pos_app_user') THEN
    CREATE ROLE pos_app_user NOLOGIN NOBYPASSRLS;
  END IF;
EXCEPTION WHEN insufficient_privilege OR duplicate_object THEN
  NULL;
END $$;

-- -----------------------------------------------------------------------------
-- 1. Platform & Tenancy Core
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS tenants (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  legacy_shop_id  TEXT UNIQUE,
  name            TEXT NOT NULL,
  name_ar         TEXT,
  plan            TEXT NOT NULL DEFAULT 'standard',
  branch_limit    INT  NOT NULL DEFAULT 20,
  terminal_limit  INT  NOT NULL DEFAULT 50,
  status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
  suspend_reason  TEXT,
  feature_flags   JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  deleted_at      TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS branches (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  code            TEXT NOT NULL,
  name            TEXT NOT NULL,
  city            TEXT,
  phone           TEXT,
  address         TEXT,
  active          BOOLEAN NOT NULL DEFAULT true,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, code)
);

CREATE TABLE IF NOT EXISTS branch_settings (
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id       UUID PRIMARY KEY REFERENCES branches(id) ON DELETE CASCADE,
  tax_rate_pct    NUMERIC(6,3) NOT NULL DEFAULT 0,
  receipt_footer  TEXT,
  currency        TEXT NOT NULL DEFAULT 'KWD',
  settings        JSONB NOT NULL DEFAULT '{}'::jsonb,
  sync_version    BIGINT NOT NULL DEFAULT nextval('sync_version_seq'),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS registers (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id       UUID NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
  terminal_id     TEXT NOT NULL,
  name            TEXT NOT NULL,
  api_key_hash    TEXT NOT NULL,
  active          BOOLEAN NOT NULL DEFAULT true,
  revoked_at      TIMESTAMPTZ,
  last_seen_at    TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, terminal_id)
);

-- -----------------------------------------------------------------------------
-- 2. RBAC, Users & Rotating Refresh Tokens
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS roles (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name            TEXT NOT NULL,
  scope           TEXT NOT NULL CHECK (scope IN ('tenant', 'assigned_branches', 'branch')),
  is_system       BOOLEAN NOT NULL DEFAULT false,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS permissions (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  code            TEXT NOT NULL UNIQUE,
  description     TEXT
);

CREATE TABLE IF NOT EXISTS role_permissions (
  role_id         UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id   UUID NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS users (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  legacy_emp_id   TEXT,
  username        TEXT NOT NULL,
  full_name       TEXT NOT NULL,
  email           TEXT,
  phone           TEXT,
  password_hash   TEXT,
  pin_hash        TEXT,
  pin_salt        TEXT,
  pin_iter        INT  NOT NULL DEFAULT 310000,
  auth_type       TEXT NOT NULL DEFAULT 'pin' CHECK (auth_type IN ('pin', 'pattern', 'password')),
  role_id         UUID REFERENCES roles(id),
  status          TEXT NOT NULL DEFAULT 'Active' CHECK (status IN ('Active', 'Disabled')),
  mfa_enabled     BOOLEAN NOT NULL DEFAULT false,
  mfa_secret      TEXT,
  failed_attempts INT  NOT NULL DEFAULT 0,
  locked_until    TIMESTAMPTZ,
  hourly_rate     NUMERIC(12,3) NOT NULL DEFAULT 0,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, username)
);

CREATE TABLE IF NOT EXISTS user_branch_assignments (
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  branch_id       UUID NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, branch_id)
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  family_id       UUID NOT NULL,
  token_hash      TEXT NOT NULL UNIQUE,
  terminal_id     TEXT,
  expires_at      TIMESTAMPTZ NOT NULL,
  revoked_at      TIMESTAMPTZ,
  replaced_by     UUID REFERENCES refresh_tokens(id),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- -----------------------------------------------------------------------------
-- 3. Catalog (Tenant Defaults + Optional Branch Overrides)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS categories (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name            TEXT NOT NULL,
  name_ar         TEXT,
  color           TEXT,
  discount_pct    NUMERIC(6,2) NOT NULL DEFAULT 0,
  description     TEXT,
  sync_version    BIGINT NOT NULL DEFAULT nextval('sync_version_seq'),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS taxes (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name            TEXT NOT NULL,
  rate_pct        NUMERIC(6,3) NOT NULL DEFAULT 0,
  is_default      BOOLEAN NOT NULL DEFAULT false,
  sync_version    BIGINT NOT NULL DEFAULT nextval('sync_version_seq'),
  UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS products (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  legacy_prod_id  TEXT,
  sku             TEXT NOT NULL,
  name            TEXT NOT NULL,
  name_ar         TEXT,
  category_name   TEXT,
  cost            NUMERIC(12,3) NOT NULL DEFAULT 0,
  price           NUMERIC(12,3) NOT NULL DEFAULT 0,
  tax_pct         NUMERIC(6,3)  NOT NULL DEFAULT 0,
  available       BOOLEAN NOT NULL DEFAULT true,
  has_sides       BOOLEAN NOT NULL DEFAULT false,
  variants        JSONB NOT NULL DEFAULT '[]'::jsonb,
  expiry_date     DATE,
  sync_version    BIGINT NOT NULL DEFAULT nextval('sync_version_seq'),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, sku)
);

CREATE TABLE IF NOT EXISTS branch_product_overrides (
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id       UUID NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
  product_id      UUID NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  price_override  NUMERIC(12,3),
  tax_override    NUMERIC(6,3),
  available       BOOLEAN,
  sync_version    BIGINT NOT NULL DEFAULT nextval('sync_version_seq'),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (branch_id, product_id)
);

CREATE TABLE IF NOT EXISTS customers (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  legacy_cust_id  TEXT,
  name            TEXT NOT NULL,
  phone           TEXT,
  email           TEXT,
  category        TEXT DEFAULT 'General',
  balance         NUMERIC(12,3) NOT NULL DEFAULT 0,
  sync_version    BIGINT NOT NULL DEFAULT nextval('sync_version_seq'),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS suppliers (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  legacy_sup_id   TEXT,
  name            TEXT NOT NULL,
  contact         TEXT,
  phone           TEXT,
  email           TEXT,
  balance         NUMERIC(12,3) NOT NULL DEFAULT 0,
  sync_version    BIGINT NOT NULL DEFAULT nextval('sync_version_seq'),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS discounts (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  code            TEXT NOT NULL,
  kind            TEXT NOT NULL CHECK (kind IN ('percent', 'fixed')),
  value           NUMERIC(12,3) NOT NULL,
  active          BOOLEAN NOT NULL DEFAULT true,
  sync_version    BIGINT NOT NULL DEFAULT nextval('sync_version_seq'),
  UNIQUE (tenant_id, code)
);

-- -----------------------------------------------------------------------------
-- 4. Operational Tables (Branch-Scoped, Append-Only Financial Records)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS inventory_levels (
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id       UUID NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
  product_id      UUID NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  quantity        NUMERIC(14,3) NOT NULL DEFAULT 0,
  sync_version    BIGINT NOT NULL DEFAULT nextval('sync_version_seq'),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (branch_id, product_id)
);

CREATE TABLE IF NOT EXISTS inventory_ledger (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id       UUID NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
  product_id      UUID NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  delta_qty       NUMERIC(14,3) NOT NULL,
  reason          TEXT NOT NULL,
  ref_id          TEXT,
  created_by      UUID REFERENCES users(id),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS shifts (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id       UUID NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
  opened_by       TEXT,
  opening_cash    NUMERIC(12,3) NOT NULL DEFAULT 0,
  system_cash     NUMERIC(12,3),
  actual_cash     NUMERIC(12,3),
  difference      NUMERIC(12,3),
  is_open         BOOLEAN NOT NULL DEFAULT true,
  sync_version    BIGINT NOT NULL DEFAULT nextval('sync_version_seq'),
  opened_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  closed_at       TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS orders (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id       UUID NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
  receipt_number  TEXT NOT NULL,
  record_type     TEXT NOT NULL DEFAULT 'sale' CHECK (record_type IN ('sale', 'refund', 'void')),
  parent_order_id UUID REFERENCES orders(id),
  salesperson     TEXT,
  customer_name   TEXT,
  payment_method  TEXT NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('Paid', 'Unpaid', 'Returned', 'Voided')),
  subtotal        NUMERIC(12,3) NOT NULL DEFAULT 0,
  discount        NUMERIC(12,3) NOT NULL DEFAULT 0,
  tax             NUMERIC(12,3) NOT NULL DEFAULT 0,
  tip             NUMERIC(12,3) NOT NULL DEFAULT 0,
  total           NUMERIC(12,3) NOT NULL DEFAULT 0,
  paid_amount     NUMERIC(12,3) NOT NULL DEFAULT 0,
  terminal_id     TEXT,
  idempotency_key TEXT,
  sync_version    BIGINT NOT NULL DEFAULT nextval('sync_version_seq'),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, branch_id, receipt_number),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS order_items (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id       UUID NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
  order_id        UUID NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  product_id      UUID REFERENCES products(id),
  name            TEXT NOT NULL,
  qty             NUMERIC(12,3) NOT NULL,
  unit_price      NUMERIC(12,3) NOT NULL,
  unit_cost       NUMERIC(12,3) NOT NULL DEFAULT 0,
  sides           JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE TABLE IF NOT EXISTS payments (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id       UUID NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
  order_id        UUID NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  method          TEXT NOT NULL,
  amount          NUMERIC(12,3) NOT NULL,
  idempotency_key TEXT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS sync_outbox (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id       UUID NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
  terminal_id     TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  entity_type     TEXT NOT NULL,
  payload         JSONB NOT NULL,
  status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'applied', 'dlq')),
  error_message   TEXT,
  sync_version    BIGINT,
  client_ts       TIMESTAMPTZ NOT NULL DEFAULT now(),
  processed_at    TIMESTAMPTZ,
  UNIQUE (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id            UUID REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id            UUID REFERENCES branches(id) ON DELETE SET NULL,
  actor_id             TEXT,
  actor_role           TEXT,
  approving_manager_id TEXT,
  impersonated_by      TEXT,
  request_id           TEXT,
  action               TEXT NOT NULL,
  details              TEXT,
  ip_address           TEXT,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- -----------------------------------------------------------------------------
-- 5. Composite Indexes (leading with tenant_id / branch_id)
-- -----------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_branches_tenant        ON branches (tenant_id);
CREATE INDEX IF NOT EXISTS idx_registers_branch       ON registers (tenant_id, branch_id, active);
CREATE INDEX IF NOT EXISTS idx_users_tenant           ON users (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_refresh_family         ON refresh_tokens (tenant_id, family_id);
CREATE INDEX IF NOT EXISTS idx_products_tenant_sku    ON products (tenant_id, sku);
CREATE INDEX IF NOT EXISTS idx_products_tenant_sync   ON products (tenant_id, sync_version);
CREATE INDEX IF NOT EXISTS idx_overrides_branch_sync  ON branch_product_overrides (tenant_id, branch_id, sync_version);
CREATE INDEX IF NOT EXISTS idx_inv_levels_lookup      ON inventory_levels (tenant_id, branch_id, product_id);
CREATE INDEX IF NOT EXISTS idx_inv_levels_sync        ON inventory_levels (tenant_id, branch_id, sync_version);
CREATE INDEX IF NOT EXISTS idx_inv_ledger_branch      ON inventory_ledger (tenant_id, branch_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_orders_branch_created  ON orders (tenant_id, branch_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_orders_branch_sync     ON orders (tenant_id, branch_id, sync_version);
CREATE INDEX IF NOT EXISTS idx_order_items_order      ON order_items (tenant_id, branch_id, order_id);
CREATE INDEX IF NOT EXISTS idx_payments_order         ON payments (tenant_id, branch_id, order_id);
CREATE INDEX IF NOT EXISTS idx_outbox_status          ON sync_outbox (tenant_id, branch_id, status, client_ts);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_created   ON audit_logs (tenant_id, created_at DESC);

-- -----------------------------------------------------------------------------
-- 6. Row-Level Security (RLS) Functions & Policies
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app_is_super_admin() RETURNS BOOLEAN AS $$
  SELECT COALESCE(current_setting('app.is_super_admin', true), 'false') = 'true';
$$ LANGUAGE sql STABLE;

CREATE OR REPLACE FUNCTION app_current_tenant_id() RETURNS UUID AS $$
  SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;
$$ LANGUAGE sql STABLE;

CREATE OR REPLACE FUNCTION app_current_branch_id() RETURNS UUID AS $$
  SELECT NULLIF(current_setting('app.current_branch_id', true), '')::uuid;
$$ LANGUAGE sql STABLE;

DO $$
DECLARE
  tbl TEXT;
  tenant_tables TEXT[] := ARRAY[
    'branches', 'roles', 'users', 'user_branch_assignments', 'refresh_tokens',
    'categories', 'taxes', 'products', 'customers', 'suppliers', 'discounts', 'audit_logs'
  ];
BEGIN
  FOREACH tbl IN ARRAY tenant_tables LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', tbl);
    EXECUTE format('DROP POLICY IF EXISTS rls_tenant_isolation ON %I;', tbl);
    EXECUTE format($p$
      CREATE POLICY rls_tenant_isolation ON %I
      USING (app_is_super_admin() OR tenant_id = app_current_tenant_id())
      WITH CHECK (app_is_super_admin() OR tenant_id = app_current_tenant_id());
    $p$, tbl);
  END LOOP;
END $$;

DO $$
DECLARE
  tbl TEXT;
  branch_tables TEXT[] := ARRAY[
    'branch_settings', 'registers', 'branch_product_overrides', 'inventory_levels',
    'inventory_ledger', 'shifts', 'orders', 'order_items', 'payments', 'sync_outbox'
  ];
BEGIN
  FOREACH tbl IN ARRAY branch_tables LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', tbl);
    EXECUTE format('DROP POLICY IF EXISTS rls_branch_isolation ON %I;', tbl);
    EXECUTE format($p$
      CREATE POLICY rls_branch_isolation ON %I
      USING (
        app_is_super_admin()
        OR (
          tenant_id = app_current_tenant_id()
          AND (app_current_branch_id() IS NULL OR branch_id = app_current_branch_id())
        )
      )
      WITH CHECK (
        app_is_super_admin()
        OR (
          tenant_id = app_current_tenant_id()
          AND (app_current_branch_id() IS NULL OR branch_id = app_current_branch_id())
        )
      );
    $p$, tbl);
  END LOOP;
END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pos_app_user') THEN
    GRANT USAGE ON SCHEMA public TO pos_app_user;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO pos_app_user;
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO pos_app_user;
  END IF;
EXCEPTION WHEN insufficient_privilege THEN
  NULL;
END $$;
