-- =============================================================================
-- POS Tracker — Phase 1 Backfill: Legacy `shops` JSONB -> Multi-Tenant Tables
-- Idempotent & zero-downtime (legacy `shops` table remains intact).
-- =============================================================================
BEGIN;
SET LOCAL app.is_super_admin = 'true';

-- 1. Seed global permission catalog
INSERT INTO permissions (code, description) VALUES
  ('tenants:manage:global',          'Create, update, soft-delete tenants and plans'),
  ('tenants:suspend:global',         'Suspend or unsuspend tenants'),
  ('tenants:impersonate:global',     'Impersonate a tenant admin with mandatory audit reason'),
  ('telemetry:view:global',          'View cross-tenant platform health without PII'),
  ('branches:manage:tenant',         'Create and configure branches within tenant'),
  ('terminals:manage:tenant',        'Register and revoke branch POS terminals'),
  ('staff:manage:tenant',            'Manage staff and branch assignments across tenant'),
  ('staff:manage:branch',            'Manage staff within assigned branch'),
  ('products:manage:tenant',         'Manage global tenant catalog and categories'),
  ('products:price_override:branch', 'Set branch-specific product pricing and availability'),
  ('inventory:adjust:branch',        'Adjust stock levels and run counts in branch'),
  ('inventory:transfer:tenant',      'Transfer stock between tenant branches'),
  ('orders:create:branch',           'Create POS checkout orders on active branch'),
  ('orders:refund:branch',           'Refund or return orders within branch'),
  ('orders:void:branch',             'Void paid orders with manager approval'),
  ('shifts:manage:branch',           'Open/close cash register shifts and Z-reports'),
  ('reports:view:branch',            'View single-branch reports'),
  ('reports:view:assigned_branches', 'View reports across assigned branches'),
  ('reports:view:tenant',            'View consolidated tenant-wide reports'),
  ('audit:view:assigned_branches',   'Read audit logs for assigned branches'),
  ('audit:view:tenant',              'Read tenant-wide audit logs'),
  ('sync:dlq:tenant',                'Inspect and retry sync dead-letter queue entries')
ON CONFLICT (code) DO NOTHING;

-- 2. Backfill tenants from legacy shops
INSERT INTO tenants (legacy_shop_id, name, name_ar, status, suspend_reason)
SELECT
  s.id,
  s.name,
  COALESCE(s.data->'settings'->>'storeNameAr', s.name),
  CASE WHEN s.suspended THEN 'suspended' ELSE 'active' END,
  s.suspend_reason
FROM shops s
ON CONFLICT (legacy_shop_id) DO NOTHING;

-- 3. Backfill branches from legacy shops.data->'branches'
INSERT INTO branches (tenant_id, code, name, city, phone, active)
SELECT
  t.id,
  COALESCE(b->>'id', 'br-1'),
  COALESCE(b->>'name', t.name),
  b->>'city',
  b->>'phone',
  COALESCE((b->>'active')::boolean, true)
FROM shops s
JOIN tenants t ON t.legacy_shop_id = s.id
CROSS JOIN LATERAL jsonb_array_elements(
  CASE
    WHEN jsonb_typeof(s.data->'branches') = 'array' AND jsonb_array_length(s.data->'branches') > 0
      THEN s.data->'branches'
    ELSE jsonb_build_array(jsonb_build_object('id', 'br-1', 'name', s.name, 'active', true))
  END
) AS b
ON CONFLICT (tenant_id, code) DO NOTHING;

-- 4. Seed branch_settings for each branch
INSERT INTO branch_settings (tenant_id, branch_id, currency)
SELECT b.tenant_id, b.id, 'KWD'
FROM branches b
ON CONFLICT (branch_id) DO NOTHING;

-- 5. Seed the 6 tenant-level default system roles per tenant (Super Admin is platform-tier)
INSERT INTO roles (tenant_id, name, scope, is_system)
SELECT t.id, r.name, r.scope, true
FROM tenants t
CROSS JOIN (VALUES
  ('Tenant Owner',     'tenant'),
  ('Regional Manager', 'assigned_branches'),
  ('Branch Manager',   'branch'),
  ('Cashier',          'branch'),
  ('Inventory Clerk',  'branch'),
  ('Accountant',       'assigned_branches')
) AS r(name, scope)
ON CONFLICT (tenant_id, name) DO NOTHING;

-- 6. Backfill products + branch inventory levels from legacy shops.data->'products'
INSERT INTO products (tenant_id, legacy_prod_id, sku, name, name_ar, category_name, cost, price, tax_pct, available, has_sides)
SELECT
  t.id,
  p->>'id',
  COALESCE(NULLIF(p->>'sku', ''), p->>'id'),
  COALESCE(p->>'name', 'Unnamed'),
  p->>'nameAr',
  p->>'category',
  COALESCE((p->>'cost')::numeric, 0),
  COALESCE((p->>'price')::numeric, 0),
  COALESCE((p->>'tax')::numeric, 0),
  COALESCE((p->>'available')::boolean, true),
  COALESCE((p->>'hasSides')::boolean, false)
FROM shops s
JOIN tenants t ON t.legacy_shop_id = s.id
CROSS JOIN LATERAL jsonb_array_elements(
  CASE WHEN jsonb_typeof(s.data->'products') = 'array' THEN s.data->'products' ELSE '[]'::jsonb END
) AS p
ON CONFLICT (tenant_id, sku) DO NOTHING;

INSERT INTO inventory_levels (tenant_id, branch_id, product_id, quantity)
SELECT
  pr.tenant_id,
  br.id,
  pr.id,
  COALESCE((p->>'stock')::numeric, 0)
FROM shops s
JOIN tenants t ON t.legacy_shop_id = s.id
JOIN LATERAL (SELECT id FROM branches WHERE tenant_id = t.id ORDER BY created_at ASC LIMIT 1) br ON true
CROSS JOIN LATERAL jsonb_array_elements(
  CASE WHEN jsonb_typeof(s.data->'products') = 'array' THEN s.data->'products' ELSE '[]'::jsonb END
) AS p
JOIN products pr ON pr.tenant_id = t.id AND pr.sku = COALESCE(NULLIF(p->>'sku', ''), p->>'id')
ON CONFLICT (branch_id, product_id) DO NOTHING;

-- 7. Backfill users from legacy shops.data->'employees'
INSERT INTO users (tenant_id, legacy_emp_id, username, full_name, email, phone, pin_hash, pin_salt, pin_iter, auth_type, role_id, status, hourly_rate)
SELECT
  t.id,
  e->>'id',
  LOWER(COALESCE(NULLIF(e->>'username', ''), e->>'id')),
  COALESCE(e->>'name', 'Staff'),
  e->>'email',
  e->>'phone',
  e->>'passHash',
  e->>'salt',
  COALESCE((e->>'iter')::int, 310000),
  CASE WHEN e->>'authType' = 'pattern' THEN 'pattern' ELSE 'pin' END,
  rl.id,
  CASE WHEN e->>'status' = 'Disabled' THEN 'Disabled' ELSE 'Active' END,
  COALESCE((e->>'hourlyRate')::numeric, 0)
FROM shops s
JOIN tenants t ON t.legacy_shop_id = s.id
CROSS JOIN LATERAL jsonb_array_elements(
  CASE WHEN jsonb_typeof(s.data->'employees') = 'array' THEN s.data->'employees' ELSE '[]'::jsonb END
) AS e
LEFT JOIN roles rl ON rl.tenant_id = t.id AND rl.name = CASE
  WHEN e->>'role' = 'Admin' THEN 'Tenant Owner'
  WHEN e->>'role' = 'Manager' THEN 'Branch Manager'
  WHEN e->>'role' = 'Purchase Manager' THEN 'Inventory Clerk'
  ELSE 'Cashier'
END
ON CONFLICT (tenant_id, username) DO NOTHING;

-- Assign users that have no branch yet to their first branch only.
-- (The original version joined every user to every branch of the tenant and re-ran on
-- every boot, which silently removed branch restrictions. Users who already have an
-- assignment are left alone, so this is safe to re-run.)
INSERT INTO user_branch_assignments (tenant_id, user_id, branch_id)
SELECT DISTINCT ON (u.id) u.tenant_id, u.id, b.id
FROM users u
JOIN branches b ON b.tenant_id = u.tenant_id
WHERE NOT EXISTS (SELECT 1 FROM user_branch_assignments uba WHERE uba.user_id = u.id)
ORDER BY u.id, b.created_at ASC
ON CONFLICT (user_id, branch_id) DO NOTHING;

COMMIT;
