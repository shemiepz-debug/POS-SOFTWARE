-- =============================================================================
-- Rollback for Phase 1 Multi-Tenant Schema (leaves legacy `shops` untouched)
-- =============================================================================
DROP TABLE IF EXISTS
  sync_outbox, payments, order_items, orders, shifts,
  inventory_ledger, inventory_levels, discounts, suppliers, customers,
  branch_product_overrides, products, taxes, categories,
  refresh_tokens, user_branch_assignments, users, role_permissions, permissions, roles,
  registers, branch_settings, branches, audit_logs, tenants
CASCADE;

DROP SEQUENCE IF EXISTS sync_version_seq;
DROP FUNCTION IF EXISTS app_is_super_admin();
DROP FUNCTION IF EXISTS app_current_tenant_id();
DROP FUNCTION IF EXISTS app_current_branch_id();
