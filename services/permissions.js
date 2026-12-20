'use strict';

// Default RBAC role-to-permission matrix (resource:action:scope)
const ROLE_PERMISSIONS = {
  'Super Admin': [
    'tenants:manage:global',
    'tenants:suspend:global',
    'tenants:impersonate:global',
    'telemetry:view:global',
    'branches:manage:tenant',
    'terminals:manage:tenant',
    'staff:manage:tenant',
    'staff:manage:branch',
    'products:manage:tenant',
    'products:price_override:branch',
    'inventory:adjust:branch',
    'inventory:transfer:tenant',
    'orders:create:branch',
    'orders:refund:branch',
    'orders:void:branch',
    'shifts:manage:branch',
    'reports:view:branch',
    'reports:view:assigned_branches',
    'reports:view:tenant',
    'audit:view:assigned_branches',
    'audit:view:tenant',
    'sync:dlq:tenant'
  ],
  'Tenant Owner': [
    'branches:manage:tenant',
    'terminals:manage:tenant',
    'staff:manage:tenant',
    'staff:manage:branch',
    'products:manage:tenant',
    'products:price_override:branch',
    'inventory:adjust:branch',
    'inventory:transfer:tenant',
    'orders:create:branch',
    'orders:refund:branch',
    'orders:void:branch',
    'shifts:manage:branch',
    'reports:view:branch',
    'reports:view:assigned_branches',
    'reports:view:tenant',
    'audit:view:assigned_branches',
    'audit:view:tenant',
    'sync:dlq:tenant'
  ],
  'Regional Manager': [
    'staff:manage:branch',
    'products:price_override:branch',
    'inventory:adjust:branch',
    'inventory:transfer:tenant',
    'orders:create:branch',
    'orders:refund:branch',
    'orders:void:branch',
    'shifts:manage:branch',
    'reports:view:branch',
    'reports:view:assigned_branches',
    'audit:view:assigned_branches'
  ],
  'Branch Manager': [
    'staff:manage:branch',
    'products:price_override:branch',
    'inventory:adjust:branch',
    'orders:create:branch',
    'orders:refund:branch',
    'orders:void:branch',
    'shifts:manage:branch',
    'reports:view:branch',
    'audit:view:assigned_branches'
  ],
  'Cashier': [
    'orders:create:branch',
    'orders:refund:branch',
    'shifts:manage:branch'
  ],
  'Inventory Clerk': [
    'inventory:adjust:branch',
    'inventory:transfer:tenant'
  ],
  'Accountant': [
    'reports:view:branch',
    'reports:view:assigned_branches',
    'audit:view:assigned_branches'
  ]
};

const TENANT_WIDE_ROLES = new Set(['Super Admin', 'Tenant Owner']);
const MANAGER_OVERRIDE_ROLES = new Set(['Super Admin', 'Tenant Owner', 'Regional Manager', 'Branch Manager']);

// Short-TTL in-memory permission cache (zero-cost Railway friendly; Redis drop-in compatible)
const CACHE_TTL_MS = 60 * 1000;
const permCache = new Map();

function getCachedPermissions(userId) {
  const entry = permCache.get(userId);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    permCache.delete(userId);
    return null;
  }
  return entry.data;
}

function setCachedPermissions(userId, data) {
  permCache.set(userId, { data, expiresAt: Date.now() + CACHE_TTL_MS });
}

function invalidateUserPermissions(userId) {
  if (userId) permCache.delete(userId);
  else permCache.clear();
}

function permissionsForRole(roleName) {
  return ROLE_PERMISSIONS[roleName] || [];
}

function hasPermission(userPerms, required) {
  if (!Array.isArray(userPerms)) return false;
  return userPerms.includes(required);
}

module.exports = {
  ROLE_PERMISSIONS,
  TENANT_WIDE_ROLES,
  MANAGER_OVERRIDE_ROLES,
  getCachedPermissions,
  setCachedPermissions,
  invalidateUserPermissions,
  permissionsForRole,
  hasPermission
};
