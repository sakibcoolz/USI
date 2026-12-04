-- 0007: system administrator role per tenant (ADR 0005).
--
-- Every tenant has exactly one live system role. It grants every tenant
-- permission in the catalog, and services refuse to rename, regrant or
-- delete it. A migration that adds a catalog key must grant it to every
-- system role (TestSystemRolesHoldEveryPermission enforces this).
--
-- Existing tenants get a system role named 'Administrator' with every
-- permission. No member is assigned to it here: an operator assigns it
-- with SQL if a pre-existing tenant needs an administrator. Tenants created
-- through the API get one at creation.
--
-- Repair: forward-only. The backfill fails if a tenant already has a live
-- role named 'administrator' (any case); rename that role and rerun.

ALTER TABLE roles ADD COLUMN is_system boolean NOT NULL DEFAULT false;

ALTER TABLE roles ADD CONSTRAINT roles_system_not_deleted
    CHECK (NOT is_system OR deleted_at IS NULL);

-- At most one system role per tenant.
CREATE UNIQUE INDEX roles_one_system_per_tenant ON roles (tenant_id) WHERE is_system;

INSERT INTO roles (tenant_id, name, description, is_system)
SELECT t.id, 'Administrator', 'Built-in role holding every tenant permission', true
FROM tenants t
WHERE NOT EXISTS (SELECT 1 FROM roles r WHERE r.tenant_id = t.id AND r.is_system);

INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT r.tenant_id, r.id, p.id
FROM roles r CROSS JOIN permissions p
WHERE r.is_system
ON CONFLICT DO NOTHING;
