-- 0002: permission catalog, tenant roles and grants.
--
-- Repair: forward-only. Catalog keys are reference data required in every
-- environment, so they are inserted here rather than in development seeds.
-- Add, rename or retire keys with a new migration (see docs/permissions.md).

-- Global resource:action catalog.
CREATE TABLE permissions (
    id          uuid        PRIMARY KEY DEFAULT uuidv7(),
    key         text        NOT NULL,
    description text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT permissions_key_key UNIQUE (key),
    CONSTRAINT permissions_key_format CHECK (key ~ '^[a-z][a-z_]*:[a-z][a-z_]*$')
);

-- Tenant-defined roles.
CREATE TABLE roles (
    id          uuid        PRIMARY KEY DEFAULT uuidv7(),
    tenant_id   uuid        NOT NULL REFERENCES tenants (id),
    name        text        NOT NULL,
    description text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    deleted_at  timestamptz,

    CONSTRAINT roles_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT roles_name_length CHECK (char_length(btrim(name)) BETWEEN 1 AND 100)
);

-- Role names are unique per tenant, ignoring case, among live roles.
-- Also serves lookups by (tenant_id, name).
CREATE UNIQUE INDEX roles_tenant_name_key
    ON roles (tenant_id, lower(name)) WHERE deleted_at IS NULL;

-- Scoped, paginated role lists.
CREATE INDEX roles_tenant_list_idx ON roles (tenant_id, deleted_at, created_at, id);

CREATE TRIGGER roles_set_updated_at BEFORE UPDATE ON roles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Roles assigned to a membership. Both composite foreign keys share
-- tenant_id, so the membership and the role must belong to the same tenant.
CREATE TABLE user_roles (
    tenant_id      uuid        NOT NULL,
    tenant_user_id uuid        NOT NULL,
    role_id        uuid        NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT user_roles_pkey PRIMARY KEY (tenant_id, tenant_user_id, role_id),
    CONSTRAINT user_roles_membership_fkey FOREIGN KEY (tenant_id, tenant_user_id)
        REFERENCES tenant_users (tenant_id, id),
    CONSTRAINT user_roles_role_fkey FOREIGN KEY (tenant_id, role_id)
        REFERENCES roles (tenant_id, id)
);

-- Members holding a role (role deletion, role member lists). The primary
-- key already serves lookups by (tenant_id, tenant_user_id).
CREATE INDEX user_roles_role_idx ON user_roles (tenant_id, role_id);

-- Permissions granted to a tenant role. permission_id is global; the role
-- reference is composite so the grant cannot name another tenant's role.
CREATE TABLE role_permissions (
    tenant_id     uuid        NOT NULL,
    role_id       uuid        NOT NULL,
    permission_id uuid        NOT NULL REFERENCES permissions (id),
    created_at    timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT role_permissions_pkey PRIMARY KEY (tenant_id, role_id, permission_id),
    CONSTRAINT role_permissions_role_fkey FOREIGN KEY (tenant_id, role_id)
        REFERENCES roles (tenant_id, id)
);

-- Foreign-key support for permission retirement.
CREATE INDEX role_permissions_permission_idx ON role_permissions (permission_id);

-- Initial catalog, matching docs/permissions.md.
INSERT INTO permissions (key, description) VALUES
    ('tenant:read',            'Read the current tenant profile'),
    ('tenant:update',          'Update the current tenant profile'),
    ('tenant:suspend',         'Suspend the tenant (scope pending the platform-admin ADR)'),
    ('user:create',            'Add a member to the tenant'),
    ('user:read',              'Read a tenant member'),
    ('user:list',              'List tenant members'),
    ('user:update',            'Update a tenant member'),
    ('user:delete',            'Remove a tenant member'),
    ('role:create',            'Create a tenant role'),
    ('role:read',              'Read a tenant role'),
    ('role:list',              'List tenant roles'),
    ('role:update',            'Update a tenant role'),
    ('role:delete',            'Delete a tenant role'),
    ('role_permission:read',   'Read permissions granted to a role'),
    ('role_permission:grant',  'Grant a permission to a role'),
    ('role_permission:revoke', 'Revoke a permission from a role'),
    ('user_role:read',         'Read roles assigned to a member'),
    ('user_role:assign',       'Assign a role to a member'),
    ('user_role:revoke',       'Revoke a role from a member'),
    ('audit:read',             'Read an audit event'),
    ('audit:list',             'List audit events');
