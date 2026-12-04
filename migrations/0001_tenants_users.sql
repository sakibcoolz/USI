-- 0001: tenants, global users and tenant memberships.
--
-- Requires PostgreSQL 18 or later for the built-in uuidv7().
--
-- Repair: forward-only. This migration creates objects only, so an
-- unreleased database can be rebuilt from zero. After release, correct it
-- with a new migration; never edit this file (the runner verifies checksums).

-- Keeps updated_at current on every UPDATE.
CREATE FUNCTION set_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

-- Organizations. Root of tenant ownership.
CREATE TABLE tenants (
    id            uuid        PRIMARY KEY DEFAULT uuidv7(),
    code          text        NOT NULL,
    name          text        NOT NULL,
    status        text        NOT NULL DEFAULT 'active',
    -- Incremented whenever role grants or assignments change, so cached
    -- authorization decisions can be invalidated across replicas.
    authz_version bigint      NOT NULL DEFAULT 0,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT tenants_code_key UNIQUE (code),
    CONSTRAINT tenants_code_format CHECK (code ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$'),
    CONSTRAINT tenants_name_length CHECK (char_length(btrim(name)) BETWEEN 1 AND 200),
    CONSTRAINT tenants_status_check CHECK (status IN ('active', 'suspended')),
    CONSTRAINT tenants_authz_version_nonnegative CHECK (authz_version >= 0)
);

CREATE TRIGGER tenants_set_updated_at BEFORE UPDATE ON tenants
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Global login identities. One row per person across all tenants.
CREATE TABLE users (
    id            uuid        PRIMARY KEY DEFAULT uuidv7(),
    -- Stored already normalized (trimmed, lower-case); the check rejects
    -- anything else so uniqueness cannot be bypassed by case or spacing.
    email         text        NOT NULL,
    password_hash text        NOT NULL,
    status        text        NOT NULL DEFAULT 'active',
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT users_email_key UNIQUE (email),
    CONSTRAINT users_email_normalized CHECK (email = lower(btrim(email))),
    CONSTRAINT users_email_format CHECK (char_length(email) <= 254 AND email ~ '^[^@\s]+@[^@\s]+$'),
    CONSTRAINT users_password_hash_present CHECK (char_length(password_hash) > 0),
    CONSTRAINT users_status_check CHECK (status IN ('active', 'disabled'))
);

CREATE TRIGGER users_set_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Membership of a global user in one tenant, with tenant-specific state.
CREATE TABLE tenant_users (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    tenant_id  uuid        NOT NULL REFERENCES tenants (id),
    user_id    uuid        NOT NULL REFERENCES users (id),
    status     text        NOT NULL DEFAULT 'active',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz,

    -- Targets for composite foreign keys from tenant-owned tables, so a
    -- reference must name both the membership and its tenant (and user).
    CONSTRAINT tenant_users_tenant_id_id_key UNIQUE (tenant_id, id),
    CONSTRAINT tenant_users_tenant_id_id_user_id_key UNIQUE (tenant_id, id, user_id),
    CONSTRAINT tenant_users_status_check CHECK (status IN ('active', 'inactive'))
);

-- At most one live (not soft-deleted) membership per user per tenant.
-- Also serves membership lookups by (tenant_id, user_id).
CREATE UNIQUE INDEX tenant_users_live_membership_key
    ON tenant_users (tenant_id, user_id) WHERE deleted_at IS NULL;

-- Scoped, paginated member lists: WHERE tenant_id = $1 AND deleted_at IS NULL
-- ORDER BY created_at, id.
CREATE INDEX tenant_users_tenant_list_idx
    ON tenant_users (tenant_id, deleted_at, created_at, id);

-- All memberships of one user (login tenant choice, user deactivation).
CREATE INDEX tenant_users_user_id_idx ON tenant_users (user_id);

CREATE TRIGGER tenant_users_set_updated_at BEFORE UPDATE ON tenant_users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
