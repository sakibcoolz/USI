-- 0004: append-only audit log.
--
-- Rows record authentication and privileged changes (docs/events.md). They
-- never contain passwords, password hashes, tokens or authorization headers.
-- A trigger rejects UPDATE, DELETE and TRUNCATE for every role, so history
-- cannot be rewritten through the application. Retention and partitioning
-- are Phase 7 work.
--
-- Repair: forward-only. Creates objects only.

CREATE TABLE audit_logs (
    id                   uuid        PRIMARY KEY DEFAULT uuidv7(),
    -- NULL for platform-level events that belong to no tenant.
    tenant_id            uuid        REFERENCES tenants (id),
    event                text        NOT NULL,
    schema_version       integer     NOT NULL DEFAULT 1,
    actor_user_id        uuid        REFERENCES users (id),
    actor_tenant_user_id uuid,
    target_type          text,
    target_id            text,
    request_id           text,
    outcome              text        NOT NULL,
    metadata             jsonb       NOT NULL DEFAULT '{}'::jsonb,
    created_at           timestamptz NOT NULL DEFAULT now(),

    -- An acting membership must belong to the event's tenant. With MATCH
    -- SIMPLE, rows without an acting membership are not checked.
    CONSTRAINT audit_logs_actor_membership_fkey FOREIGN KEY (tenant_id, actor_tenant_user_id)
        REFERENCES tenant_users (tenant_id, id),
    CONSTRAINT audit_logs_event_format CHECK (event ~ '^[a-z_]+(\.[a-z_]+)+$'),
    CONSTRAINT audit_logs_outcome_check CHECK (outcome IN ('success', 'failure')),
    CONSTRAINT audit_logs_schema_version_positive CHECK (schema_version > 0),
    CONSTRAINT audit_logs_metadata_object CHECK (jsonb_typeof(metadata) = 'object'),
    CONSTRAINT audit_logs_target_pair CHECK ((target_type IS NULL) = (target_id IS NULL))
);

-- Tenant audit history, newest first, with a unique tie-breaker.
CREATE INDEX audit_logs_tenant_history_idx ON audit_logs (tenant_id, created_at DESC, id DESC);

CREATE FUNCTION audit_logs_reject_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only'
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER audit_logs_no_update_delete BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_reject_change();

CREATE TRIGGER audit_logs_no_truncate BEFORE TRUNCATE ON audit_logs
    FOR EACH STATEMENT EXECUTE FUNCTION audit_logs_reject_change();
