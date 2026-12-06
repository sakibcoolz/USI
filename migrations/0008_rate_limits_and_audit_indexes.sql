-- 0008: shared rate-limit counters, audit-history filter indexes and
-- ordered list indexes for members and roles (ADR 0007).
--
-- rate_limits holds one fixed-window counter per (rule, key). key_hash is
-- SHA-256 over the rule name and the limited value (a client address or
-- an account), so the table never stores an IP address or an email. Every
-- replica updates the same row with one upsert per attempt, so limits hold
-- across replicas. Rows are disposable: deleting them only resets windows.
--
-- The audit indexes serve the filters of GET /api/v1/audit-logs, newest
-- first within one tenant.
--
-- The member and role list indexes from 0001 and 0002 led with
-- (tenant_id, deleted_at). PostgreSQL does not treat "deleted_at IS NULL"
-- as fixing that column for ordering, so those indexes could not return
-- rows in (created_at, id) order and every page sorted the whole tenant.
-- Partial indexes over live rows replace them.
--
-- The member email filter is a prefix LIKE on the global users table. The
-- unique email index uses the database collation and cannot serve LIKE,
-- so the filter scanned every identity of every tenant; a text_pattern_ops
-- index serves it. docs/performance.md records the measured plans.
--
-- Repair: forward-only. A failed run leaves the previous indexes in place
-- (the migration runs in one transaction).

CREATE TABLE rate_limits (
    rule         text        NOT NULL,
    key_hash     bytea       NOT NULL,
    window_start timestamptz NOT NULL,
    hits         integer     NOT NULL,

    PRIMARY KEY (rule, key_hash),
    CONSTRAINT rate_limits_key_hash_length CHECK (octet_length(key_hash) = 32),
    CONSTRAINT rate_limits_hits_positive CHECK (hits > 0)
);

-- Expired-window pruning.
CREATE INDEX rate_limits_window_idx ON rate_limits (window_start);

CREATE INDEX audit_logs_tenant_event_idx ON audit_logs (tenant_id, event, created_at DESC, id DESC);
CREATE INDEX audit_logs_tenant_actor_idx ON audit_logs (tenant_id, actor_user_id, created_at DESC, id DESC);
CREATE INDEX audit_logs_tenant_target_idx ON audit_logs (tenant_id, target_type, target_id, created_at DESC, id DESC);

-- Live members and roles of one tenant, in list order.
CREATE INDEX tenant_users_tenant_live_list_idx ON tenant_users (tenant_id, created_at, id) WHERE deleted_at IS NULL;
CREATE INDEX roles_tenant_live_list_idx ON roles (tenant_id, created_at, id) WHERE deleted_at IS NULL;
DROP INDEX tenant_users_tenant_list_idx;
DROP INDEX roles_tenant_list_idx;

-- Email prefix search (GET /api/v1/users?email=).
CREATE INDEX users_email_pattern_idx ON users (email text_pattern_ops);
