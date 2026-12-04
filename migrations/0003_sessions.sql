-- 0003: tenant-bound sessions and rotating refresh tokens.
--
-- A session is one login into one tenant. Each refresh rotates the token:
-- the presented token is marked rotated and a new row is inserted. Presenting
-- a token that is already rotated is reuse, and revokes the whole session.
-- Only SHA-256 digests of refresh tokens are stored.
--
-- Repair: forward-only. Creates objects only.

CREATE TABLE sessions (
    id             uuid        PRIMARY KEY DEFAULT uuidv7(),
    tenant_id      uuid        NOT NULL,
    user_id        uuid        NOT NULL,
    tenant_user_id uuid        NOT NULL,
    expires_at     timestamptz NOT NULL,
    revoked_at     timestamptz,
    revoked_reason text,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_used_at   timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT sessions_tenant_id_id_key UNIQUE (tenant_id, id),
    -- The session's tenant, user and membership must all agree. Whether the
    -- membership is still active is checked by the service on login and
    -- refresh, because a foreign key cannot test status.
    CONSTRAINT sessions_membership_fkey FOREIGN KEY (tenant_id, tenant_user_id, user_id)
        REFERENCES tenant_users (tenant_id, id, user_id),
    CONSTRAINT sessions_expiry_after_creation CHECK (expires_at > created_at),
    CONSTRAINT sessions_revoked_reason_check CHECK (
        (revoked_at IS NULL AND revoked_reason IS NULL) OR
        -- IS NOT NULL is required: NULL IN (...) is NULL, which a CHECK accepts.
        (revoked_at IS NOT NULL AND revoked_reason IS NOT NULL AND
         revoked_reason IN ('logout', 'refresh_reuse', 'admin', 'membership_ended', 'tenant_suspended'))
    )
);

-- Active sessions of a user in a tenant (logout everywhere, revocation).
CREATE INDEX sessions_tenant_user_idx ON sessions (tenant_id, user_id, revoked_at);

CREATE TABLE refresh_tokens (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    tenant_id  uuid        NOT NULL,
    session_id uuid        NOT NULL,
    -- SHA-256 of the opaque token. Never the token itself.
    token_hash bytea       NOT NULL,
    expires_at timestamptz NOT NULL,
    rotated_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT refresh_tokens_token_hash_key UNIQUE (token_hash),
    CONSTRAINT refresh_tokens_token_hash_length CHECK (octet_length(token_hash) = 32),
    CONSTRAINT refresh_tokens_session_fkey FOREIGN KEY (tenant_id, session_id)
        REFERENCES sessions (tenant_id, id)
);

-- At most one unrotated token per session, so concurrent refreshes cannot
-- both succeed.
CREATE UNIQUE INDEX refresh_tokens_one_current_per_session
    ON refresh_tokens (session_id) WHERE rotated_at IS NULL;

-- Session token history (reuse revocation).
CREATE INDEX refresh_tokens_session_idx ON refresh_tokens (tenant_id, session_id);
