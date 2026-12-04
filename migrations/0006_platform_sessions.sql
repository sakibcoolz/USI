-- 0006: platform sessions and refresh tokens (ADR 0004).
--
-- Platform administrators sign in outside any tenant, so their sessions
-- cannot live in the tenant-bound sessions table. These tables mirror
-- sessions and refresh_tokens without a tenant: one login per row, rotating
-- refresh tokens stored only as SHA-256 digests, and reuse revoking the
-- session. Revoking a platform grant revokes the user's platform sessions.
--
-- Repair: forward-only. Creates objects only.

CREATE TABLE platform_sessions (
    id             uuid        PRIMARY KEY DEFAULT uuidv7(),
    user_id        uuid        NOT NULL REFERENCES users (id),
    expires_at     timestamptz NOT NULL,
    revoked_at     timestamptz,
    revoked_reason text,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_used_at   timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT platform_sessions_expiry_after_creation CHECK (expires_at > created_at),
    CONSTRAINT platform_sessions_revoked_reason_check CHECK (
        (revoked_at IS NULL AND revoked_reason IS NULL) OR
        (revoked_at IS NOT NULL AND revoked_reason IS NOT NULL AND
         revoked_reason IN ('logout', 'refresh_reuse', 'admin', 'grant_revoked'))
    )
);

-- Active sessions of a user (grant revocation).
CREATE INDEX platform_sessions_user_idx ON platform_sessions (user_id, revoked_at);

CREATE TABLE platform_refresh_tokens (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    session_id uuid        NOT NULL REFERENCES platform_sessions (id),
    -- SHA-256 of the opaque token. Never the token itself.
    token_hash bytea       NOT NULL,
    expires_at timestamptz NOT NULL,
    rotated_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT platform_refresh_tokens_token_hash_key UNIQUE (token_hash),
    CONSTRAINT platform_refresh_tokens_token_hash_length CHECK (octet_length(token_hash) = 32)
);

-- At most one unrotated token per session.
CREATE UNIQUE INDEX platform_refresh_tokens_one_current_per_session
    ON platform_refresh_tokens (session_id) WHERE rotated_at IS NULL;

CREATE INDEX platform_refresh_tokens_session_idx ON platform_refresh_tokens (session_id, created_at);
