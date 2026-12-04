-- 0005: platform administrators and removal of tenant:suspend (ADR 0003).
--
-- Platform administration (organization creation, renaming, suspension and
-- reactivation) is granted per global user in platform_admins. It is never
-- derived from tenant roles. Grants are made by an operator with
-- `usi-migrate platform-admin grant <email>`.
--
-- Suspension is platform-only, so tenant:suspend leaves the tenant catalog.
-- Any role grants of it are removed first.
--
-- Repair: forward-only. To restore tenant:suspend, insert it again in a new
-- migration; grants removed here are not recoverable and are not expected
-- to exist (no release granted it).

CREATE TABLE platform_admins (
    user_id    uuid        PRIMARY KEY REFERENCES users (id),
    granted_at timestamptz NOT NULL DEFAULT now(),
    note       text        NOT NULL DEFAULT '',

    CONSTRAINT platform_admins_note_length CHECK (char_length(note) <= 500)
);

DELETE FROM role_permissions
WHERE permission_id IN (SELECT id FROM permissions WHERE key = 'tenant:suspend');

DELETE FROM permissions WHERE key = 'tenant:suspend';
