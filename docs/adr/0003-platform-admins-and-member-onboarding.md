# ADR 0003: Platform administrators and member onboarding

- Status: Accepted (2026-12-06)
- Date: 2026-12-04
- Deciders: USI maintainers
- Supersedes:
- Superseded by:
- Amended by: [ADR 0005](0005-roles-and-effective-permissions.md) (tenant creation also creates the first administrator)

## Context

Phase 3 adds organization lifecycle and tenant member management. `docs/permissions.md` left three questions open:

1. Who may create, rename, suspend and reactivate organizations. These operations act across tenants, so tenant RBAC cannot govern them. A tenant administrator must never be able to grant themselves platform authority through role assignment.
2. Whether `tenant:suspend` stays in the tenant catalog. Migration 0002 seeded it, but the operation classes treat suspension as platform administration.
3. How a member created by a tenant administrator gets a first credential. Phase 4 adds login. Phase 3 must still create identities whose credentials are never empty or guessable. Adding an identity that already exists to another organization must not change its credentials.

## Decision

**Platform administrators.** A `platform_admins` table (migration 0005) lists global users who hold platform authority. The `user_id` primary key references `users`, so an identity is granted once. There is no HTTP API for grants. An operator runs `usi-migrate platform-admin grant <email> [note]` or `usi-migrate platform-admin revoke <email>` against the database. Grants never create users, and a repeated grant keeps the original row. Tenant roles never confer platform authority, and the code has no path from a tenant principal to a platform principal. Phase 4 issues platform tokens to listed users. Until then the router refuses every non-public route.

**Suspension is platform-only.** Migration 0005 removes `tenant:suspend` from the catalog, together with any role grants of it. The catalog now has 20 keys. Suspension runs in one transaction with revocation of every active session of the tenant (`revoked_reason = 'tenant_suspended'`). Suspending a suspended tenant, or reactivating an active one, returns `409 conflict`.

**Initial passwords.** `POST /api/v1/users` takes an `email` and an initial `password` (12 to 72 bytes, bcrypt at `BCRYPT_COST`, default 12, at least 12 when deployed). The service always hashes before it opens the transaction. Request timing therefore does not reveal whether the email already has an identity. In that transaction it finds or creates the identity, then creates the membership in the caller's tenant. When the identity already exists, the supplied password is discarded and the stored hash is kept. Identity and membership are created atomically: if the membership insert fails, the new identity rolls back.

**Supporting rules.**

- A live duplicate membership returns `409`.
- Removing a member soft-deletes the membership and revokes its sessions (`membership_ended`) in one transaction. The identity and its other memberships are untouched. A removed identity can be added again later, which creates a new membership.
- Malformed identifiers are treated as unknown and return `404`. So are identifiers that belong to another tenant.

## Consequences

- Platform authority is auditable as rows in one table, and it is separate from tenant data. Bootstrapping production requires database access through the migrate command. This is intended for a rare, privileged operation.
- A tenant administrator can choose the first password of a brand-new identity. That password is shared out of band. Self-service password change is not implemented yet (README, Known limitations). For an existing identity, the administrator learns nothing and changes nothing.
- Removing `tenant:suspend` changes the published permission catalog. No release granted it, so no tenant loses access.
- Audit entries for these operations arrive in Phase 7. Until then, lifecycle changes appear only in access logs.

## Alternatives considered

- **A `platform` pseudo-tenant whose roles confer platform authority.** Rejected. It mixes platform and tenant authorization in one RBAC model, so a bug in role assignment could escalate a tenant administrator.
- **An `is_platform_admin` column on `users`.** Rejected. Every user query would carry a privilege flag, and grants could not hold metadata such as the grant time and note.
- **Keep `tenant:suspend` for tenant self-suspension.** Rejected. No requirement asks for it, and a suspended tenant could not reactivate itself.
- **Invitation tokens instead of initial passwords.** Deferred. Invitations need email delivery and token storage that Phase 3 does not have. They can replace initial passwords later without changing the membership model.

## Validation

- Unit tests: `internal/principal`, `internal/tenant` and `internal/user` cover the policy matrix. Tenant administrators are denied platform operations. Platform administrators are denied tenant routes. Malformed identifiers return not found.
- PostgreSQL integration tests: `tests/integration/tenants_users_test.go` covers platform grants, the suspension lifecycle with session revocation, preservation of existing credentials, atomic creation and cross-tenant `404`s with no side effect.
- `TestMigrationsApplyToCleanDatabase` asserts the `platform_admins` table and the 20-key catalog.
