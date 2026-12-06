# Database design

## Strategy

Use one PostgreSQL database and one shared normalized schema. Global user identity is separated from tenant membership so one person can belong to multiple organizations without duplicating credentials.

## Core relations

| Table | Purpose | Tenant ownership |
|---|---|---|
| `tenants` | Organization identity, unique code and status | Root entity |
| `users` | Global login identity and password hash | Global |
| `platform_admins` | Users who hold platform authority ([ADR 0003](adr/0003-platform-admins-and-member-onboarding.md)) | Global |
| `tenant_users` | User membership and tenant-specific state | Tenant |
| `roles` | Tenant-defined roles | Tenant |
| `permissions` | Global `resource:action` catalog | Global |
| `user_roles` | Roles assigned to a tenant membership | Tenant |
| `role_permissions` | Permissions granted to a tenant role | Tenant |
| `sessions` | Tenant-bound refresh session and revocation state | Tenant |
| `platform_sessions`, `platform_refresh_tokens` | Platform-administrator sessions and their rotating refresh tokens ([ADR 0004](adr/0004-access-tokens-and-sessions.md)) | Global |
| `audit_logs` | Immutable security and mutation history | Tenant where applicable |

Use UUID primary keys unless a measured reason supports another strategy. Store timestamps as `timestamptz` in UTC. Use constrained enums or check constraints for statuses. Soft deletion uses `deleted_at` and does not erase audit history.

## Integrity requirements

- Tenant code and normalized user email are unique.
- A user has at most one active membership per tenant.
- Role names are unique within a tenant.
- Permission keys are globally unique.
- User-role and role-permission grants are unique.
- Composite foreign keys ensure memberships, roles and grants share the same tenant.
- Session tenant and user must correspond to an active membership.
- Audit rows are append-only for normal application roles.

## Indexing

Create composite indexes for common access paths, including:

- `tenant_users (tenant_id, created_at, id) WHERE deleted_at IS NULL`
- `tenant_users (tenant_id, user_id)`
- `roles (tenant_id, name)`
- `user_roles (tenant_id, tenant_user_id)`
- `role_permissions (tenant_id, role_id)`
- `sessions (tenant_id, user_id, revoked_at)`
- `audit_logs (tenant_id, created_at desc, id desc)`, plus one index per audit filter

Confirm index order using real query plans and representative data. Avoid redundant indexes. `tests/integration/plans_test.go` checks every list query's plan on a large workload, and `docs/performance.md` records the results.

## Migrations and seeds

Migrations are ordered, immutable after release and executed by a dedicated command. Each migration documents its rollback or forward-repair approach. Development seeds are repeatable and include two tenants, a shared user, tenant-specific roles and non-overlapping permissions. Seeds must never contain production secrets.

### Implementation

- **Files:** `migrations/NNNN_description.sql`, with versions contiguous from `0001`. They are embedded in the `usi-migrate` and `usi-api` binaries.
- **Command:** `usi-migrate up | status | seed` and `usi-migrate platform-admin grant <email> [note] | revoke <email>` (`cmd/migrate`). Locally, run `make migrate`, `make migrate-status` and `make seed`. Docker Compose runs `up` as a one-shot service before the API starts. The API never migrates.
- **Safety:**
  - Each migration runs in one transaction together with its `schema_migrations` row.
  - A PostgreSQL advisory lock serializes concurrent runners.
  - The runner stores each file's SHA-256 and refuses to run if an applied file changed or the database has a version this build does not know.
- **Readiness:** `/health/ready` returns 503 until the schema matches the build exactly.
- **Rollback policy:** forward-only. Every file carries a `Repair:` comment; a unit test enforces it. To fix a released migration, add a new one. Never edit or delete a released file. An unreleased migration may be edited before merge, after resetting local databases with `docker compose down -v`.
- **PostgreSQL version:** 18 or later is required. Primary keys default to the built-in `uuidv7()`, which is time-ordered for index locality.
- **Permission catalog:** reference data needed in every environment, so it is inserted by migration `0002`, not by seeds. Migration `0005` removed `tenant:suspend`, leaving 20 keys.
- **Seeds:** `seeds/dev.sql` uses fixed IDs and `ON CONFLICT DO NOTHING`, so running it twice is a no-op. `usi-migrate seed` refuses to run when `APP_ENV` is `staging` or `production`. Every seeded user's password is the documented development value `usi-dev-password`. The seeds also make `ops@example.com` a platform administrator with no tenant memberships.

See [er-diagram.md](er-diagram.md) for the relations, ownership, cardinalities and index map.

### Design notes

- **Sessions and refresh tokens:**
  - A `sessions` row is one login into one tenant.
  - Each refresh marks the presented `refresh_tokens` row rotated and inserts its replacement. Only SHA-256 digests are stored.
  - Refresh locks the token and its session with `SELECT … FOR UPDATE OF rt, s`, so concurrent refreshes serialize. The waiter re-reads the row, sees it rotated and revokes the session as reuse.
  - A session's `expires_at` is absolute (`REFRESH_TOKEN_TTL` from login). Replacement tokens inherit it.
  - Every authenticated request checks the session, user, membership and tenant in one query (ADR 0004).
  - `platform_sessions` and `platform_refresh_tokens` apply the same rules without a tenant. Revoking a platform grant revokes the user's platform sessions in the same statement (`grant_revoked`).
  - A partial unique index allows one unrotated token per session, so two concurrent refreshes cannot both succeed.
  - Presenting a rotated token is reuse, and revokes the session.
- **Membership lifecycle (Phase 3):**
  - Creating a member finds or creates the global identity, then inserts the membership, in one transaction. An existing identity keeps its password hash.
  - Removal sets `tenant_users.deleted_at` and revokes the membership's sessions (`membership_ended`) in the same transaction. The identity and its other memberships are unchanged.
  - Suspending a tenant revokes all of its active sessions (`tenant_suspended`) in the same transaction.
  - Lists order by `(created_at, id)` and page with keyset cursors.
- **Authorization cache version:** `tenants.authz_version` is the version services increment when grants or assignments change. Every successful grant, revoke, assign, unassign or role deletion increments it in the same transaction (ADR 0005).
- **System roles (migration 0007, ADR 0005):**
  - `roles.is_system` marks each tenant's built-in `Administrator` role.
  - `roles_one_system_per_tenant` allows one per tenant, and `roles_system_not_deleted` forbids soft-deleting it.
  - The role holds explicit `role_permissions` rows for every catalog key.
  - Changes that could remove the last administrator lock the system-role row first, so they serialize per tenant.
- **Effective permissions:** each authenticated tenant request aggregates the membership's live role grants after the session check. The session check also returns `authz_version`, and each replica caches the aggregate under it (ADR 0007).
- **Audit log:** append-only through triggers that reject UPDATE, DELETE and TRUNCATE for every role, including the owner. Services write entries inside the change's transaction (ADR 0007, `docs/events.md`).
  - Phase 7 measured history queries at 300,000 entries and found them constant-cost with the 0008 indexes, so partitioning is not needed yet.
  - Retention, and with it any deletion of history, is still open. It needs an explicit, reviewed procedure, because the triggers deliberately block deletes.
- **Rate limits (migration 0008):** `rate_limits` holds one fixed-window counter per rule and hashed key. It is not tenant data: keys are SHA-256 digests of a client address or an account. Rows are disposable, and pruning deletes them a day after their window.
- **List indexes (migration 0008):** member and role lists use partial indexes `(tenant_id, created_at, id) WHERE deleted_at IS NULL`. The earlier `(tenant_id, deleted_at, created_at, id)` indexes could not return rows in list order, because `deleted_at IS NULL` does not fix the column for ordering. They were dropped. The member email filter uses `users_email_pattern_idx (email text_pattern_ops)`.
- **Index changes from the list above:**
  - `roles (tenant_id, name)` is implemented as the partial unique index `roles (tenant_id, lower(name)) WHERE deleted_at IS NULL`, because role names are unique ignoring case among live roles.
  - `user_roles (tenant_id, tenant_user_id)` and `role_permissions (tenant_id, role_id)` are served by the leading columns of the composite primary keys, so they have no separate index.

## Query rules

All tenant-owned repository methods accept tenant ID. Use explicit columns, parameterized SQL, deterministic ordering and bounded results. Mutations verify affected-row counts. Cross-tenant tests must prove that database constraints reject invalid assignments.
