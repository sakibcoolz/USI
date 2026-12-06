# ADR 0002: Schema migrations and session storage

- Status: Accepted (2026-12-06)
- Date: 2026-12-04
- Deciders: USI maintainers
- Supersedes:
- Superseded by:

## Context

Phase 2 delivers the shared PostgreSQL schema, versioned migrations and development seeds. `docs/database.md` requires migrations that are ordered, immutable after release, run by a dedicated command, and documented with a rollback or repair approach. `docs/deployment.md` forbids running migrations concurrently from every replica. The schema must also fix how sessions and refresh tokens are stored, which Phase 4 builds on.

## Decision

1. **An in-house migration runner** (`internal/platform/migrate`, about 300 lines) behind a dedicated `usi-migrate` binary with `up`, `status` and `seed` commands.
   - SQL files are embedded with `embed`.
   - Each migration runs in one transaction with its `schema_migrations` row.
   - A PostgreSQL advisory lock serializes runners.
   - A SHA-256 checksum per applied version makes released migrations immutable.
2. **Forward-only migrations.** Each file documents its repair approach in a `Repair:` comment, and a unit test enforces it. There are no down migrations.
3. **The API never migrates.** Readiness includes a schema check: 503 until every embedded migration is applied with a matching checksum.
4. **PostgreSQL 18 or later.** Primary keys default to the built-in `uuidv7()`.
5. **Two-table session model.** A `sessions` row is one tenant-bound login. `refresh_tokens` stores SHA-256 digests. Each refresh rotates the token by marking the old row rotated and inserting a new one. A partial unique index permits one unrotated token per session. Presenting a rotated token is reuse, and revokes the session.
6. **Tenant consistency through composite foreign keys.** These cover memberships, roles, grants, sessions, refresh tokens and audit actors. They reference `UNIQUE (tenant_id, id)` targets, or `(tenant_id, id, user_id)` for sessions.
7. **An append-only audit log enforced by triggers** for every database role, not by grants alone.

## Consequences

- Positive: no new runtime dependency. The same binary and embedded files run locally, in CI and in deployment. Concurrent starts are safe, and an edited released migration is detected before it does harm, both by `up` and by API readiness.
- Positive: the database itself rejects cross-tenant memberships, role assignments, grants and sessions, independent of application code.
- Positive: `uuidv7()` keys are time-ordered, which keeps B-tree inserts local. Their ordering also matches `created_at` for the `(created_at, id)` pagination key.
- Negative: there is no automatic down migration. Reverting a release that changed the schema needs a forward repair migration, consistent with the expand-and-contract policy in `docs/deployment.md`.
- Negative: each migration file runs in a transaction, so statements that cannot run in one (`CREATE INDEX CONCURRENTLY`) need a runner extension when first required. Phase 7 index work may need this.
- Negative: PostgreSQL versions before 18 are unsupported.
- Negative: the audit-log triggers also block retention deletes. Retention needs a reviewed procedure, still open after ADR 0007, such as partition detachment or a temporarily disabled trigger inside a controlled job.
- Security: refresh tokens are stored only as fixed-length digests. The partial unique index blocks concurrent refreshes in the database itself, and Phase 4 adds the service logic.

## Alternatives considered

- **golang-migrate or pressly/goose.** Both are mature, but they add dependencies, and their up/down model conflicts with the forward-only policy. The features needed here (embed, lock, checksums, per-file transactions) are small and fully tested in-house. If needs grow, for example non-transactional migrations or Go-coded migrations, `goose` is the preferred replacement and requires a superseding ADR.
- **Running migrations at API startup.** Rejected by `docs/deployment.md`: replicas would race, and a failed migration would crash-loop the API.
- **Storing the current refresh-token digest on `sessions`.** It needs fewer rows, but it loses the token history that reuse detection relies on, and it makes concurrent-refresh protection depend on row locks in application code.
- **`gen_random_uuid()` (UUIDv4) keys.** They work on older PostgreSQL, but random keys fragment indexes on high-volume tables.

## Validation

- Integration tests (`tests/integration`) apply all migrations to a fresh database and check that:
  - a second `up` is a no-op;
  - four concurrent runners apply each migration exactly once;
  - a failed migration leaves no partial state;
  - edited and unknown migrations are rejected;
  - readiness changes from 503 to 200 once the schema is current;
  - seeds run twice with identical row counts;
  - duplicate tenant codes, duplicate grants and cross-tenant assignments are rejected with the expected SQLSTATE and constraint name.
- In Docker Compose, a checksum mismatch keeps `/health/ready` at 503 and is logged as `schema -> migrate: applied migration changed`.
