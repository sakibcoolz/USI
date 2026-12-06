# ADR 0007: Transactional audit trail, versioned permission cache and shared rate limits

- Status: Accepted (2026-12-06)
- Date: 2026-12-06
- Deciders: USI maintainers
- Supersedes:
- Superseded by:

## Context

Phase 7 (`docs/phase-07-audit-scale.md`) requires the following:

- privileged activity is traceable: logins, and changes to tenants, users, roles, assignments and permissions;
- a success event commits only if its change commits;
- audit history holds no credentials;
- permission decisions are cached without letting a revoked permission keep working on another replica;
- tenant list queries stay index-backed at realistic sizes, and the measurements are recorded.

Before this phase:

- `audit_logs` existed (migration 0004) and was append-only, but nothing wrote to it.
- `Verify` loaded a member's effective permissions from PostgreSQL on every request (ADR 0005). It already re-checked the session on every request (ADR 0004). That check refuses inactive users, memberships and tenants, and every grant, revocation, assignment, unassignment and role deletion already bumped `tenants.authz_version` (ADR 0005).
- The credential endpoints had no rate limits. `docs/security.md` and the error catalog already reserved `429 rate_limited`.

## Decision

### Audit trail

**Writes happen inside the change's transaction.** Each service writes its entry through `audit.Writer`, using the transaction's executor, as the last step of the transaction.

- A rolled-back change leaves no entry.
- A failed audit insert rolls back the change and the request fails with `500`.
- There is no outbox, and there is no way to write an entry after the commit.

**Events.** `docs/events.md` lists every event name, its target and its metadata. In summary:

| Area | Events |
|---|---|
| Authentication | `auth.login.succeeded`, `auth.login.failed`, `auth.session.refreshed`, `auth.session.revoked` (logout, or refresh-token reuse) |
| Tenants | `tenant.created`, `tenant.updated` |
| Users and memberships | `user.created`, `membership.created`, `membership.updated`, `membership.deleted` |
| Roles and grants | `role.created`, `role.updated`, `role.deleted`, `role.permission_granted`, `role.permission_revoked` |
| Assignments | `member.role_assigned`, `member.role_revoked` |

**Fields.** Each entry records:

- the actor's user and membership;
- the tenant, or none for platform-level events;
- a typed target (`tenant`, `user`, `membership`, `role` or `session`) and its identifier;
- the outcome;
- the request ID, taken from the context;
- a small metadata object.

The database clock supplies the timestamp.

**No credentials.** Two guards keep credentials out of entries:

- `Entry.Validate` rejects metadata keys that contain `password`, `secret`, `token`, `hash`, `authorization`, `credential` or `cookie`, and rejects value types other than strings, booleans, integers, string lists and nested objects.
- Entries carry identifiers and changed field names, never field values that could be secret.

**Which failed logins are recorded.** A failed tenant login is recorded only when the email belongs to a live member of the named tenant. The entry goes into that tenant's history, with the member as the actor.

A failed platform login is recorded only for a listed platform administrator, with no tenant.

Unknown emails and non-members are never recorded, for two reasons:

- a tenant's history would otherwise name people from other tenants;
- an unbounded stream of anonymous attempts would fill the table.

Rate limits handle those attempts instead.

**Platform administrators acting on a tenant.** Their actions are recorded in that tenant's history with an actor user and no membership. The schema allows this: the membership foreign key applies only when a membership is set.

**Read API.** Two operations are added in OpenAPI 0.6.0:

- `GET /api/v1/audit-logs` requires `audit:list`. It returns entries newest first, in keyset pages, and filters by event, actor, target and a half-open time range.
- `GET /api/v1/audit-logs/{audit_log_id}` requires `audit:read`.

Both are scoped to the caller's tenant like every other tenant route (ADR 0006).

### Permission cache

The cache sits in each replica's memory. It is a bounded LRU keyed by tenant and membership, and each entry stores the `authz_version` it was loaded under.

1. The per-request session check now also returns the tenant's current `authz_version`, in the same query and at no extra round trip.
2. `Verify` looks up the cache with that version. A hit must match the version exactly.
3. On a miss, permissions are loaded from PostgreSQL and stored under that version. An entry is never replaced by an older version.

**Why this is correct across replicas.** Every change to role grants or assignments bumps the version in its transaction (ADR 0005). Status changes need no bump, because the session check refuses inactive users, memberships and tenants before the cache is consulted. Every request reads the current version from PostgreSQL before using the cache. After a change commits, the next request on any replica therefore sees the new version, misses, and reloads.

There is no invalidation message, no TTL and no stale window beyond the request already in flight.

`AUTHZ_CACHE_SIZE` bounds the cache, and `0` disables it. Without a cache, every request reads permissions from PostgreSQL, which was the previous behavior.

### Rate limits

Rate limits use fixed-window counters in a new PostgreSQL table, `rate_limits` (migration 0008).

- **One statement per attempt.** Each attempt is a single upsert that starts a new window or counts one more hit, and returns the count and the seconds left in the window.
- **Database clock.** Windows are computed from the database clock, so replicas with skewed clocks agree.
- **Hashed keys.** Keys are stored as SHA-256 over the rule name and the limited value, so the table holds no address or email.
- **Pruning.** About one attempt in a hundred deletes a bounded batch of counters older than a day.

| Rule | Key | Default |
|---|---|---|
| `login_ip` | Client address, on tenant and platform login | 20 per minute |
| `login_account` | Tenant code and email, or the platform scope and email, both case-folded | 10 per 15 minutes |
| `refresh_ip` | Client address, on tenant and platform refresh | 60 per minute |

**Where the limits run.** The session handler checks the address rule before reading the body, and the account rule after decoding it, before calling the service. A limited attempt never reaches password verification.

**Response.** An exceeded limit returns `429 rate_limited` with `Retry-After` in whole seconds.

**Client address.** The client address is the connection's peer address. Forwarding headers are not trusted (`docs/deployment.md`).

### List indexes

Migration 0008 adds three audit indexes, one for each filter. Each leads with `tenant_id` and ends with `created_at DESC, id DESC`.

Measuring the plans (`docs/performance.md`) exposed a pre-existing defect:

- **Member and role lists.** Their indexes led with `(tenant_id, deleted_at)`. PostgreSQL does not treat `deleted_at IS NULL` as fixing a column for ordering, so every page read and sorted the whole tenant. Partial indexes `(tenant_id, created_at, id) WHERE deleted_at IS NULL` replace them.
- **Email prefix filter.** It scanned the global `users` table. A `text_pattern_ops` index now serves it.

### Connection budget

Replicas size their pools so that the total stays within the database's connection limit:

`replicas × DB_MAX_OPEN_CONNS + migration job + operator reserve ≤ max_connections`

`docs/deployment.md` records the budget and the default sizing.

## Consequences

- **Every change costs one more insert in its transaction.** A failing audit table makes writes fail closed. This is intended.
- **Every login, refresh and failed login also costs one upsert per rate rule.** These are small single-row writes on a hot key. If they become a bottleneck, the store can move behind the same `Limiter` interface without changing the HTTP contract.
- **Behind a proxy, all clients share one address.** Unless the deployment preserves client addresses, the address rules then apply to everyone together. The account rule still applies per account.
- **Audit history grows without bound.** Measured queries stay constant-cost as it grows (`docs/performance.md`), but storage does not. Retention and archiving need a reviewed procedure that this ADR does not define.
- **Index changes.** Migration 0008 drops two indexes and creates six on existing tables. On a large deployed database it should run in a maintenance window, because index builds inside a migration transaction lock writes to the table.

## Alternatives considered

- **Writing audit entries after the commit, or through an outbox.** Rejected. A crash between the commit and the write would lose the entry, and the phase requires the two to commit together. An outbox remains possible for exporting entries later.
- **A shared cache (Redis) with explicit invalidation.** Rejected. It needs new infrastructure, and invalidation messages can be lost or delayed. The version read already happens on every request.
- **A per-replica cache with a TTL.** Rejected. A revoked permission would keep working on other replicas until the TTL expired.
- **In-memory rate limits.** Rejected. Each replica would allow the full limit, so N replicas would allow N times as many attempts.
- **Token-bucket or sliding-window limits.** Deferred. A fixed window allows up to twice the limit across a window boundary, which is acceptable for brute-force protection and needs one row per key.
- **Trusting `X-Forwarded-For`.** Rejected without a configured list of trusted proxies. Any client could otherwise choose its own address.
- **Recording every failed login, including unknown emails.** Rejected for the privacy and volume reasons above.

## Validation

- **Unit tests:**
  - `internal/audit`: entry validation, filter parsing, read permissions and tenant scoping;
  - `internal/session`: login, failed-login policy, refresh, reuse and logout entries, with no credential values; audit failure rolls back; cache hits and misses by version; LRU bounds, copying and concurrency; handler limits by address and by account, normalization, refusal before the service is called, and forwarding headers ignored;
  - `internal/rbac`, `internal/user`, `internal/tenant`: one entry per change, inside a transaction, none for refused changes, and failure when the audit write fails;
  - `internal/ratelimit`: rule validation and key hashing;
  - `internal/config` and `internal/platform/httpx`: configuration, `429` mapping and `Retry-After`.
- **PostgreSQL integration tests** (`tests/integration/audit_test.go`, `plans_test.go`):
  - the API audit trail, with filters, paging, request IDs and isolation;
  - no credentials anywhere in `audit_logs`;
  - rolled-back changes leave no success entry, and a blocked audit insert prevents the change;
  - a revoked permission stops on a second replica with its own warm cache;
  - rate limits are shared across replicas and roll over with the window;
  - every list query shape uses its tenant index on a 300,000-entry workload.
- **Mutation checks during development:**
  - ignoring the cache version fails the second-replica test;
  - writing `user.created` outside the transaction fails the rollback test;
  - removing account normalization fails the shared rate-limit test.
