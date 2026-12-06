# USI design

USI is a multi-tenant user-management API in Go and PostgreSQL. Organizations (tenants) manage their own members, roles and permissions. One person has one global identity and may belong to several organizations. Every access token works in exactly one of them. Decisions are recorded in ADRs [0001](adr/0001-phase-1-service-foundation.md) to [0008](adr/0008-published-api-reference.md). The schema is in the [ER diagram](er-diagram.md).

## Architecture

The service is a single stateless binary, `usi-api`, built in three layers:

- **Handlers** decode HTTP and encode responses. They hold no policy.
- **Services** own policy, permission checks and transactions.
- **Repositories** own parameterized SQL. Every tenant-owned query takes `tenant_id` explicitly.

There is no ORM. The SQL is visible to reviewers and to a static check. A separate binary, `usi-migrate`, applies forward-only migrations under an advisory lock, loads development seeds and grants platform administration. The API never migrates; it reports unready until the schema matches its build.

The request pipeline runs in this order:

1. A request ID is assigned and access-logged, and panics are recovered.
2. The router matches the route.
3. Authentication checks the bearer token, then confirms the session is live in one query.
4. The route's access class and permission are checked.
5. The handler runs, then the service, then the repository.

All errors map to one envelope in one place (`internal/platform/httpx`), with stable codes ([error catalog](error-catalog.md)).

## Tenant isolation

The tenant comes only from the verified token. Tenant values in headers or query strings are ignored. Tenant fields in a body are rejected as unknown fields.

Isolation is enforced in three layers:

1. **Schema.** Every tenant-owned table has `tenant_id`. Relationships use composite foreign keys such as `(tenant_id, role_id)`, so the database refuses a cross-tenant assignment even if application code tried one.
2. **Code.** Repositories filter every statement by `tenant_id`. A static test parses all repository SQL and fails if a statement touches a tenant table without it.
3. **Behavior.** An HTTP matrix runs over every registered route with real tokens. It checks:
   - `401` without valid credentials;
   - `403` without the permission, whatever the body or identifiers;
   - the same `404` for malformed, unknown and other-tenant identifiers;
   - no change to any table on any refused request.

A caller learns nothing about another tenant's data, not even that an identifier exists.

## RBAC

Permissions are 20 fixed `resource:action` keys, such as `user:create` and `audit:list`, in a database catalog. Roles belong to one tenant and grant any set of keys. A member may hold several roles, and their effective permissions are the union of grants from live roles.

The rules:

- **Deny by default.** Every route declares one access class: `public`, `platform_admin`, `tenant_member` with a permission, or `tenant_session`. The router enforces it before the handler reads the request. Services repeat the check as defense in depth.
- **System role.** Every tenant has a built-in `Administrator` role holding every key. It is created with the tenant, together with the first administrator, in one transaction. The last active administrator cannot be removed or deactivated (`409`).
- **No escalation.** A caller can grant, revoke, assign or delete only what they already hold.
- **Platform administration is separate.** Platform administrators are listed in a table, granted only from the command line, and use their own token type. A tenant role can never confer it.

## Tokens and sessions

Login takes a tenant code, email and password. Passwords use bcrypt. Every failure returns the same `401`, after equivalent work, so responses do not reveal whether an account exists.

Login issues two tokens:

- **Access token.** A 10-minute Ed25519 JWT carrying the user, tenant and session IDs, with a `kid`. It carries no permissions.
- **Refresh token.** Opaque and high-entropy. Only its SHA-256 digest is stored.

Refresh rotates the pair under a row lock. Presenting an already-used refresh token revokes the whole session. Logout revokes the session.

Because every request re-checks the session, user, membership and tenant status in one indexed query, the following take effect on the next request, not at token expiry:

- logout;
- suspension of a tenant;
- deactivation or removal of a member.

## Audit, caching and rate limits

**Audit.** Logins, refreshes, logouts and every tenant, member, role, grant and assignment change write an audit entry as the last statement of the change's own transaction. A rolled-back change leaves no entry, and a failed audit write fails the change. Entries never contain credentials. Members with `audit:list` and `audit:read` can read their tenant's history.

**Permission cache.** Each replica keeps effective permissions in memory, keyed by tenant, membership and the tenant's `authz_version`. Every grant or assignment change increments that version in its transaction. The per-request session check already returns the version, so a change made on one replica applies on every replica's next request. There is no TTL and no invalidation message.

**Rate limits.** Login and refresh are rate limited by fixed-window counters in PostgreSQL. All replicas share the counters, and the stored keys are hashes. An exceeded limit returns `429` with `Retry-After` before any password check.

## Scaling

API replicas share nothing but PostgreSQL, so they scale horizontally behind any load balancer. Each replica's connection pool is sized from a deployment-wide budget ([deployment](deployment.md)).

All lists use keyset pagination: a cursor marks a position, so every page costs the same at any depth. Each list query and filter has a tenant-leading index. A CI test checks the plans on a 50,000-member, 300,000-audit-entry workload ([performance](performance.md)). Measuring the plans found and fixed a member-list index that sorted the whole tenant on every page: 16.9 ms became 0.04 ms.

On a cache hit, a typical authenticated request costs two short queries: the session check and the request's own query.

## Trade-offs

- **Shared schema with `tenant_id`, rather than a schema or database per tenant.** It is simple to operate, migrate and query across tenants for platform work. Isolation depends on discipline, which the three enforcement layers above make checkable. PostgreSQL row-level security would add a fourth layer at the cost of per-transaction tenant settings.
- **A stateful session check on every request.** It costs one indexed query per request, but revocation is immediate.
- **Synchronous, in-transaction audit.** Audit is always correct, but a broken audit table blocks writes. A transactional outbox can add external delivery later without changing this.
- **PostgreSQL for rate limits and the source of truth for permissions.** There is no extra infrastructure to run or keep consistent, at the cost of small writes on the login path.

## Next steps

- Audit retention and archiving, with a reviewed procedure; partitioning if volume requires it.
- Self-service password change and reset, MFA, and SSO (OIDC/SAML).
- Signing-key rotation with a verification key list (the token format already carries `kid`).
- Metrics and tracing as specified in [observability](observability.md). Today the service emits structured logs only.
- Trusted-proxy configuration for client addresses, and per-tenant rate limits.
- Row-level security as an additional isolation layer.
