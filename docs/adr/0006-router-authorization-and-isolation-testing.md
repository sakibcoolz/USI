# ADR 0006: Router authorization and tenant-isolation verification

- Status: Accepted (2026-12-06)
- Date: 2026-12-06
- Deciders: USI maintainers
- Supersedes:
- Superseded by:

## Context

Phase 6 (`docs/phase-06-authorization-isolation.md`) requires the following:

- every protected route maps to a required permission, and access is denied by default;
- tenant context comes only from the verified token;
- missing or invalid authentication returns `401`, and a missing permission returns `403`;
- a foreign identifier returns the same `404` as an unknown one.

Before this phase, every route already declared an access class and a permission (ADR 0001, ADR 0003), but enforcement was split:

- the router authenticated the caller (ADR 0004);
- each service method then checked the access class and permission itself (`principal.Require…`).

Two weaknesses followed:

1. A handler decodes the body before calling its service. A caller without access who sent a malformed body therefore received `400 invalid_json`, not `403`, and learned that the route accepts bodies of a certain shape.
2. Correctness depended on every service method remembering its check. Nothing verified the route table as a whole.

Tenant scoping of SQL was enforced by review and by per-feature integration tests, but nothing guarded against a new query that omitted `tenant_id`.

## Decision

**The router enforces each route's access class.** After authentication and before the handler runs, `httpx.Router` applies the route's class:

| Class | Check |
|---|---|
| `platform_admin` | `RequirePlatformAdmin` |
| `tenant_member` | `RequireTenant(route.Permission)` |
| `tenant_session` | `RequireTenantSession` |
| Any other value | Denied |

A failure returns `403 permission_denied` in the standard envelope, without calling the handler.

- Services keep their own checks as defense in depth, and so that direct service use, such as tests and future jobs, stays safe.
- The router decides from the route declaration alone. The table that OpenAPI is checked against (`TestRoutesMatchOpenAPI`) is therefore the table that is enforced.

**Check order.** Protected requests are checked in this order. The first failure answers, and the order is documented in OpenAPI 0.5.0:

1. authentication: `401`;
2. route authorization: `403`;
3. decoding and validation: `400` or `422`;
4. resource lookup: `404`.

A caller without access cannot learn whether a body or an identifier is valid. A caller with access gets the same `404` for malformed, unknown and foreign identifiers.

**Tenant context.**

- The tenant comes from the token's `tid`, and the per-request session check confirms it (ADR 0004). A correctly signed token whose `tid` or `sub` does not match its session is refused with `401 session_revoked`.
- Tenant values in headers or query parameters are ignored.
- Tenant fields in a body are unknown fields and are refused with `400 invalid_json` before any write.

**Static scoping guard.** `tests/static` parses every non-test Go file under `internal/` and resolves the SQL text passed to `ExecContext`, `QueryContext` and `QueryRowContext`. It fails when:

- a statement names a tenant-owned table without mentioning `tenant_id`;
- or the SQL cannot be resolved from literals and constants.

Repository SQL must therefore stay statically visible. `rbac` was refactored so each query is issued where it is written. The guard catches omissions; it does not prove correctness. The PostgreSQL matrix below checks behavior.

**HTTP isolation matrix.** `tests/integration/isolation_test.go` drives the production route table and middleware chain with real tokens over the two-tenant fixtures. It iterates the registered routes, so a new route is covered automatically, or the test fails until its fixture data is added.

| Case | Expected |
|---|---|
| No token, a garbage token, or a token signed by another key, on every protected route | `401` with `WWW-Authenticate`. The code is `authentication_required` or `invalid_credentials` |
| A member lacking the route's permission, on every `tenant_member` route | `403` with identical bodies whether the identifiers are their own tenant's, foreign, or the body is malformed |
| A platform token on every tenant route; a tenant administrator's token on every platform route | `403` |
| A holder of every permission using foreign, unknown or malformed identifiers on every tenant route with a path parameter | `404 resource_not_found`, with identical error bodies |
| A shared user's foreign membership, or an own member with a foreign role, in assignments | `404` |
| A platform administrator using unknown or malformed tenant IDs | `404` |
| Lists, filters and cursor pages | Only the caller's tenant. Filters matching only another tenant return an empty first page. A cursor from another tenant's listing yields no foreign rows. Empty sub-collections are `[]` |
| Forged tenant headers, query parameters and body fields | Ignored or refused, as described above |
| A forged `tid` or `sub` on a valid signature | `401 session_revoked` |

Every refused case compares a digest of every table before and after, and asserts that nothing changed. Every error body is checked exactly: `error.code`, a `message`, `details` only for validation errors, and `meta.request_id` equal to `X-Request-ID`.

## Consequences

- **Earlier, clearer refusals.** A denied caller gets `403` before any input processing. This is visible to clients that relied on `400` or `422` from an unauthorized request. The API is pre-release.
- **Two layers to keep in step.** Each service method repeats its route's check. `TestEveryProtectedRouteIsDeniedByDefault` (in `cmd/api`) runs the real route table with nil services and fails if any protected route reaches its handler without the right principal.
- **SQL style constraint.** SQL is not built dynamically or passed through helpers. Queries that need optional filters use parameter predicates (`$n IS NULL OR …`), as the list queries already do.
- **Test cost.** The matrix adds about two seconds to the integration suite.

## Alternatives considered

- **Router authorization only, dropping the service checks.** Rejected. Services are also called outside HTTP, and the second check costs nothing.
- **PostgreSQL row-level security.** Deferred. It would add a third layer, but needs a per-transaction tenant setting and changes to the migration and connection model. Phase 7 or later may revisit it.
- **Hand-written per-route isolation tests.** Rejected in favor of iterating the route table, which cannot silently miss a new route.

## Validation

- **Unit tests:**
  - `internal/platform/httpx`: the access class against each kind of caller; denied requests never reach the handler; denial happens before the body is read.
  - `cmd/api`: every protected route in the real table is refused for an anonymous caller, the wrong token type, and a member lacking exactly that route's permission.
- **Static test:** `tests/static/tenant_scope_test.go`.
- **PostgreSQL integration tests:** `tests/integration/isolation_test.go`.
- **Mutation checks during development:**
  - disabling router authorization fails the unit tests and the integration matrix;
  - removing the tenant predicate from `rbac` `GetRole` fails the 404 matrix;
  - removing it from `user` `Get` fails the static guard.
