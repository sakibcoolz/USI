# Security

## Security objectives

USI must protect credentials, prevent cross-tenant disclosure or mutation, enforce least privilege, preserve audit evidence and fail closed when identity or authorization cannot be established.

## Authentication

- Normalize email consistently before lookup and uniqueness enforcement.
- Hash passwords with bcrypt using a reviewed cost appropriate to the deployment environment.
- Use constant-time library verification and generic login errors to reduce account enumeration.
- Access JWTs are short lived and include issuer, audience, subject, tenant ID, session ID, token type, issued-at and expiry claims.
- Verify signature algorithm, issuer, audience, expiry and token type; never accept `none` or an unexpected algorithm.
- Refresh tokens are high-entropy opaque values. Persist only a cryptographic digest.
- Rotate refresh tokens in one transaction. Detect reuse and revoke the affected session family.
- Recheck user, membership, tenant and session status on login and refresh.

## Authorization

Each protected route declares one permission using `resource:action` form. Effective permissions are the union of grants from active roles assigned to the current active membership. Middleware denies by default. Platform administration is explicitly separated from tenant administration.

- Missing or invalid authentication: `401 Unauthorized`.
- Valid authentication without the required permission: `403 Forbidden`.
- Tenant-owned identifier outside the authenticated tenant: `404 Not Found`.

## Tenant isolation controls

- Tenant context originates only from verified authentication state.
- All tenant repositories require tenant ID explicitly.
- SQL predicates, joins, counts and writes are tenant scoped.
- Composite constraints prevent relationships across tenants.
- The router enforces each route's access class and permission before the handler reads the request; services check again (ADR 0006).
- A static test rejects repository SQL that touches a tenant-owned table without `tenant_id`.
- Integration tests exercise read, list, filter, update, delete, assignment and forged-selector attacks between two tenants on every route, and check for side effects.
- Logs and metrics must not leak data from another tenant.

## Application security

- Validate JSON size, content type, required fields, lengths, formats and enumerations.
- Reject unknown JSON fields where practical.
- Use parameterized SQL; never concatenate user-controlled SQL.
- Apply request timeouts, body limits and bounded pagination.
- Return stable public errors while logging internal causes safely.
- Configure CORS narrowly if a browser client is introduced. None is configured: the API reference at `/docs` is served from the API's own origin.
- The `/docs` page loads only pinned Swagger UI assets with Subresource Integrity, under a Content Security Policy that allows no other script, no framing and requests only to its own origin. Authorization entered there is not persisted. `DOCS_ENABLED=false` removes it ([ADR 0008](adr/0008-published-api-reference.md)).
- Apply login and refresh rate limits and monitor repeated failures. Limits are shared by every replica through PostgreSQL. They key on the client address and on the account named, store only SHA-256 hashes of those keys, and answer `429 rate_limited` with `Retry-After` before any password check ([ADR 0007](adr/0007-audit-trail-permission-cache-and-rate-limits.md)).
- Record privileged changes and logins in the append-only audit trail, in the same transaction as the change, with no credentials (`docs/events.md`).

## Secrets and cryptography

Secrets come from environment variables or a secret manager, not source control. Support key rotation with key identifiers. Use TLS in deployed environments and require encrypted database connections outside local development. Never log passwords, access tokens, refresh tokens, authorization headers or signing keys.

## Security verification

Run dependency, secret and static-analysis checks in CI. Review authentication, authorization, SQL, migrations and logging changes manually. A release is blocked by unresolved critical or high-severity findings or failed tenant-isolation tests.
