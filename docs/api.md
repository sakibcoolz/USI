# API standards

## Contract first

The canonical HTTP contract is `api/openapi.yaml`. For every endpoint, define request and response schemas, authentication, required permission, validation, pagination and error examples before handler implementation. The contract and implementation change together.

## Conventions

- Base path: `/api/v1`.
- Content type: `application/json`.
- Resource names are plural nouns.
- JSON fields use `snake_case`.
- Timestamps use RFC 3339 UTC.
- IDs are opaque strings in external contracts.
- `GET` is read-only, `POST` creates or performs a command, `PATCH` applies partial updates, and `DELETE` performs the documented soft deletion where applicable.

## Response shapes

Single resource:

```json
{"data":{"id":"..."},"meta":{"request_id":"..."}}
```

Collection:

```json
{"data":[],"meta":{"request_id":"...","page_size":20,"next_cursor":null}}
```

Error:

```json
{
  "error": {
    "code": "validation_failed",
    "message": "The request is invalid.",
    "details": [{"field":"email","reason":"invalid_format"}]
  },
  "meta": {"request_id":"..."}
}
```

Do not expose SQL, stack traces, token details or internal object names.

## Status codes

- `200`: successful read or update.
- `201`: resource created.
- `204`: successful operation with no body.
- `400`: malformed input.
- `401`: missing, invalid or expired authentication, or a revoked session (see Authentication).
- `403`: authenticated but not permitted.
- `404`: unknown resource or cross-tenant identifier.
- `405`: the path exists but does not support the method.
- `409`: uniqueness or state conflict.
- `413`: request body too large.
- `415`: request body is not `application/json`.
- `422`: syntactically valid request failing field validation.
- `429`: rate limit exceeded.
- `500`: unexpected server failure.
- `503`: a required dependency is unavailable (readiness).

## Request IDs

Every response carries an `X-Request-ID` header equal to `meta.request_id`. A client may send its own `X-Request-ID` of up to 64 characters from `[A-Za-z0-9._-]`. Otherwise, or when the value is malformed, the server generates one. The same ID appears on every log line for the request.

## Health endpoints

`GET /health/live` and `GET /health/ready` sit outside the `/api/v1` base path so infrastructure probes do not depend on API versioning. Both are public and use the standard envelope. Readiness returns `503 service_unavailable` when PostgreSQL cannot be reached within 2 seconds, and does not say which dependency failed.

## API reference

`GET /openapi.yaml` returns the embedded contract, byte for byte the file `api/openapi.yaml` the binary was built from. `GET /docs` renders it with Swagger UI from the same origin, so **Try it out** needs no CORS. Both are public, sit outside `/api/v1`, and are removed with `DOCS_ENABLED=false`. The UI page loads a pinned Swagger UI release with Subresource Integrity under a strict Content Security Policy ([ADR 0008](adr/0008-published-api-reference.md)). [`docs/walkthrough.md`](walkthrough.md) goes from login to a protected request.

## Pagination and filtering

Use bounded cursor pagination for large collections. Default page size is 20 and maximum is 100 unless documented otherwise. Query parameters are `page_size` and `cursor`; an out-of-range `page_size` or a malformed `cursor` returns `422 validation_failed`. Cursors are opaque to clients. Internally they encode the `(created_at, id)` key of the last returned row, and repositories order by `created_at, id` and fetch one extra row to detect the next page (`internal/pagination`). Ordering must be deterministic with a unique tie-breaker. Filters are allow-listed, typed and tenant scoped. Counts must use the same predicates as data queries.

## Authentication

Contract: `api/openapi.yaml`. Design: [ADR 0004](adr/0004-access-tokens-and-sessions.md).

- **Tenant login:** `POST /api/v1/auth/login` takes `tenant_code`, `email` and `password`, and returns `token_type` (`Bearer`), `access_token`, `expires_in`, `refresh_token`, `refresh_token_expires_at`, `session_id`, `user_id`, `tenant_id` and `membership_id`. Every login failure is `401 invalid_credentials`.
- **Refresh:** `POST /api/v1/auth/refresh` takes only `refresh_token`. It returns a new pair for the same session and tenant, and consumes the presented token.
  - Presenting a consumed token revokes the session (`401 session_revoked`). Do not refresh one token in parallel.
  - An expired refresh token returns `401 token_expired`.
- **Logout:** `POST /api/v1/auth/logout` (`tenant_session`) revokes the current session and returns `204`.
- **Platform endpoints:** `/api/v1/platform/auth/login`, `refresh` and `logout` work the same way for platform administrators. They take no `tenant_code` and return no `tenant_id` or `membership_id`.
- **Using the access token:** send it as `Authorization: Bearer <access_token>`, never in the URL. Each request re-checks the session.
- **401 responses** carry `WWW-Authenticate: Bearer realm="usi"`. The code is one of:
  - `authentication_required`: no header;
  - `invalid_credentials`: a bad header or token;
  - `token_expired`;
  - `session_revoked`: the session or its user, membership, tenant or grant is no longer active.
- **Token type mismatch:** a tenant token on a platform route, or a platform token on a tenant route, returns `403 permission_denied`.
- **Caching:** token responses carry `Cache-Control: no-store`.
- **Rate limits:** login and refresh are rate limited across all replicas ([ADR 0007](adr/0007-audit-trail-permission-cache-and-rate-limits.md), `docs/configuration.md`). An exceeded limit returns `429 rate_limited` with `Retry-After` in seconds, and does not verify the credentials. Login is limited per client address and per account (tenant code and email, or platform email, case-insensitive); refresh per client address. Wait for `Retry-After` before retrying.

## Tenants and members

Contract: `api/openapi.yaml`. Policy: [ADR 0003](adr/0003-platform-admins-and-member-onboarding.md).

- **Platform tenants** (`/api/v1/platform/tenants`, `platform_admin`): create (with a first administrator, see below), read, list (optional `status` filter) and rename any tenant. `POST …/{tenant_id}/suspend` and `…/reactivate` change status. Suspension also revokes the tenant's active sessions. A transition from the wrong state returns `409 conflict`. A duplicate `code` returns `409`.
- **Current tenant** (`/api/v1/tenant`, `tenant:read` / `tenant:update`): the caller's own tenant, taken from the verified principal. Only `name` can change.
- **Members** (`/api/v1/users`, `user:*`): resources are memberships. `id` is the membership ID and `user_id` is the global identity.
  - `POST` takes `email`, an initial `password` (12 characters to 72 bytes) and an optional `status` (`active` or `inactive`). Email is trimmed and lower-cased.
  - When the identity already exists, the password is ignored and the identity keeps its credentials.
  - A live membership with the same email returns `409 conflict`.
  - `GET` lists members with optional `status` and `email` (prefix) filters.
  - `PATCH` changes `status`.
  - `DELETE` soft-deletes the membership, revokes its sessions and returns `204`. The identity and its other memberships are unchanged.
- **Tenant input:** tenant identifiers in the query, headers or body never select a tenant. Unknown query parameters and headers are ignored. Unknown body fields return `400 invalid_json`.
- **Not found:** identifiers that are malformed, unknown or belong to another tenant all return `404 resource_not_found`, with no side effect.

## Roles and permissions

Contract: `api/openapi.yaml`. Policy: [ADR 0005](adr/0005-roles-and-effective-permissions.md).

- **Catalog:** `GET /api/v1/permissions` lists every grantable key.
- **Roles** (`/api/v1/roles`, `role:*`): create (`name` up to 100 characters, optional `description` up to 500), list (paginated), read, rename or describe (`PATCH`, at least one field) and delete. Names are unique per tenant, ignoring case. Deleting a role removes it from every member. `is_system` marks the built-in `Administrator` role, which is read-only (`409`).
- **Grants** (`/api/v1/roles/{role_id}/permissions`): `GET` lists them, `POST {permission}` grants one (`201`), and `DELETE …/{permission_key}` revokes one (`204`).
  - A duplicate grant is `409`.
  - A key that is not in the catalog is `422` on grant and `404` on revoke.
  - The caller must hold the key, or the response is `403`.
- **Member roles** (`/api/v1/users/{member_id}/roles`): `GET` lists them, `POST {role_id}` assigns one (`201`), and `DELETE …/{role_id}` unassigns one (`204`).
  - A duplicate assignment is `409`.
  - The caller must hold every permission the role grants, or the response is `403`.
  - Removing the last active administrator is `409`. The same applies to `PATCH status=inactive` and `DELETE` on the member.
- **Effective permissions:** `GET /api/v1/users/{member_id}/permissions` returns `{member_id, permissions}`, sorted.
- **Tenant creation** (`POST /api/v1/platform/tenants`) requires `admin: {email, password}` and creates the tenant, its system role and its first administrator in one transaction.

## Audit history

Contract: `api/openapi.yaml`. Policy: [ADR 0007](adr/0007-audit-trail-permission-cache-and-rate-limits.md). Event catalog: `docs/events.md`.

- **List:** `GET /api/v1/audit-logs` (`audit:list`) returns the caller's tenant history, newest first, in keyset pages (`page_size`, `cursor`). This is the only collection ordered newest first. Filters:
  - `event`: an event name such as `role.created`;
  - `actor_user_id`: a user ID;
  - `target_type` (`tenant`, `user`, `membership`, `role` or `session`), optionally with `target_id`, which requires `target_type`;
  - `since` (inclusive) and `until` (exclusive): RFC 3339 timestamps, with `since` before `until`.
  Invalid filters return `422 validation_failed`.
- **Read:** `GET /api/v1/audit-logs/{audit_log_id}` (`audit:read`).
- **Fields:** each entry has `id`, `event`, `schema_version`, `actor_user_id`, `actor_membership_id`, `target_type`, `target_id`, `request_id`, `outcome`, `metadata` (always an object) and `created_at`. The actor and target fields are `null` when absent. `actor_membership_id` is `null` for a platform administrator's action.
- **Read-only:** history cannot be changed through the API, or in the database.

## Order of checks

Protected requests are checked in this order, and the first failure answers ([ADR 0006](adr/0006-router-authorization-and-isolation-testing.md)):

1. **Authentication:** `401`.
2. **Route authorization:** `403 permission_denied`, decided before the body is read.
3. **Decoding and validation:** `400` or `422`.
4. **Resource lookup:** `404 resource_not_found`. Malformed, unknown and foreign identifiers get identical responses and cause no side effect.

Tenant values in headers or query parameters are ignored. Tenant fields in a body are unknown fields (`400 invalid_json`).

## Idempotency and concurrency

Document retry behavior for every mutation. Use database uniqueness constraints to make creation safe. Where lost updates matter, use a version or `updated_at` precondition and return `409` on conflict.

## OpenAPI quality gate

Validate `api/openapi.yaml` in CI. Every implemented route must exist in the specification, examples must validate against schemas, bearer security must be declared, and 401/403/404 behavior must be documented for protected tenant resources.
