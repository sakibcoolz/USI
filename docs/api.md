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
- `401`: missing or invalid authentication.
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

## Pagination and filtering

Use bounded cursor pagination for large collections. Default page size is 20 and maximum is 100 unless documented otherwise. Query parameters are `page_size` and `cursor`; an out-of-range `page_size` or a malformed `cursor` returns `422 validation_failed`. Cursors are opaque to clients. Internally they encode the `(created_at, id)` key of the last returned row, and repositories order by `created_at, id` and fetch one extra row to detect the next page (`internal/pagination`). Ordering must be deterministic with a unique tie-breaker. Filters are allow-listed, typed and tenant scoped. Counts must use the same predicates as data queries.

## Idempotency and concurrency

Document retry behavior for every mutation. Use database uniqueness constraints to make creation safe. Where lost updates matter, use a version or `updated_at` precondition and return `409` on conflict.

## OpenAPI quality gate

Validate `api/openapi.yaml` in CI. Every implemented route must exist in the specification, examples must validate against schemas, bearer security must be declared, and 401/403/404 behavior must be documented for protected tenant resources.
