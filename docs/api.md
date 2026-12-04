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
- `409`: uniqueness or state conflict.
- `422`: syntactically valid request failing field validation.
- `429`: rate limit exceeded.
- `500`: unexpected server failure.

## Pagination and filtering

Use bounded cursor pagination for large collections. Default page size is 20 and maximum is 100 unless documented otherwise. Ordering must be deterministic with a unique tie-breaker. Filters are allow-listed, typed and tenant scoped. Counts must use the same predicates as data queries.

## Idempotency and concurrency

Document retry behavior for every mutation. Use database uniqueness constraints to make creation safe. Where lost updates matter, use a version or `updated_at` precondition and return `409` on conflict.

## OpenAPI quality gate

Validate `api/openapi.yaml` in CI. Every implemented route must exist in the specification, examples must validate against schemas, bearer security must be declared, and 401/403/404 behavior must be documented for protected tenant resources.
