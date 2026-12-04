# Error catalog

All API errors use the envelope in `docs/api.md`. Codes are stable machine-readable strings; messages are safe for clients.

| Code | HTTP | Meaning |
|---|---:|---|
| `invalid_json` | 400 | Body cannot be decoded |
| `validation_failed` | 422 | One or more fields are invalid |
| `authentication_required` | 401 | Credentials are missing |
| `invalid_credentials` | 401 | Login or token validation failed |
| `token_expired` | 401 | Authentication token expired |
| `session_revoked` | 401 | Session is no longer active |
| `permission_denied` | 403 | Authenticated principal lacks permission |
| `resource_not_found` | 404 | Resource is absent or belongs to another tenant |
| `method_not_allowed` | 405 | Path exists but does not support the method; `Allow` lists supported methods |
| `conflict` | 409 | Uniqueness or state transition conflict |
| `payload_too_large` | 413 | Body exceeds the route's size limit (default 1 MiB) |
| `unsupported_media_type` | 415 | Body sent without `Content-Type: application/json` |
| `rate_limited` | 429 | Request rate exceeded |
| `internal_error` | 500 | Unexpected server failure |
| `service_unavailable` | 503 | A required dependency, such as PostgreSQL, is unavailable |

Unknown JSON fields and trailing data after the JSON object are rejected as `invalid_json`.

The mapping from error classes to these codes lives in one place: `httpx.MapError` in `internal/platform/httpx/response.go`. Services and repositories return the classes in `internal/apperr` and never choose status codes.

Field details may name public request fields but never database constraints or internal types. Cross-tenant and nonexistent identifiers share the same code, status and message. Correlation uses `meta.request_id`; stack traces and SQL remain server-side.
