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
| `conflict` | 409 | Uniqueness or state transition conflict |
| `rate_limited` | 429 | Request rate exceeded |
| `internal_error` | 500 | Unexpected server failure |

Field details may name public request fields but never database constraints or internal types. Cross-tenant and nonexistent identifiers share the same code, status and message. Correlation uses `meta.request_id`; stack traces and SQL remain server-side.
