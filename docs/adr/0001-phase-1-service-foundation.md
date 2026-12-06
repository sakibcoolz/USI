# ADR 0001: Phase 1 service foundation

- Status: Accepted (2026-12-06)
- Date: 2026-12-04
- Deciders: USI maintainers
- Supersedes:
- Superseded by:
- Amended by: [ADR 0004](0004-access-tokens-and-sessions.md) (the router authenticates bearer tokens); [ADR 0006](0006-router-authorization-and-isolation-testing.md) (the router enforces access classes and permissions)

## Context

Phase 1 sets up the Go service skeleton that every later phase builds on. Several choices are hard to change once handlers and repositories exist: the HTTP router, the database driver and executor shape, the logging library, the error model and the OpenAPI version. `docs/decisions.md` requires an ADR for package boundaries and major dependencies. `docs/coding-standards.md` prefers the standard library unless a dependency adds clear value.

## Decision

1. **Go 1.27.4**, pinned in `go.mod`, the Dockerfile and CI.
2. **HTTP routing with the standard library `net/http.ServeMux`**, wrapped by a small route table, `internal/platform/httpx.Router`. Each route declares its method, path, access class and, for tenant routes, its permission. The table answers unknown paths with a JSON `404` and unsupported methods with a JSON `405`. Non-public routes are refused until authorization middleware exists. `Routes()` lets tests compare the table with OpenAPI.
3. **PostgreSQL through `database/sql` with the `github.com/jackc/pgx/v5/stdlib` driver.** `*sql.DB` and `*sql.Tx` both satisfy `database.Executor`, so a repository runs unchanged inside or outside a service-owned transaction. The pool settings map directly to `DB_MAX_OPEN_CONNS`, `DB_MAX_IDLE_CONNS` and `DB_CONN_MAX_LIFETIME`.
4. **Structured JSON logging with the standard library `log/slog`.** A request-scoped logger carries `request_id`.
5. **Transport-independent error classes in `internal/apperr`.** Services and repositories return them. `httpx.MapError` is the only place that maps them to HTTP status codes and public error codes.
6. **Keyset pagination in `internal/pagination`.** Order by `(created_at, id)`. Cursors are opaque, base64url-encoded keys.
7. **OpenAPI 3.1**, with the vendor extensions `x-usi-access` and `x-usi-permission`. Redocly CLI lints the specification, and a Go test checks it against the route table.
8. **Readiness is independent of startup.** The API starts and serves `/health/live` even when PostgreSQL is down. `/health/ready` returns `503` until the database answers.
9. **`go.yaml.in/yaml/v3` as a test-only dependency**, for parsing the OpenAPI document in the contract test.

## Consequences

- Positive: the HTTP stack has no framework dependency. Route-to-contract drift fails CI. Access classes are declared in one place, and routes are deny-by-default before authentication exists.
- Positive: the shared executor interface keeps transaction ownership in services without duplicating repository code.
- Negative: `database/sql` hides some pgx-native features, such as `COPY` and batch pipelines. If a phase needs them, it can use `pgx` connections through `stdlib.AcquireConn` or record a superseding ADR.
- Negative: the route table is project-specific. Phase 6 extends it to enforce authentication and permissions.
- Neutral: unknown JSON fields return `400 invalid_json` rather than `422`, because the standard decoder has no typed unknown-field error to classify.
- Security: secrets are wrapped in `config.Secret`, which redacts itself in formatting, logging and JSON. The database URL never appears in errors or logs, and unit tests check this.
- Operations: the container runs as non-root on distroless and needs no shell. Readiness failures are logged once at WARN with the dependency name and cause, and the response does not disclose them.

## Alternatives considered

- **A third-party router (chi, gorilla/mux) or framework (gin, echo).** Since Go 1.22, `ServeMux` supports methods and path wildcards. A route table on top of it covers access declarations and JSON 404 and 405 responses in under 200 lines.
- **Native `pgxpool` without `database/sql`.** Its pool settings do not map one-to-one to the documented configuration names. Its types also lack a shared interface for the pool and a transaction, so one would have to be defined.
- **`zap` or `zerolog` for logging.** `slog` is in the standard library and meets the structured-logging requirements.
- **OpenAPI 3.0.** 3.1 aligns with JSON Schema 2020-12 and represents nullable fields as `type: [string, "null"]`.

## Validation

- `make check` and `make test-integration` pass, and CI runs both.
- With Docker Compose: `/health/ready` returns `200` while PostgreSQL runs and `503` after `docker compose stop postgres`. `/health/live` stays `200`.
- `TestRoutesMatchOpenAPI` fails if a route and the specification diverge.
- `TestSecretNeverRendersValue` and `TestRunServesWithoutDatabase` fail if the database password appears in formatted output or logs.
