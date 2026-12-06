# USI - Multi-Tenant User Management System

USI is a Go and PostgreSQL REST API for organizations, global user identities, tenant memberships, tenant-specific RBAC, tenant-scoped authentication, audit logs and strict cross-tenant isolation.

Development is documentation-first and proceeds through eight pull-request phases. Start with [the documentation index](docs/README.md) and [agent instructions](AGENTS.md).

## Planned capabilities

- Tenant creation, suspension and reactivation
- Users belonging to multiple tenants
- Tenant-specific roles and `resource:action` permissions
- Password login with tenant-bound access and refresh credentials
- Default-deny authorization with correct 401, 403 and 404 behavior
- Shared-schema PostgreSQL isolation using `tenant_id`
- Audit logging, pagination, filtering and scale safeguards
- OpenAPI documentation, migrations, seeds, Docker Compose and tests

## Development status

Phases 1 to 7 are in place. Phase 1 provides the service skeleton, configuration, error envelope, request IDs, pagination primitives, health endpoints, Docker Compose and CI. Phase 2 provides the PostgreSQL schema, the migration command and development seeds ([ER diagram](docs/er-diagram.md)). Phase 3 provides tenant lifecycle and member management services and routes ([ADR 0003](docs/adr/0003-platform-admins-and-member-onboarding.md)). Phase 4 provides email/password login, Ed25519 access tokens, rotating refresh tokens and platform-administrator login ([ADR 0004](docs/adr/0004-access-tokens-and-sessions.md)). Phase 5 provides tenant roles, grants and member-role assignment, resolves effective permissions on every request, and bootstraps each new tenant with a built-in administrator ([ADR 0005](docs/adr/0005-roles-and-effective-permissions.md)). Platform and tenant routes work end to end with real tokens. Phase 6 enforces each route's access class and permission in the router, and verifies tenant isolation with an HTTP matrix over every route and a static check on repository SQL ([ADR 0006](docs/adr/0006-router-authorization-and-isolation-testing.md)). Phase 7 records logins and every privileged change in an append-only audit trail in the same transaction, serves tenant audit history, caches permissions per replica by authorization version, rate-limits login and refresh across replicas, and records measured query plans ([ADR 0007](docs/adr/0007-audit-trail-permission-cache-and-rate-limits.md), [performance](docs/performance.md)). Do not invent commands that do not yet exist.

## Quick start

You need Docker with Compose v2. Go 1.27.4 and Node.js 22 are needed only to run checks outside containers.

```sh
cp .env.example .env          # then change POSTGRES_PASSWORD
make jwt-key                  # adds a random JWT_SIGNING_KEY to .env
docker compose up --build -d  # or: make up (starts PostgreSQL, applies migrations, then starts the API)
make seed                     # optional: two tenants, four users, roles and grants

curl localhost:8080/health/live    # 200 {"data":{"status":"ok"},...}
curl localhost:8080/health/ready   # 200 when PostgreSQL is reachable and the schema is current, otherwise 503
```

`make migrate-status` lists the applied migrations. Stop the stack with `make down`; reset the database with `docker compose down -v`.

Seeded users are `alice@example.com` (in both tenants), `bob@example.com`, `carol@example.com` and the platform administrator `ops@example.com`, who has no tenant membership. Grant platform administration with `go run ./cmd/migrate platform-admin grant <email>`. All use the development-only password `usi-dev-password`.

```sh
# Tenant login: returns an access token and a refresh token for acme.
curl -s localhost:8080/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"tenant_code":"acme","email":"alice@example.com","password":"usi-dev-password"}'

# Platform login, then a platform route.
TOKEN=$(curl -s localhost:8080/api/v1/platform/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"ops@example.com","password":"usi-dev-password"}' | jq -r .data.access_token)
curl -s localhost:8080/api/v1/platform/tenants -H "Authorization: Bearer $TOKEN"
```

## Checks

| Command | What it runs |
|---|---|
| `make test` | Unit tests with the race detector |
| `make test-integration` | PostgreSQL integration tests against the Compose database, or `USI_TEST_DATABASE_URL` |
| `make check` | gofmt, go vet, staticcheck, unit tests, OpenAPI lint and govulncheck |
| `make graph` | Rebuild the Graphify code index |

CI runs all of these, plus a container build and a gitleaks secret scan (`.github/workflows/ci.yml`).

## Delivery phases

See [docs/README.md](docs/README.md). Each implementation phase is delivered in a separate pull request with tests and evidence for its acceptance criteria.
