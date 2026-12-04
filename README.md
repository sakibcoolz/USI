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

Phase 1 is in place: the service skeleton, configuration, error envelope, request IDs, pagination primitives, health endpoints, Docker Compose and CI. Migration and seed commands arrive in Phase 2. Do not invent commands that do not yet exist.

## Quick start

You need Docker with Compose v2. Go 1.27.4 and Node.js 22 are needed only to run checks outside containers.

```sh
cp .env.example .env          # then change POSTGRES_PASSWORD
docker compose up --build -d  # or: make up

curl localhost:8080/health/live    # 200 {"data":{"status":"ok"},...}
curl localhost:8080/health/ready   # 200 when PostgreSQL is reachable, otherwise 503
```

Stop the stack with `make down`.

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
