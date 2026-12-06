# USI: multi-tenant user management API

USI is a Go and PostgreSQL REST API for organizations (tenants), global user identities with memberships in several organizations, tenant-specific roles and permissions, tenant-scoped login, and an audit trail. Cross-tenant isolation is strict throughout.

- **API reference:** [`api/openapi.yaml`](api/openapi.yaml) (OpenAPI 3.1). A running service also publishes it at <http://localhost:8080/docs> (Swagger UI) and `/openapi.yaml`.
- **Design:** [two-page design summary](docs/design.md), [ER diagram](docs/er-diagram.md), [decision records](docs/decisions.md).
- **Walkthrough:** [from login to a protected request](docs/walkthrough.md), and the same flow scripted as `make walkthrough`.

## What it does

- **Organizations.** Platform administrators create, rename, suspend and reactivate organizations. Each organization is created atomically with its built-in Administrator role and first administrator.
- **People and memberships.** One email is one global identity. It can belong to several organizations, with a separate membership, status and roles in each.
- **Roles and permissions.** Organizations define their own roles from a catalog of 20 `resource:action` permissions and assign several roles per member. Nobody can grant more than they hold, and an organization never loses its last administrator.
- **Login and sessions.** A login is for one organization. It returns a 10-minute Ed25519 access token and a rotating refresh token. Logout, suspension and deactivation take effect on the next request.
- **Authorization.** Every route declares its access class and permission and denies by default:
  - `401` for a missing or invalid token;
  - `403` for a missing permission;
  - `404` for another organization's identifiers, identical to an unknown ID.
- **Audit trail.** Logins and every privileged change are recorded in the change's own transaction, never with credentials. Members with permission can read their organization's history.
- **Scale safeguards.**
  - Keyset pagination and tenant-leading indexes, checked against measured query plans.
  - A per-replica permission cache that stays correct across replicas.
  - Login and refresh rate limits shared by all replicas.

## Quick start

You need Docker with Compose v2, `curl` and `jq`. Go 1.27.4 and Node.js 22 are needed only to run the checks outside containers.

```sh
git clone https://github.com/sakibcoolz/USI.git && cd USI
cp .env.example .env        # then set POSTGRES_PASSWORD to a value of your own
make jwt-key                # appends a random JWT_SIGNING_KEY to .env
make up                     # builds the image, starts PostgreSQL, applies migrations, starts the API
make seed                   # loads the development data below
make walkthrough            # 21 checked requests: login, 401/403/404, refresh, logout, platform admin
```

Then open <http://localhost:8080/docs>. `curl localhost:8080/health/ready` returns `200` once PostgreSQL is reachable and the schema matches the build. Otherwise it returns `503`.

| Command | Effect |
|---|---|
| `make logs` | Follow API logs (JSON, one line per request, with the request ID) |
| `make down` | Stop the stack and keep the data |
| `docker compose down -v` | Stop the stack and delete the database volume |
| `make help` | List every target |

If ports 5432 or 8080 are taken, set `POSTGRES_PORT` and `API_PORT` in `.env`. Compose and the Make targets both read them.

## Configuration

Settings are environment variables, read from `.env` by Docker Compose. [`.env.example`](.env.example) lists every one with a safe default. The [configuration reference](docs/configuration.md) gives types, limits and production rules. The service refuses to start on an invalid value, and names every problem without printing secrets.

| Setting | Default | Notes |
|---|---|---|
| `POSTGRES_PASSWORD` | none | Required; used by Compose for the database and the service URL |
| `JWT_SIGNING_KEY` | none | Required; base64 Ed25519 seed. `make jwt-key` generates one |
| `ACCESS_TOKEN_TTL`, `REFRESH_TOKEN_TTL` | `10m`, `168h` | Access-token lifetime, and absolute session lifetime |
| `DB_MAX_OPEN_CONNS` | `10` | Per replica; budget it across replicas ([deployment](docs/deployment.md)) |
| `BCRYPT_COST` | `12` | At least 12 in staging and production |
| `AUTHZ_CACHE_SIZE` | `10000` | Per-replica permission cache; `0` disables it |
| `RATE_LIMIT_LOGIN_IP`, `RATE_LIMIT_LOGIN_ACCOUNT`, `RATE_LIMIT_REFRESH_IP` | `20/1m`, `10/15m`, `60/1m` | Shared by all replicas; `0` disables a rule |
| `DOCS_ENABLED` | `true` | Serve `/docs` and `/openapi.yaml` |

## Database, migrations and seeds

The schema is in eight forward-only SQL migrations in [`migrations/`](migrations), and the [ER diagram](docs/er-diagram.md) documents it. The separate `usi-migrate` command applies them under an advisory lock, one transaction per migration, with checksums. The API never migrates; it reports unready until the schema is current.

| Command | Effect |
|---|---|
| `make migrate` | Apply pending migrations. `make up` already does this before the API starts |
| `make migrate-status` | List applied migrations |
| `make seed` | Load development data. Repeatable, and refused when `APP_ENV` is `staging` or `production` |
| `docker compose run --rm migrate platform-admin grant <email>` | Make an existing user a platform administrator (`revoke` to undo) |

The seeds ([`seeds/dev.sql`](seeds/dev.sql)) create two organizations. Every seeded user's password is the development-only value `usi-dev-password`.

| User | `acme` | `globex` |
|---|---|---|
| `alice@example.com` | Administrator | auditor |
| `bob@example.com` | viewer | none |
| `carol@example.com` | none | Administrator, member_manager |
| `ops@example.com` | Platform administrator, no memberships | |

## Using the API

```sh
TOKEN=$(curl -s localhost:8080/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"tenant_code":"acme","email":"alice@example.com","password":"usi-dev-password"}' | jq -r .data.access_token)
curl -s localhost:8080/api/v1/users -H "Authorization: Bearer $TOKEN"
```

Every response uses one envelope: `{"data": …, "meta": {"request_id": …}}`, or `{"error": {"code", "message", "details"?}, "meta": …}`. The [API standards](docs/api.md) cover conventions, pagination and the order of checks. The [error catalog](docs/error-catalog.md) lists every error code. The [permission catalog](docs/permissions.md) lists every permission and access class. The [walkthrough](docs/walkthrough.md) goes step by step.

## Tests and checks

| Command | What it runs |
|---|---|
| `make test` | Unit tests with the race detector. No database needed |
| `make test-integration` | PostgreSQL integration tests against the Compose database (each test creates its own database), or against `USI_TEST_DATABASE_URL` |
| `make check` | gofmt, go vet, staticcheck, unit tests, OpenAPI lint and govulncheck |
| `make walkthrough` | The scripted API walkthrough against the running service (`BASE_URL` to point elsewhere) |
| `make graph` | Rebuild the [Graphify](docs/graphify.md) code index |

The integration suite (about 30 seconds) covers:
- the tenant-isolation matrix over every route;
- tokens, sessions and refresh reuse;
- RBAC rules and concurrency;
- audit atomicity;
- permission-cache invalidation across two replicas;
- shared rate limits;
- query plans on a 300,000-row workload.

`TestRoutesMatchOpenAPI` fails when the routes and the specification differ. CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs every check, plus a container build and a gitleaks secret scan. See the [testing strategy](docs/testing.md) for the full list.

## Repository layout

| Path | Contents |
|---|---|
| [`cmd/api`](cmd/api), [`cmd/migrate`](cmd/migrate) | The two binaries: the HTTP service and the migration and administration command |
| [`internal/`](internal) | Domain packages (`tenant`, `user`, `rbac`, `session`, `audit`, `auth`, `ratelimit`, `apidocs`) and platform packages (`platform/httpx`, `platform/database`, `platform/migrate`, `config`) |
| [`api/`](api) | The OpenAPI contract, embedded into the binary |
| [`migrations/`](migrations), [`seeds/`](seeds) | Schema migrations and development data |
| [`tests/integration`](tests/integration), [`tests/static`](tests/static) | PostgreSQL integration tests, and source-level checks: tenant scoping of SQL, documentation links |
| [`scripts/`](scripts) | The API walkthrough |
| [`compose.yaml`](compose.yaml), [`Dockerfile`](Dockerfile) | Local stack and the production image (distroless, non-root) |
| [`docs/`](docs/README.md) | Design, ADRs, standards and phase records |

## Known limitations

- **No self-service account features.** There is no password change or reset, email change, MFA or SSO. An administrator sets a new member's initial password.
- **Platform administrators** are granted only from the command line (`usi-migrate platform-admin`), not through the API.
- **Signing-key rotation** invalidates outstanding access tokens, which live at most 15 minutes; clients recover with one refresh. The verifier accepts one key at a time, although tokens already carry `kid`.
- **Audit retention** is not defined. History is append-only and grows without bound. Platform-level events, which have no tenant, are stored but not exposed through the API.
- **Rate limits** key on the connection's peer address. Behind a proxy that does not preserve client addresses, the per-address rules apply to all clients together ([deployment](docs/deployment.md#rate-limits-behind-a-proxy)). Fixed windows allow up to twice a limit across a window boundary.
- **No CORS.** Browser clients must be served from the API's origin, as `/docs` is. The Swagger UI page loads pinned assets from jsDelivr, so viewing it needs network access; `/openapi.yaml` does not.
- **Observability is structured logs only.** The metrics and tracing described in [observability](docs/observability.md) are not implemented.
- **Large-database migrations.** Migration 0008 builds indexes inside its transaction and blocks writes to four tables while it runs. On a large existing database, run it in a maintenance window.
- **Decision status.** ADRs 0001 to 0008 are still *Proposed*.

## Development

Development is documentation-first and was delivered in eight phases, one pull request each. Start with [the documentation index](docs/README.md), [`AGENTS.md`](AGENTS.md) and [`CONTRIBUTING.md`](CONTRIBUTING.md).
