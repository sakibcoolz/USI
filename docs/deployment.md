# Deployment and operations

## Local development

Docker Compose provides the API and PostgreSQL. A clean checkout must support documented commands to start dependencies, apply migrations, load development seeds, run the API and execute unit and integration tests. Provide `.env.example` containing names and safe examples, never real secrets.

Compose starts PostgreSQL, then runs the one-shot `migrate` service (`usi-migrate up`). The API starts only after that service exits successfully. `make seed` loads development fixtures, and `docker compose down -v` resets the local database.

In deployed environments, run `usi-migrate up` once per release, before rolling out API replicas. The image contains both `/usi-api` (the entrypoint) and `/usi-migrate`. Replicas stay unready until the schema matches their build.

## Configuration

Configuration is environment based and validated at startup. Required settings include server address, database URL, database pool limits, JWT issuer and audience, signing-key source, access-token lifetime, refresh-token lifetime, log level and shutdown timeout. Fail startup when required configuration is missing or unsafe.

## Container requirements

Use a multi-stage build and a minimal non-root runtime image. Pin Go and base-image versions. Include health endpoints:

- `/health/live`: process is alive; no external dependency check.
- `/health/ready`: database connectivity and required migration state are ready.

Do not expose debugging endpoints publicly.

## Database changes

Run migrations as a separate deployment step or one controlled job, not concurrently in every API replica. Back up before destructive changes. Use expand-and-contract migrations for zero-downtime compatibility. Seeds are for local or explicitly approved non-production environments only.

## Scaling

API instances are stateless and horizontally scalable. The only per-replica state is the permission cache. It is keyed by `authz_version`, which every request reads from PostgreSQL, so replicas never disagree about permissions (ADR 0007).

### Connection budget

Every connection to PostgreSQL comes from one shared budget:

`replicas × DB_MAX_OPEN_CONNS + migration job + operator reserve ≤ max_connections − superuser_reserved_connections`

| Item | Connections |
|---|---|
| Each API replica | `DB_MAX_OPEN_CONNS`, default 10 |
| `usi-migrate`, during a release only | 1 to 2 |
| Operators, monitoring, backups | Keep at least 5 |
| PostgreSQL superuser reserve | `superuser_reserved_connections`, default 3 |

With PostgreSQL's default `max_connections = 100`, the defaults allow up to 8 replicas: `8 × 10 + 2 + 5 = 87 ≤ 97`. To run more replicas, lower `DB_MAX_OPEN_CONNS`, raise `max_connections`, or add a pooler such as PgBouncer in transaction mode. The service holds no session state on connections, so transaction pooling is safe.

Size each replica's pool from its peak concurrency. A request holds one connection per statement, and one for the whole of a write transaction. Typical requests use the connection for well under a millisecond (`docs/performance.md`). Ten connections therefore serve thousands of requests per second; past that, bcrypt CPU limits login throughput first. Keep `DB_MAX_IDLE_CONNS` at about half the ceiling, so bursts do not open new connections.

When the pool is exhausted, requests wait for a connection, bounded by the request timeout. Watch pool saturation (`docs/observability.md`) before raising limits.

### Rate limits behind a proxy

Credential rate limits key on the connection's peer address and never trust `X-Forwarded-For` (ADR 0007). Behind a load balancer that terminates connections, every client shares the balancer's address. The per-address rules then limit everyone together, while the per-account rule still works per account. Do one of these:

- forward client addresses at the connection level, for example with the PROXY protocol or a network load balancer that preserves source addresses;
- raise `RATE_LIMIT_LOGIN_IP` and `RATE_LIMIT_REFRESH_IP` to deployment-wide values, or disable them and enforce per-address limits at the edge.

### Migration 0008

Migration 0008 builds six indexes on existing tables inside its transaction, and blocks writes to `audit_logs`, `tenant_users`, `roles` and `users` while it runs. On a large database, run it in a maintenance window.

Set request, query and shutdown timeouts. Use readiness gates and graceful shutdown so in-flight requests complete. Without the permission cache (`AUTHZ_CACHE_SIZE=0`), every request reads permissions from PostgreSQL.

## Observability

Emit structured logs with timestamp, level, service, environment, request ID, route, status, latency and safe principal identifiers. Publish request rate, error rate, latency, database-pool saturation, authentication failures and cache health. Alert on sustained 5xx errors, database exhaustion, migration failure and abnormal authentication failures.

## Release and rollback

CI builds one immutable image and records its source commit. Before production, run unit, integration, migration, OpenAPI, lint, static-analysis, dependency and secret checks. Roll back the application image when schema compatibility permits; otherwise use the documented forward-repair migration. Record known limitations and post-deployment verification.
