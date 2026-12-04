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

API instances are stateless and horizontally scalable. Allocate database connection pools from a shared database budget:

`replica_count * max_open_connections + operational_reserve <= database_limit`.

Set request, query and shutdown timeouts. Use readiness gates and graceful shutdown so in-flight requests complete. Permission-cache unavailability must degrade to authoritative database checks.

## Observability

Emit structured logs with timestamp, level, service, environment, request ID, route, status, latency and safe principal identifiers. Publish request rate, error rate, latency, database-pool saturation, authentication failures and cache health. Alert on sustained 5xx errors, database exhaustion, migration failure and abnormal authentication failures.

## Release and rollback

CI builds one immutable image and records its source commit. Before production, run unit, integration, migration, OpenAPI, lint, static-analysis, dependency and secret checks. Roll back the application image when schema compatibility permits; otherwise use the documented forward-repair migration. Record known limitations and post-deployment verification.
