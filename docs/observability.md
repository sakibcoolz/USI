# Observability

## Structured logs

Logs include timestamp, severity, service, environment, request ID, route template, method, status, latency and safe identifiers for tenant, user and session when available. Log internal errors at a single boundary. Never log passwords, password hashes, tokens, authorization headers, signing keys or full request bodies.

## Metrics

Track request count, latency and errors by route template and status class; database query latency and pool saturation; login success and failure; token refresh and reuse detection; authorization denials; audit-write failures; cache hit rate and fallback; and readiness state. Avoid high-cardinality raw IDs in metric labels.

## Tracing

Propagate request and trace context through handlers, services and repositories. Record database spans without SQL parameters containing sensitive data. Sampling must retain security and error investigations while controlling volume.

## Alerts

Alert on sustained 5xx rate, latency regression, exhausted database pools, migration failure, readiness failure, unusual login or refresh failures, token reuse, audit persistence failure and cache-invalidation problems.

## Operational correlation

The response request ID must match logs and audit metadata. Dashboards and runbooks should let an operator move from an API error to its trace, safe log record and relevant audit event without exposing secrets.
