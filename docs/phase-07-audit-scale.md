# Phase 7 — Audit logging, testing and scale

Make privileged activity traceable and keep tenant-scoped operations efficient as data grows.

## Implementation

- Record login events and user, role, assignment and permission changes with actor, action, target, tenant context and timestamp. Commit successful mutation events in the same transaction as the change. Exclude credentials and token values.
- Configure connection pool limits per replica against the database connection budget. Bound page sizes and inspect query plans with representative tenant sizes.
- Cache permission decisions by tenant, membership and current authorization version. Verify invalidation across replicas and fall back to authoritative database checks when the cache is unavailable.

## Acceptance criteria

Run unit and PostgreSQL integration suites. Verify rolled-back mutations leave no success audit event, revoked permissions stop working on a second replica, and tenant indexes support the measured list queries. Record workload and measured results.
