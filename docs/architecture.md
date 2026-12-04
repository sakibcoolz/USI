# Architecture

## System context

USI is a stateless REST API for managing multiple organizations, users, memberships, roles, permissions, sessions and audit history. It runs as one Go service backed by one PostgreSQL database using a shared schema. Multiple API replicas may serve the same clients.

## Layered design

```text
HTTP request
  -> middleware (request ID, recovery, authentication, authorization)
  -> handler (transport validation and response mapping)
  -> service (business rules and transaction boundary)
  -> repository (tenant-scoped parameterized SQL)
  -> PostgreSQL
```

Domain modules are organized around tenants, users, memberships, authentication, roles, permissions and audit. Shared infrastructure provides configuration, database access, logging, errors and observability.

## Suggested repository layout

```text
cmd/api/                  application entry point and dependency wiring
internal/config/          validated environment configuration
internal/apperr/          transport-independent error classes
internal/validate/        field validation collector
internal/pagination/      bounded keyset pagination and cursors
internal/platform/        database, HTTP (envelope, middleware, routes) and health adapters
internal/tenant/          tenant domain, service and repository
internal/user/            identity and membership behavior
internal/auth/            password, JWT and refresh-session behavior
internal/rbac/            roles, permissions and effective grants
internal/audit/           audit event model and persistence
migrations/               ordered PostgreSQL migrations
seeds/                    repeatable development fixtures
api/openapi.yaml          executable HTTP contract
tests/integration/        PostgreSQL and HTTP integration tests
docs/                     authoritative engineering documentation
```

## Request lifecycle

The server assigns a request ID, validates the route and input, verifies the JWT and active session, loads the tenant and membership state, checks the declared permission, then calls the service. Repositories receive tenant context explicitly. Responses use the standard envelope and never expose internal errors.

## Transactions

Services define transaction boundaries. Creating an identity and membership, rotating a refresh token, changing role grants, and writing a successful mutation audit event are atomic operations. Repositories accept a database executor so the same code works with a pool or transaction.

## Tenant isolation

Tenant identity is derived exclusively from the verified token. Tenant-owned tables contain `tenant_id`; composite keys and foreign keys ensure linked records belong to the same tenant. Repository methods require `tenant_id` and cross-tenant access is indistinguishable from a missing resource.

## Scalability and availability

API replicas are stateless. PostgreSQL is authoritative. Connection-pool limits are budgeted across replicas. High-volume tenant queries use composite indexes beginning with `tenant_id`. Permission results may be cached by tenant, membership and authorization version; cache failure falls back to PostgreSQL and never grants access.

## Key trade-offs

A shared schema simplifies operations and cross-tenant platform administration but requires strict query discipline and isolation tests. Short-lived access tokens reduce database reads but cannot be instantly withdrawn without session-state checks. Cached authorization improves latency but requires versioned invalidation across replicas.
