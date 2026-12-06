# Testing strategy

## Test layers

### Unit tests

Test services, validators, token parsing, permission resolution, error mapping and pagination without external dependencies. Use table-driven tests and deterministic clocks, IDs and randomness through injected interfaces.

### Repository integration tests

Run against a real supported PostgreSQL version. Apply migrations from zero, load isolated fixtures and test constraints, transactions, soft deletion, filtering, pagination and query scoping. Do not replace database behavior with an in-memory database.

### HTTP integration tests

Exercise routing, middleware, JSON contracts, authentication and authorization through the running handler stack. Verify OpenAPI examples and response schemas where practical.

## Mandatory tenant-isolation matrix

Using tenant A and tenant B fixtures, test every tenant-owned operation:

- read by identifier;
- list and filter;
- create and duplicate handling;
- update;
- soft delete;
- role and permission assignment;
- refresh and session behavior.

For a valid tenant-A token and tenant-B identifier, expect `404`, no leaked metadata and no side effect. Also test forged tenant values in path, query, body and headers.

The matrix is implemented in `tests/integration/isolation_test.go` ([ADR 0006](adr/0006-router-authorization-and-isolation-testing.md)):

- It iterates the registered route table, so a new route is covered automatically. If the new route takes a body, add a valid one to `validBody`.
- It compares a digest of every table before and after each refused request.
- It checks each error body exactly.

`tests/static/tenant_scope_test.go` fails when repository SQL touches a tenant-owned table without `tenant_id`, or when it cannot resolve the SQL text statically.

## Authentication and RBAC cases

Cover correct and incorrect passwords, generic login failure, expired tokens, wrong issuer or audience, invalid signatures, suspended tenants, inactive memberships, revoked sessions, concurrent refresh, refresh reuse, overlapping role grants, grant revocation and cache invalidation across replicas.

## Migration and performance tests

Apply all migrations to an empty database and verify repeatable seeds. Test database constraints directly. Use representative tenant sizes to inspect query plans for member lists, role resolution and audit history. Record the dataset, query and measured result; avoid brittle wall-clock assertions in normal CI.

## Quality gates

Pull requests must pass formatting, linting, unit tests, PostgreSQL integration tests, race detection where applicable, OpenAPI validation, static security analysis, dependency checks and secret scanning. New behavior requires tests; bug fixes require a regression test.

## Test data

Factories must make tenant ownership explicit. Never use production data or real secrets. Tests run independently, clean up after themselves and remain deterministic under parallel execution.
