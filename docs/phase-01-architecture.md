# Phase 1 — Architecture and project setup

Establish one stateless Go HTTP service backed by one PostgreSQL database and shared schema. Multiple API replicas must be able to serve the same client.

## Implementation

- Organize tenants, users, authentication, roles, permissions and audit into domain packages. Handlers decode HTTP requests, services enforce policy and transaction boundaries, and repositories run parameterized SQL. Put configuration and dependency wiring in the API entry point.
- Define a consistent JSON error envelope, request IDs, validation rules and bounded pagination. Document which operations are platform administration and which require tenant membership.
- Add local Docker Compose, environment examples and a readiness check that exercises the database connection.

## Acceptance criteria

Start from a fresh checkout using the documented command. Verify readiness with PostgreSQL available and unavailable. Run Go unit tests and demonstrate that secrets are supplied through configuration.
