# USI documentation index

USI is a documentation-first multi-tenant user-management API in Go and PostgreSQL. These documents are authoritative for contributors and coding agents.

## Start here

1. [Agent instructions](../AGENTS.md)
2. [Engineering rules](rules.md)
3. [Architecture](architecture.md)
4. [Security](security.md)
5. [Database design](database.md)
6. [API standards](api.md)
7. [Go coding standards](coding-standards.md)
8. The active implementation phase
9. [Testing strategy](testing.md)
10. [Review checklist](review-checklist.md)

## Engineering references

- [Design summary](design.md)
- [API walkthrough: login to a protected request](walkthrough.md)
- [Entity-relationship diagram](er-diagram.md)
- [Permission catalog](permissions.md)
- [Error catalog](error-catalog.md)
- [Events and audit taxonomy](events.md)
- [Performance: workload and measured query plans](performance.md)
- [Configuration reference](configuration.md)
- [Deployment and operations](deployment.md)
- [Observability](observability.md)
- [OpenAPI authoring guidelines](openapi-guidelines.md)
- [Graphify workflow](graphify.md)
- [AI agent development workflow](agent-workflow.md)
- [Git workflow](git-workflow.md)
- [Architecture decisions](decisions.md)
- [ADR template](adr/0000-template.md)
- [ADR 0001: Phase 1 service foundation](adr/0001-phase-1-service-foundation.md)
- [ADR 0002: Schema migrations and session storage](adr/0002-schema-migrations-and-session-storage.md)
- [ADR 0003: Platform administrators and member onboarding](adr/0003-platform-admins-and-member-onboarding.md)
- [ADR 0004: Access tokens, sessions and platform login](adr/0004-access-tokens-and-sessions.md)
- [ADR 0005: Roles, effective permissions and the first administrator](adr/0005-roles-and-effective-permissions.md)
- [ADR 0006: Router authorization and tenant-isolation verification](adr/0006-router-authorization-and-isolation-testing.md)
- [ADR 0007: Transactional audit trail, versioned permission cache and shared rate limits](adr/0007-audit-trail-permission-cache-and-rate-limits.md)
- [ADR 0008: Published API reference](adr/0008-published-api-reference.md)
- [Glossary](glossary.md)
- [Contributing guide](../CONTRIBUTING.md)

## Implementation phases

Deliver each phase in a separate pull request with its tests and acceptance evidence. Run integration tests against PostgreSQL wherever database behavior matters.

1. [Architecture and project setup](phase-01-architecture.md)
2. [Database design, migrations and seeds](phase-02-database.md)
3. [Tenants, users and memberships](phase-03-tenants-users.md)
4. [Authentication and tenant-scoped sessions](phase-04-authentication.md)
5. [Roles, permissions and assignments](phase-05-rbac.md)
6. [Authorization middleware and tenant isolation](phase-06-authorization-isolation.md)
7. [Audit logging, testing and scale](phase-07-audit-scale.md)
8. [API documentation and final submission](phase-08-delivery.md)

## Contract and navigation policy

Swagger/OpenAPI defines the HTTP contract. A running service publishes it at `/openapi.yaml` and renders it with Swagger UI at `/docs`. Add or change request schemas, responses, authentication and required permissions before implementing an endpoint; validate the specification and implementation in the same pull request.

Graphify is the code-navigation reference. Generate the initial index during Phase 1 after Go source exists. Consult it before changes, confirm findings in source and refresh it after structural changes. Graphify never overrides source code, tests or these documents.

## Conflict order

When guidance conflicts, stop implementation and resolve it. The order of authority is: explicit accepted ADR, `rules.md`, security and architecture documents, API and database standards, active phase, then supporting guides. Update affected documents together when a decision changes.
