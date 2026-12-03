# USI implementation phases

Build a multi-tenant user management API in Go and PostgreSQL. These documents describe planned work. Deliver each implementation phase in a separate pull request, with its tests and evidence for the acceptance criteria. Run integration tests against PostgreSQL wherever database behavior matters.

1. [Architecture and project setup](phase-01-architecture.md)
2. [Database design, migrations and seeds](phase-02-database.md)
3. [Tenants, users and memberships](phase-03-tenants-users.md)
4. [Authentication and tenant-scoped sessions](phase-04-authentication.md)
5. [Roles, permissions and assignments](phase-05-rbac.md)
6. [Authorization middleware and tenant isolation](phase-06-authorization-isolation.md)
7. [Audit logging, testing and scale](phase-07-audit-scale.md)
8. [API documentation and final submission](phase-08-delivery.md)

## Coding references for every phase

- **Swagger/OpenAPI** defines the HTTP contract. When adding or changing an endpoint, specify the request, responses, authentication and required permissions before implementing the handler. Update the specification and verify the handler against it in the same pull request.
- **Graphify** is the code navigation reference for contributors and coding agents. Generate the initial index during Phase 1 once Go source exists. Before each code change, consult the current index to locate affected handlers, services, repositories, callers and tests. Confirm details in the source and refresh the index after structural changes.
