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
