# USI - Multi-Tenant User Management System

USI is a Go and PostgreSQL REST API for organizations, global user identities, tenant memberships, tenant-specific RBAC, tenant-scoped authentication, audit logs and strict cross-tenant isolation.

Development is documentation-first and proceeds through eight pull-request phases. Start with [the documentation index](docs/README.md) and [agent instructions](AGENTS.md).

## Planned capabilities

- Tenant creation, suspension and reactivation
- Users belonging to multiple tenants
- Tenant-specific roles and `resource:action` permissions
- Password login with tenant-bound access and refresh credentials
- Default-deny authorization with correct 401, 403 and 404 behavior
- Shared-schema PostgreSQL isolation using `tenant_id`
- Audit logging, pagination, filtering and scale safeguards
- OpenAPI documentation, migrations, seeds, Docker Compose and tests

## Development status

Architecture and implementation documentation are being established. Application code begins in Phase 1. Commands for build, local startup, migrations and tests will be added as their implementation is introduced; do not invent commands that do not yet exist.

## Delivery phases

See [docs/README.md](docs/README.md). Each implementation phase is delivered in a separate pull request with tests and evidence for its acceptance criteria.
