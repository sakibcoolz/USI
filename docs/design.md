# USI design summary

## Problem and approach

USI provides organization-aware user administration in Go and PostgreSQL. A global user identity may join multiple tenants, while roles, permissions, sessions and managed resources remain tenant scoped. The API is a stateless service structured as handler, service and repository layers.

## Isolation

The access token selects exactly one tenant. Middleware verifies the token, session, tenant and membership, then places trusted identity in request context. Request-supplied tenant selectors are ignored or rejected. Tenant-owned tables include `tenant_id`; every repository operation scopes by it. Composite constraints prevent cross-tenant assignments. Authorized access to another tenant's identifier returns `404`, matching an unknown identifier.

## RBAC

Permissions use stable `resource:action` keys. Tenants define roles and map permissions to them. A membership may have multiple roles; its effective permissions are the union of active role grants. Protected routes declare one required permission and deny by default. Authorization changes increment a tenant version used to invalidate cached decisions across replicas.

## Token and session design

Login verifies email, password, requested tenant membership and tenant status. The server issues a short-lived JWT bound to subject, tenant and session, plus a high-entropy refresh token. Only the refresh digest is stored. Refresh rotates the credential atomically; reuse triggers revocation. Logout revokes the session. Access-token lifetime limits exposure while server-side state permits status and revocation checks.

## Scaling

Stateless API replicas share PostgreSQL. Composite tenant-first indexes support high-volume access. Connection pools are budgeted across replicas. Permission decisions may be cached by tenant, membership and authorization version, but PostgreSQL remains authoritative and cache failure never grants access. Audit and mutation records commit atomically.

## Trade-offs and next steps

A shared schema is operationally simple and efficient but makes disciplined scoping and isolation tests mandatory. Stateful session checks improve revocation at the cost of a database or cache lookup. Initial synchronous audit persistence favors correctness; a transactional outbox can later support external events. Future work may include MFA, SSO, key rotation automation, partitioned audit retention, policy analytics and per-tenant rate limits.
