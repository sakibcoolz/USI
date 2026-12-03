# Phase 2 — Database design, migrations and seeds

Model globally unique login identities separately from their organization memberships.

## Implementation

- Create tenants with unique codes and constrained active/suspended status. Model users, tenant_users, roles, permissions, user_roles, role_permissions, sessions or refresh_tokens, and audit_logs. Use a unique normalized email for login and a unique resource:action permission key.
- Give tenant-owned relations a tenant_id. Use composite foreign keys so a user-role assignment must refer to a membership and a role in the same tenant. Index membership lookups, scoped lists and chronological audit queries.
- Deliver versioned migrations, repeatable development seeds for two tenants with one shared user, and an ER diagram showing keys, cardinalities and ownership.

## Acceptance criteria

Apply migrations to a clean PostgreSQL instance. Run seeds twice. Prove duplicate tenant codes, duplicate grants and cross-tenant role assignments fail at the database boundary.
