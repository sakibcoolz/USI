# Database design

## Strategy

Use one PostgreSQL database and one shared normalized schema. Global user identity is separated from tenant membership so one person can belong to multiple organizations without duplicating credentials.

## Core relations

| Table | Purpose | Tenant ownership |
|---|---|---|
| `tenants` | Organization identity, unique code and status | Root entity |
| `users` | Global login identity and password hash | Global |
| `tenant_users` | User membership and tenant-specific state | Tenant |
| `roles` | Tenant-defined roles | Tenant |
| `permissions` | Global `resource:action` catalog | Global |
| `user_roles` | Roles assigned to a tenant membership | Tenant |
| `role_permissions` | Permissions granted to a tenant role | Tenant |
| `sessions` | Tenant-bound refresh session and revocation state | Tenant |
| `audit_logs` | Immutable security and mutation history | Tenant where applicable |

Use UUID primary keys unless a measured reason supports another strategy. Store timestamps as `timestamptz` in UTC. Use constrained enums or check constraints for statuses. Soft deletion uses `deleted_at` and does not erase audit history.

## Integrity requirements

- Tenant code and normalized user email are unique.
- A user has at most one active membership per tenant.
- Role names are unique within a tenant.
- Permission keys are globally unique.
- User-role and role-permission grants are unique.
- Composite foreign keys ensure memberships, roles and grants share the same tenant.
- Session tenant and user must correspond to an active membership.
- Audit rows are append-only for normal application roles.

## Indexing

Create composite indexes for common access paths, including:

- `tenant_users (tenant_id, deleted_at, created_at, id)`
- `tenant_users (tenant_id, user_id)`
- `roles (tenant_id, name)`
- `user_roles (tenant_id, tenant_user_id)`
- `role_permissions (tenant_id, role_id)`
- `sessions (tenant_id, user_id, revoked_at)`
- `audit_logs (tenant_id, created_at desc, id desc)`

Confirm index order using real query plans and representative data. Avoid redundant indexes.

## Migrations and seeds

Migrations are ordered, immutable after release and executed by a dedicated command. Each migration documents its rollback or forward-repair approach. Development seeds are repeatable and include two tenants, a shared user, tenant-specific roles and non-overlapping permissions. Seeds must never contain production secrets.

## Query rules

All tenant-owned repository methods accept tenant ID. Use explicit columns, parameterized SQL, deterministic ordering and bounded results. Mutations verify affected-row counts. Cross-tenant tests must prove that database constraints reject invalid assignments.
