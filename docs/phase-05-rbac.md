# Phase 5 — Roles, permissions and assignments

Allow each organization to define roles and assign multiple roles to each member.

## Implementation

- Implement tenant-scoped role management, role-permission mapping, and member-role assignment and removal. Seed a documented catalog of resource:action keys such as user:create and role:update.
- Resolve effective permissions as the union of grants from the member’s active roles in the current tenant. Enforce unique assignments and define how the initial tenant administrator receives access.
- Apply changes transactionally and update a tenant authorization version in the same transaction for cache invalidation.

## Acceptance criteria

Give the shared user two roles in tenant A and one in tenant B. Assert exact effective permissions before and after revoking one role, including a permission granted by both roles in A.
