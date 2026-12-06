# ADR 0005: Roles, effective permissions and the first administrator

- Status: Accepted (2026-12-06)
- Date: 2026-12-04
- Deciders: USI maintainers
- Supersedes:
- Superseded by:
- Amended by: [ADR 0006](0006-router-authorization-and-isolation-testing.md) (the router enforces route permissions); [ADR 0007](0007-audit-trail-permission-cache-and-rate-limits.md) (effective permissions are cached per replica, keyed by `authz_version`)

## Context

Phase 5 lets each organization define roles, grant catalog permissions to them and assign several roles to each member. `docs/phase-05-rbac.md` asks for three things:

- effective permissions are the union of the member's live roles in the current tenant;
- assignments are unique;
- grant and assignment changes bump `tenants.authz_version` in the same transaction.

It also leaves open how a new tenant's first administrator gets access.

Four questions had to be answered:

1. How does a new tenant get its first administrator, and how do existing tenants get one?
2. Can a member with `role_permission:grant` or `user_role:assign` give out permissions they do not hold?
3. What stops a tenant from losing its last administrator?
4. When do permission changes reach access tokens already issued?

## Decision

**System role.**

- Every tenant has exactly one system role, named `Administrator`. It has `roles.is_system = true` and grants every catalog permission through ordinary `role_permissions` rows.
- Migration 0007 adds the following:
  - the `is_system` column;
  - the check `roles_system_not_deleted`;
  - the partial unique index `roles_one_system_per_tenant (tenant_id) WHERE is_system`.
- It also backfills a system role with every grant for each existing tenant.
- The system role is read-only through the API. Renaming it, deleting it, granting to it and revoking from it all return `409 conflict`. It can be read, listed, assigned and unassigned like any other role.
- A migration that adds a catalog key must grant it to every system role. `TestSystemRolesHoldEveryPermission` enforces this.

**Tenant bootstrap.**

- `POST /api/v1/platform/tenants` now requires `admin: {email, password}`.
- One transaction does all of the following:
  1. creates the tenant;
  2. creates its system role with every grant;
  3. finds or creates the identity;
  4. adds an active membership;
  5. assigns the system role to it.
- The password is hashed before the transaction starts.
- An existing identity keeps its password, as in member onboarding (ADR 0003). The password is still validated, so the request shape does not reveal whether the email exists.
- Existing tenants are backfilled with a system role but no holder. An operator assigns it through the database if such a tenant needs an administrator. No tenant created through the API lacks one.

**No escalation.** A caller may change only what they could already do:

| Operation | Route permission | Also requires |
|---|---|---|
| Grant `key` to a role | `role_permission:grant` | The caller holds `key` |
| Revoke `key` from a role | `role_permission:revoke` | The caller holds `key` |
| Assign a role | `user_role:assign` | The caller holds every permission the role grants |
| Unassign a role | `user_role:revoke` | The caller holds every permission the role grants |
| Delete a role | `role:delete` | The caller holds every permission the role grants |

A failed check returns `403 permission_denied`. Renaming a role changes no grants and needs only `role:update`. Only a holder of every permission can therefore assign the system role.

**Last administrator.**

- A tenant keeps at least one active holder of its system role.
- The guard applies to:
  - unassigning the system role;
  - deactivating a member (`PATCH status=inactive`);
  - removing a member.
- The guard locks the tenant's system-role row (`SELECT … FOR UPDATE`) and then counts the other holders whose membership is live and active. When there are none, it returns `409 conflict`.
- The lock serializes every change that could remove an administrator in one tenant. Two administrators removing each other concurrently therefore end with exactly one success. `TestLastAdminGuardSerializes` proves the lock and `TestConcurrentLastAdministratorRemovals` races the services.
- A member who does not hold the role gets `404` on unassign. A missing assignment is not the last administrator.

**Effective permissions.**

- A member's effective permissions are the distinct catalog keys granted by the member's assigned roles that are not soft-deleted.
- Each authenticated tenant request now runs two queries: ADR 0004's session check, then one aggregate over `user_roles`, `roles`, `role_permissions` and `permissions`, scoped by tenant and membership. The result becomes the principal's permission set.
- Grant, revocation, assignment and role deletion therefore apply on the caller's next request, without waiting for token expiry.
- Tokens carry no permissions.

**Authorization version.** Every successful grant, revoke, assign, unassign or role deletion increments `tenants.authz_version` in its transaction. Failed and refused changes do not. Through the tenant trigger, `updated_at` also changes. Phase 7 may key a permission cache on `(tenant_id, authz_version)`.

**New routes** (all `tenant_member`):

| Route | Permission |
|---|---|
| `GET /api/v1/permissions` | `role_permission:read` |
| `POST`, `GET /api/v1/roles` | `role:create`, `role:list` |
| `GET`, `PATCH`, `DELETE /api/v1/roles/{role_id}` | `role:read`, `role:update`, `role:delete` |
| `GET`, `POST /api/v1/roles/{role_id}/permissions` | `role_permission:read`, `role_permission:grant` |
| `DELETE /api/v1/roles/{role_id}/permissions/{permission_key}` | `role_permission:revoke` |
| `GET`, `POST /api/v1/users/{member_id}/roles` | `user_role:read`, `user_role:assign` |
| `DELETE /api/v1/users/{member_id}/roles/{role_id}` | `user_role:revoke` |
| `GET /api/v1/users/{member_id}/permissions` | `user_role:read` |

Granting a key that is well formed but not in the catalog is `422` with reason `invalid_value`, because the body is wrong. Revoking such a key is `404`, because the sub-resource does not exist. Duplicate role names (case-insensitive), grants and assignments are `409`. Cross-tenant role and member IDs are `404` with no side effect.

## Consequences

- **Real tokens work on tenant routes.** Phase 6 still adds router-level permission middleware and the full HTTP isolation matrix. Services keep their own checks.
- **Request cost:** each tenant request costs one more indexed aggregate. Phase 7 may cache it, keyed on `authz_version` and the membership.
- **Creating a tenant changed shape:** clients of `POST /api/v1/platform/tenants` must now send `admin`. The API is pre-release, so no compatibility path is kept.
- **Backfilled tenants** have an administrator role with no holder until an operator assigns one.
- **No escalation limits delegation:** a delegated role manager cannot hand out permissions they lack, including the system role. That is intended.
- **Last-admin serialization:** concurrent removals in one tenant serialize on one row. Contention is expected to be negligible.

## Alternatives considered

- **Platform administrators assign the first tenant role.** Rejected. Platform principals carry no tenant (ADR 0003), so a new tenant would be unusable until a separate step ran.
- **An implicit administrator flag on memberships.** Rejected. It would be a second authorization path beside roles, and every check would need to consult both.
- **Allowing escalation and relying on audit.** Rejected. Any holder of `role_permission:grant` could become a full administrator.
- **Permissions in the token.** Rejected. Revocation would take up to one token lifetime, and ADR 0004 already checks the session per request.
- **Counting administrators without a lock.** Rejected. Under READ COMMITTED two concurrent removals each see the other holder and both succeed.

## Validation

- **Unit tests (`internal/rbac`)** cover:
  - route permissions;
  - malformed and cross-tenant IDs;
  - escalation on grant, revoke, assign, unassign and delete;
  - key validation (`required`, `invalid_format`, `invalid_value`) and revocation of an unknown key;
  - the read-only system role;
  - the last-administrator guard, including an inactive second holder;
  - `authz_version` bumps.
- **Unit tests in other packages:**
  - `internal/tenant` covers bootstrap order, one transaction, an existing identity and admin-field validation;
  - `internal/session` covers permission resolution in `Verify`;
  - `internal/user` covers the guard on deactivation and removal.
- **PostgreSQL integration tests (`tests/integration/rbac_test.go`):**
  - the acceptance scenario: exact effective permissions across two tenants before and after a revocation, including an overlapping grant and an already-issued token losing access;
  - escalation refusals;
  - duplicates and validation;
  - system role immutability;
  - last-administrator refusals;
  - the lock test and the concurrent race;
  - cross-tenant `404`s with no side effect;
  - atomic tenant bootstrap, where a failing final step leaves no tenant, identity or role;
  - an upgrade backfill from migration 0006;
  - the system-role completeness invariant.
