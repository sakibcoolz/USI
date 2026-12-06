# Permission catalog

Permissions use lower-case `resource:action` keys. They are seeded as global definitions and granted through tenant-owned roles. Route registration declares the required key.

## Initial catalog

| Resource | Permissions |
|---|---|
| Tenant | `tenant:read`, `tenant:update` |
| User membership | `user:create`, `user:read`, `user:list`, `user:update`, `user:delete` |
| Role | `role:create`, `role:read`, `role:list`, `role:update`, `role:delete` |
| Role grants | `role_permission:read`, `role_permission:grant`, `role_permission:revoke` |
| Member roles | `user_role:read`, `user_role:assign`, `user_role:revoke` |
| Audit | `audit:read`, `audit:list` |

Authentication endpoints do not use tenant RBAC before identity is established, but enforce their own rate, status and session rules. Platform-level tenant creation and lifecycle administration are separate from tenant permissions; see [ADR 0003](adr/0003-platform-admins-and-member-onboarding.md). Migration 0005 removed `tenant:suspend`, because suspension is platform administration. The catalog has 20 keys.

Adding or renaming a key requires seed, OpenAPI, route mapping, tests, migration or compatibility analysis, and documentation updates. Permission checks deny by default.

## Operation classes

Every route declares exactly one access class when it is registered (`httpx.Route.Access`) and in OpenAPI (`x-usi-access`). `TestRoutesMatchOpenAPI` fails when the two disagree. Tenant member routes also declare one permission (`httpx.Route.Permission` and `x-usi-permission`). The router refuses every non-public route with `401` when no authenticator is configured, so nothing is reachable by accident.

| Class | Who may call | Tenant context | Operations |
|---|---|---|---|
| `public` | Anyone | None | `GET /health/live`, `GET /health/ready`, login, token refresh |
| `platform_admin` | A user listed in `platform_admins`, granted only with `usi-migrate platform-admin grant` | None; acts across tenants | Create, read, list and rename any tenant; suspend and reactivate a tenant |
| `tenant_member` | An authenticated user with an active membership in the token's tenant and the declared permission | From the verified access token only | Read and update the caller's own tenant profile; every user, membership, role, grant, member-role and audit operation in the catalog above |
| `tenant_session` | An authenticated user with an active membership in the token's tenant; no catalog permission | From the verified access token only | Logout (`POST /api/v1/auth/logout`) |

Rules that follow from the classes:

- A `tenant_member` route never accepts a tenant identifier from the path, query, headers or body. The tenant is the token's tenant.
- A `platform_admin` route never relies on tenant RBAC grants. A tenant administrator cannot become a platform administrator through role assignment.
- Login is `public`, but it names the tenant to sign in to. It still checks membership, membership status and tenant status before issuing credentials.
- Logout needs a valid access token but no catalog permission, so it has its own class, `tenant_session`. Every authenticated member may end their own session.
- Access tokens have a type (ADR 0004). Platform tokens are refused with `403` on `tenant_member` and `tenant_session` routes, and tenant tokens are refused with `403` on `platform_admin` routes.
- A tenant principal's permissions are resolved on every request from the member's live roles (ADR 0005). Tokens carry none. Each replica caches the resolved set by tenant, membership and the tenant's `authz_version`. Every request reads the current version in its session check, so a change made through any replica applies on every replica's next request (ADR 0007).

Platform administration is resolved by [ADR 0003](adr/0003-platform-admins-and-member-onboarding.md). Platform principals carry no tenant, so they are refused (`403`) on every `tenant_member` route. Tenant principals are refused (`403`) on every `platform_admin` route, whatever permissions they hold. Phase 4 issues platform tokens to listed users.

## Roles and grants

Policy: [ADR 0005](adr/0005-roles-and-effective-permissions.md).

- **Effective permissions** are the distinct keys granted by the member's live roles in the token's tenant. Changes apply on the next request, on every replica.
- **Audit.** Every role, grant and assignment change writes an audit entry in its transaction (`docs/events.md`). `audit:list` and `audit:read` let a member read their tenant's history.
- **System role.** Every tenant has one built-in `Administrator` role (`is_system`). It grants every catalog key and cannot be renamed, deleted, granted to or revoked from (`409`). Creating a tenant assigns it to the first administrator.
- **No escalation.** Granting or revoking a key requires holding it. Assigning, unassigning or deleting a role requires holding every permission the role grants. Otherwise the response is `403`.
- **Last administrator.** Unassigning the system role, deactivating or removing a member returns `409` when it would leave the tenant with no active holder of the system role.
- **Catalog changes.** A migration that adds a key must grant it to every system role.

Enforcement ([ADR 0006](adr/0006-router-authorization-and-isolation-testing.md)):

- The router authenticates the caller, then enforces the route's access class and permission before the handler reads the request. A denied caller gets `403 permission_denied` whatever the body or identifiers.
- Each service method repeats the check as defense in depth.
- `TestEveryProtectedRouteIsDeniedByDefault` runs the real route table and fails if any protected route reaches its handler without the right principal.
