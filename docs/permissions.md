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

Every route declares exactly one access class when it is registered (`httpx.Route.Access`) and in OpenAPI (`x-usi-access`). `TestRoutesMatchOpenAPI` fails when the two disagree. Tenant member routes also declare one permission (`httpx.Route.Permission` and `x-usi-permission`). Until the authentication and authorization middleware exists (Phases 4 to 6), the router refuses every non-public route with `401`, so nothing is reachable by accident.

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
- Until Phase 5 resolves effective permissions, verified tenant principals carry none, so `tenant_member` routes answer `403` to real tokens.

Platform administration is resolved by [ADR 0003](adr/0003-platform-admins-and-member-onboarding.md). Platform principals carry no tenant, so they are refused (`403`) on every `tenant_member` route. Tenant principals are refused (`403`) on every `platform_admin` route, whatever permissions they hold. Phase 4 issues platform tokens to listed users.

Enforcement in Phase 3: the router authenticates and places the principal in the request context. Each service method then checks the access class and the route's permission before it touches the database. Phase 6 adds router-level permission middleware and keeps the service checks as defense in depth.
