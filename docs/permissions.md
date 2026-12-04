# Permission catalog

Permissions use lower-case `resource:action` keys. They are seeded as global definitions and granted through tenant-owned roles. Route registration declares the required key.

## Initial catalog

| Resource | Permissions |
|---|---|
| Tenant | `tenant:read`, `tenant:update`, `tenant:suspend` |
| User membership | `user:create`, `user:read`, `user:list`, `user:update`, `user:delete` |
| Role | `role:create`, `role:read`, `role:list`, `role:update`, `role:delete` |
| Role grants | `role_permission:read`, `role_permission:grant`, `role_permission:revoke` |
| Member roles | `user_role:read`, `user_role:assign`, `user_role:revoke` |
| Audit | `audit:read`, `audit:list` |

Authentication endpoints do not use tenant RBAC before identity is established, but enforce their own rate, status and session rules. Platform-level tenant creation and lifecycle administration are separate from tenant permissions and must be explicitly designed before implementation.

Adding or renaming a key requires seed, OpenAPI, route mapping, tests, migration or compatibility analysis, and documentation updates. Permission checks deny by default.

## Operation classes

Every route declares exactly one access class when it is registered (`httpx.Route.Access`) and in OpenAPI (`x-usi-access`). `TestRoutesMatchOpenAPI` fails when the two disagree. Tenant member routes also declare one permission (`httpx.Route.Permission` and `x-usi-permission`). Until the authentication and authorization middleware exists (Phases 4 to 6), the router refuses every non-public route with `401`, so nothing is reachable by accident.

| Class | Who may call | Tenant context | Operations |
|---|---|---|---|
| `public` | Anyone | None | `GET /health/live`, `GET /health/ready`, login, token refresh |
| `platform_admin` | A platform administrator, governed separately from tenant RBAC | None; acts across tenants | Create a tenant, list all tenants, suspend a tenant, reactivate a tenant |
| `tenant_member` | An authenticated user with an active membership in the token's tenant and the declared permission | From the verified access token only | Read and update the caller's own tenant profile; every user, membership, role, grant, member-role and audit operation in the catalog above; logout |

Rules that follow from the classes:

- A `tenant_member` route never accepts a tenant identifier from the path, query, headers or body. The tenant is the token's tenant.
- A `platform_admin` route never relies on tenant RBAC grants. A tenant administrator cannot become a platform administrator through role assignment.
- Login is `public`, but it names the tenant to sign in to. It still checks membership, membership status and tenant status before issuing credentials.
- Logout needs a valid access token but no catalog permission. Every authenticated member may end their own session.

**Open decision, needed before Phase 3:** how platform administrators authenticate and are authorized. It must be recorded as an ADR. That ADR must also decide whether `tenant:suspend` stays in the tenant catalog: this table treats suspension as platform administration, so the key is either removed or limited to a tenant suspending some narrower resource.
