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
