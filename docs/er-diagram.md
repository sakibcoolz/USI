# Entity-relationship diagram

This is the schema as of migration `0007`. Source of truth: `migrations/*.sql`.

```mermaid
erDiagram
    tenants ||--o{ tenant_users : "has members"
    users   ||--o{ tenant_users : "joins tenants"
    users   ||--o| platform_admins : "may be granted"
    tenants ||--o{ roles : "defines"
    tenant_users ||--o{ user_roles : "holds"
    roles        ||--o{ user_roles : "assigned via"
    roles        ||--o{ role_permissions : "grants"
    permissions  ||--o{ role_permissions : "granted via"
    tenant_users ||--o{ sessions : "signs in as"
    sessions     ||--o{ refresh_tokens : "rotates"
    users        ||--o{ platform_sessions : "signs in as platform admin"
    platform_sessions ||--o{ platform_refresh_tokens : "rotates"
    tenants      |o--o{ audit_logs : "records (NULL = platform)"
    users        |o--o{ audit_logs : "acts in"
    tenant_users |o--o{ audit_logs : "acts as"

    tenants {
        uuid id PK
        text code UK "lower-case slug"
        text name
        text status "active | suspended"
        bigint authz_version "cache invalidation"
        timestamptz created_at
        timestamptz updated_at
    }
    users {
        uuid id PK
        text email UK "normalized: trimmed, lower-case"
        text password_hash "bcrypt"
        text status "active | disabled"
        timestamptz created_at
        timestamptz updated_at
    }
    platform_admins {
        uuid user_id PK "FK users"
        timestamptz granted_at
        text note "at most 500 characters"
    }
    tenant_users {
        uuid id PK
        uuid tenant_id FK "UK (tenant_id, id)"
        uuid user_id FK "UK (tenant_id, user_id) where live"
        text status "active | inactive"
        timestamptz deleted_at "soft delete"
    }
    roles {
        uuid id PK
        uuid tenant_id FK "UK (tenant_id, id)"
        text name "UK (tenant_id, lower(name)) where live"
        text description
        boolean is_system "one per tenant; never deleted"
        timestamptz deleted_at "soft delete"
    }
    permissions {
        uuid id PK
        text key UK "resource:action"
        text description
    }
    user_roles {
        uuid tenant_id PK "shared by both composite FKs"
        uuid tenant_user_id PK "FK (tenant_id, tenant_user_id)"
        uuid role_id PK "FK (tenant_id, role_id)"
    }
    role_permissions {
        uuid tenant_id PK "FK (tenant_id, role_id)"
        uuid role_id PK
        uuid permission_id PK "FK, global"
    }
    sessions {
        uuid id PK
        uuid tenant_id "FK (tenant_id, tenant_user_id, user_id)"
        uuid user_id
        uuid tenant_user_id
        timestamptz expires_at
        timestamptz revoked_at
        text revoked_reason "required when revoked"
    }
    refresh_tokens {
        uuid id PK
        uuid tenant_id "FK (tenant_id, session_id)"
        uuid session_id "one unrotated token per session"
        bytea token_hash UK "SHA-256, 32 bytes"
        timestamptz expires_at
        timestamptz rotated_at
    }
    platform_sessions {
        uuid id PK
        uuid user_id FK
        timestamptz expires_at "absolute"
        timestamptz revoked_at
        text revoked_reason "logout | refresh_reuse | admin | grant_revoked"
    }
    platform_refresh_tokens {
        uuid id PK
        uuid session_id FK "one unrotated token per session"
        bytea token_hash UK "SHA-256, 32 bytes"
        timestamptz expires_at
        timestamptz rotated_at
    }
    audit_logs {
        uuid id PK
        uuid tenant_id FK "nullable"
        text event "domain.entity.outcome"
        uuid actor_user_id FK
        uuid actor_tenant_user_id "FK (tenant_id, actor_tenant_user_id)"
        text target_type
        text target_id
        text request_id
        text outcome "success | failure"
        jsonb metadata "object, no secrets"
        timestamptz created_at
    }
    rate_limits {
        text rule PK
        bytea key_hash PK "SHA-256, 32 bytes"
        timestamptz window_start
        integer hits
    }
```

## Ownership

| Table | Owner | How the database enforces it |
|---|---|---|
| `tenants` | Root | — |
| `users` | Global | Unique normalized email |
| `permissions` | Global | Unique `resource:action` key |
| `platform_admins` | Global | One row per user (`user_id` primary key). Written only by `usi-migrate platform-admin` ([ADR 0003](adr/0003-platform-admins-and-member-onboarding.md)) |
| `tenant_users` | Tenant | `tenant_id` FK. `UNIQUE (tenant_id, id)` and `UNIQUE (tenant_id, id, user_id)` are the targets for composite FKs |
| `roles` | Tenant | `tenant_id` FK. `UNIQUE (tenant_id, id)` is the target for composite FKs |
| `user_roles` | Tenant | The membership and the role are both referenced through `(tenant_id, …)`, so they must share a tenant |
| `role_permissions` | Tenant | The role is referenced through `(tenant_id, role_id)`. The permission is global |
| `sessions` | Tenant | `(tenant_id, tenant_user_id, user_id)` must match one membership row |
| `refresh_tokens` | Tenant | The session is referenced through `(tenant_id, session_id)` |
| `platform_sessions` | Global | References `users`. Valid only while the user holds a platform grant, checked per request |
| `platform_refresh_tokens` | Global | References `platform_sessions` |
| `audit_logs` | Tenant, or platform when `tenant_id` is NULL | An acting membership is referenced through `(tenant_id, actor_tenant_user_id)`. Triggers reject UPDATE, DELETE and TRUNCATE |
| `rate_limits` | Global, operational | No relations. Keys are hashes, so rows identify no tenant, user or address (migration 0008, ADR 0007) |

## Cardinalities

- A user has zero or more memberships, at most one live membership per tenant.
- A user is a platform administrator at most once. Platform administration grants no tenant membership.
- A membership has zero or more roles. A role is held by zero or more memberships in its own tenant.
- A role grants zero or more permissions. A permission is granted by zero or more roles across all tenants.
- A membership has zero or more sessions. A session has one or more refresh tokens, and exactly one of them is unrotated while the session is usable.

Rules a foreign key cannot express are enforced by services:
- A session's membership, user and tenant must be active at login and refresh.
- Soft-deleted roles and memberships grant nothing.
- A tenant's system role grants every permission and keeps at least one active holder (ADR 0005).

## Index map

| Index | Query it serves |
|---|---|
| `tenant_users_live_membership_key (tenant_id, user_id) WHERE deleted_at IS NULL` | Membership lookup at login and authorization; uniqueness |
| `tenant_users_tenant_live_list_idx (tenant_id, created_at, id) WHERE deleted_at IS NULL` | Paginated member list (0008) |
| `tenant_users_user_id_idx (user_id)` | All tenants of one user |
| `roles_tenant_name_key (tenant_id, lower(name)) WHERE deleted_at IS NULL` | Role-name uniqueness and lookup |
| `roles_tenant_live_list_idx (tenant_id, created_at, id) WHERE deleted_at IS NULL` | Paginated role list (0008) |
| `roles_one_system_per_tenant (tenant_id) WHERE is_system` | One system role per tenant; last-administrator lock |
| `user_roles_pkey (tenant_id, tenant_user_id, role_id)` | Roles of a membership |
| `user_roles_role_idx (tenant_id, role_id)` | Members holding a role |
| `role_permissions_pkey (tenant_id, role_id, permission_id)` | Permissions of a role |
| `role_permissions_permission_idx (permission_id)` | FK support when a permission is retired |
| `sessions_tenant_user_idx (tenant_id, user_id, revoked_at)` | Active sessions of a user in a tenant |
| `refresh_tokens_token_hash_key (token_hash)` | Refresh lookup by digest |
| `refresh_tokens_one_current_per_session (session_id) WHERE rotated_at IS NULL` | Prevents two concurrent refreshes from both succeeding |
| `platform_sessions_user_idx (user_id, revoked_at)` | Revoke a user's platform sessions |
| `platform_refresh_tokens_token_hash_key (token_hash)` | Platform refresh lookup by digest |
| `platform_refresh_tokens_one_current_per_session (session_id) WHERE rotated_at IS NULL` | One current platform refresh token per session |
| `audit_logs_tenant_history_idx (tenant_id, created_at DESC, id DESC)` | Tenant audit history, newest first; time-range filters |
| `audit_logs_tenant_event_idx (tenant_id, event, created_at DESC, id DESC)` | Audit history filtered by event (0008) |
| `audit_logs_tenant_actor_idx (tenant_id, actor_user_id, created_at DESC, id DESC)` | Audit history filtered by actor (0008) |
| `audit_logs_tenant_target_idx (tenant_id, target_type, target_id, created_at DESC, id DESC)` | Audit history filtered by target (0008) |
| `users_email_pattern_idx (email text_pattern_ops)` | Member email prefix filter (0008) |
| `rate_limits_pkey (rule, key_hash)` | One counter per rule and key (0008) |
| `rate_limits_window_idx (window_start)` | Pruning expired counters (0008) |

`tests/integration/plans_test.go` checks the list indexes with query plans on a large workload; see `docs/performance.md`.
