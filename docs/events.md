# Events and audit taxonomy

USI initially uses synchronous database transactions rather than an external event broker. This document standardizes domain-event and audit names so a future outbox or message bus can be introduced without changing business vocabulary.

## Naming

Use past-tense dotted names: `<domain>.<entity>.<outcome>`. Event payloads use versioned schemas and contain identifiers, not secrets or full sensitive records.

## Event catalog

Every event below is written by the service that makes the change (ADR 0007). Target types are `tenant`, `user`, `membership`, `role` and `session`. Metadata holds identifiers and changed field names only.

| Event | Written when | Tenant | Actor | Target | Metadata |
|---|---|---|---|---|---|
| `auth.login.succeeded` | A tenant or platform login opens a session | The login's tenant, or none for platform | The user (and membership) logging in | `session` | `scope`: `tenant` or `platform` |
| `auth.login.failed` | A login is refused, recorded only as described below | The named tenant, or none for platform | The member, or the platform administrator | None | `scope` |
| `auth.session.refreshed` | A refresh token is rotated | The session's tenant, or none | The session's user (and membership) | `session` | None |
| `auth.session.revoked` | Logout, or refresh-token reuse revokes the session | The session's tenant, or none | The session's user (and membership) | `session` | `reason`: `logout` or `refresh_reuse` |
| `tenant.created` | A platform administrator bootstraps a tenant | The new tenant | The platform administrator, with no membership | `tenant` | `code`, `system_role_id`, `admin_user_id`, `admin_membership_id`, `admin_identity_created` |
| `tenant.updated` | Rename, suspend or reactivate | The tenant | The platform administrator, or the member renaming their own tenant | `tenant` | `fields: ["name"]`, or `status` |
| `user.created` | Adding a member creates a new global identity | The adding tenant | The member who added them | `user` | None |
| `membership.created` | An identity, new or existing, joins the tenant | The tenant | The member who added them | `membership` | `user_id`, `status` |
| `membership.updated` | A member's status changes | The tenant | The acting member | `membership` | `status` |
| `membership.deleted` | A member is removed (soft delete, sessions revoked) | The tenant | The acting member | `membership` | None |
| `role.created` | A custom role is created | The tenant | The acting member | `role` | None |
| `role.updated` | A custom role is renamed or redescribed | The tenant | The acting member | `role` | `fields`: the changed field names |
| `role.deleted` | A custom role is deleted | The tenant | The acting member | `role` | None |
| `role.permission_granted` | A permission is granted to a role | The tenant | The acting member | `role` | `permission`: the key |
| `role.permission_revoked` | A permission is revoked from a role | The tenant | The acting member | `role` | `permission` |
| `member.role_assigned` | A role is assigned to a member | The tenant | The acting member | `membership` | `role_id` |
| `member.role_revoked` | A role is removed from a member | The tenant | The acting member | `membership` | `role_id` |

Tenant bootstrap records `tenant.created` only. The administrator identity, membership and role assignment it creates are listed in that entry's metadata.

## Required audit fields

Each audit record includes:

- the event name and schema version (currently `1`);
- the tenant ID, when the event belongs to a tenant;
- the actor's user ID and membership ID;
- the target type and ID;
- the request ID, the same value as the response's `X-Request-ID`;
- the database timestamp;
- the outcome (`success` or `failure`);
- a metadata object holding only safe, structured values.

Never store passwords, token values, authorization headers or password hashes.

`audit.Entry.Validate` enforces this when an entry is written. It refuses:

- metadata keys containing `password`, `secret`, `token`, `hash`, `authorization`, `credential` or `cookie`;
- value types other than strings, booleans, integers, string lists and nested objects.

## Failed logins

A failed login is recorded only when it names a known principal in the right scope:

- **Tenant login:** only when the email belongs to a live member of the named tenant, for example a wrong password, an inactive account, or a suspended tenant. The entry goes into that tenant's history.
- **Platform login:** only when the email belongs to a listed platform administrator.

Attempts with unknown emails, emails without a membership in the named tenant, or malformed input are not recorded. Recording them would put other tenants' users into a tenant's history and let anonymous traffic fill the table. The credential rate limits cover these attempts instead (ADR 0007, `docs/security.md`).

## Transaction behavior

A successful change's audit record is written as the last statement of the change's transaction:

- A rolled-back change leaves no success event.
- A failed audit write rolls back the change, and the request fails with `500 internal_error`.

A failed login changes nothing else, so its record is written on its own.

`audit_logs` is append-only (migration 0004): updates, deletes and truncation are refused.

## Reading audit history

Members read their own tenant's history through these operations:

- `GET /api/v1/audit-logs`, which requires `audit:list`. It returns entries newest first in keyset pages, with filters for `event`, `actor_user_id`, `target_type` with `target_id`, and a half-open `since`/`until` range;
- `GET /api/v1/audit-logs/{audit_log_id}`, which requires `audit:read`.

Platform-level events have no tenant and are not exposed through the API.

## Future asynchronous delivery

If external consumers are added, use a transactional outbox. The service writes the state change, audit record and outbox row atomically. A publisher retries with exponential backoff; consumers use event ID for idempotency. Delivery is at least once, so consumers must tolerate duplicates.
