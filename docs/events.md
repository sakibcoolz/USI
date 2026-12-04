# Events and audit taxonomy

USI initially uses synchronous database transactions rather than an external event broker. This document standardizes domain-event and audit names so a future outbox or message bus can be introduced without changing business vocabulary.

## Naming

Use past-tense dotted names: `<domain>.<entity>.<outcome>`. Event payloads use versioned schemas and contain identifiers, not secrets or full sensitive records.

## Initial event catalog

| Event | Trigger |
|---|---|
| `auth.login.succeeded` | Credentials and active tenant membership verified |
| `auth.login.failed` | Login rejected; record only safe context |
| `auth.session.refreshed` | Refresh token rotated |
| `auth.session.revoked` | Logout, reuse detection or administrative revocation |
| `tenant.created` | Organization created |
| `tenant.updated` | Organization profile or status changed |
| `user.created` | Global identity and first membership created |
| `membership.created` | Existing or new identity added to a tenant |
| `membership.updated` | Tenant-specific member state changed |
| `membership.deleted` | Membership soft-deleted |
| `role.created` | Tenant role created |
| `role.updated` | Tenant role changed |
| `role.deleted` | Tenant role removed |
| `role.permission_granted` | Permission added to a role |
| `role.permission_revoked` | Permission removed from a role |
| `member.role_assigned` | Role assigned to a membership |
| `member.role_revoked` | Role removed from a membership |

## Required audit fields

Audit records include event name, schema version, tenant ID when applicable, actor user and membership IDs, target type and ID, request ID, timestamp, outcome and safe structured metadata. Never store passwords, token values, authorization headers or password hashes.

## Transaction behavior

A successful mutation audit record is committed in the same database transaction as the mutation. A rolled-back mutation must not leave a success event. Failed authentication is recorded separately without exposing credential details.

## Future asynchronous delivery

If external consumers are added, use a transactional outbox. The service writes the state change, audit record and outbox row atomically. A publisher retries with exponential backoff; consumers use event ID for idempotency. Delivery is at least once, so consumers must tolerate duplicates.
