# Phase 3 — Tenants, users and memberships

Implement organization lifecycle and tenant-scoped user management behind service interfaces pending authentication wiring.

## Implementation

- Support organization creation, renaming, suspension and reactivation under a separately defined platform-admin policy. Provide user creation, update, soft deletion and filtered, paginated listing.
- Define tenant-admin removal as soft deletion of the membership. Restrict global identity deletion and credential changes to appropriately authorized flows. Adding an existing identity to another organization must preserve its credentials and other memberships.
- Create a new identity and membership atomically. Specify duplicate handling and deterministic list ordering.

## Acceptance criteria

Test a user in two organizations. Removing the first membership must hide it from that tenant’s list while preserving the second membership. Test duplicate requests, invalid status and pagination boundaries.
