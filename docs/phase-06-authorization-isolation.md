# Phase 6 — Authorization middleware and tenant isolation

Enforce the authenticated tenant on every protected operation.

## Implementation

- Validate the access JWT and current session, tenant and membership state. Derive tenant context exclusively from the verified token. Map each protected route to a required permission and deny access by default.
- Scope repository reads, writes, joins, counts and lists by tenant_id. For a caller authorized to use the route, an identifier owned by another tenant must produce the same 404 as an unknown identifier.
- Return 401 for missing or invalid authentication and 403 for an authenticated caller lacking the route permission. Keep platform administration explicitly scoped and tested.

## Acceptance criteria

Exercise the HTTP routes with the two-tenant fixtures. Cover read, update, delete, list, filter and assignment operations. Check forged tenant selectors, empty result sets, error bodies and absence of side effects.
