# Engineering rules

This file defines non-negotiable rules for every USI change. If another document conflicts with this file, stop and resolve the conflict before implementation.

## Delivery workflow

1. Treat `docs/` as the source of truth for architecture and behavior.
2. Deliver one implementation phase per pull request. Do not mix unrelated phases.
3. Define or update the OpenAPI contract before implementing an endpoint.
4. Use the current Graphify index to identify affected callers, dependencies and tests. Confirm all findings in source code.
5. Add unit and integration tests in the same pull request as the behavior.
6. Update documentation, migrations, seeds and examples in the same pull request when they are affected.
7. Do not merge unless acceptance criteria, tests, linting and security checks pass.

## Architectural boundaries

- HTTP handlers decode, validate transport input, call one service operation and encode the response.
- Services own business rules, authorization decisions and transaction boundaries.
- Repositories own parameterized SQL and persistence mapping. They do not contain HTTP or policy logic.
- Domain packages must not import delivery or infrastructure packages.
- Dependencies are injected explicitly. Avoid global mutable state.
- All production behavior must be reachable through testable interfaces.

## Multi-tenant safety

- The authenticated tenant comes only from the verified access token and server-side session context.
- Never trust a tenant identifier from a path, query, header or request body for protected tenant operations.
- Every tenant-owned query, mutation, join, count and uniqueness check must include `tenant_id`.
- Cross-tenant identifiers return the same `404` response as unknown identifiers when the caller is otherwise authorized.
- Database constraints must prevent cross-tenant memberships, roles and assignments.
- New repository methods require cross-tenant integration tests.

## Security

- Deny access by default. Every protected route declares authentication and required permission.
- Return `401` for missing, expired or invalid authentication; `403` for an authenticated principal lacking permission.
- Store password hashes using an approved adaptive algorithm. Never store plaintext passwords.
- Store refresh-token digests, rotate refresh tokens atomically and revoke sessions on logout.
- Secrets, passwords, tokens and authorization headers must never appear in logs, errors, fixtures or commits.
- Validate all input and use parameterized SQL only.

## Data and API quality

- Schema changes use forward versioned migrations and documented rollback or repair procedures.
- Preserve referential integrity with keys, constraints and appropriate indexes.
- Use the standard error envelope, request IDs, deterministic ordering and bounded pagination.
- Breaking API changes require an explicit versioning decision.
- Audit privileged changes without recording secret values.

## Definition of done

A change is done only when code, tests, OpenAPI, documentation, migrations and operational notes agree; tenant isolation is tested; Graphify is refreshed after structural changes; and the pull request contains evidence for its phase acceptance criteria.
