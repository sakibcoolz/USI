# Development review checklist

## Scope and contract

- Change belongs to the active phase and contains no unrelated work.
- OpenAPI and documentation match behavior.
- Compatibility and migration impact are documented.

## Architecture and code

- Handler, service and repository boundaries are preserved.
- Dependencies are explicit; errors and contexts are handled.
- No hidden global state, unbounded work or unnecessary dependency was introduced.

## Security and tenancy

- Tenant comes only from verified authentication state.
- Every tenant-owned query and mutation includes tenant scope.
- Authorization denies by default and returns correct 401/403/404 behavior.
- Cross-tenant tests cover reads, lists and mutations.
- No secret or sensitive data is logged, returned or committed.

## Data and operations

- Constraints and indexes match invariants and query paths.
- Transactions include related mutation and audit records.
- Migration and rollback or forward-repair notes are present.
- Configuration, health, metrics and operational impacts are addressed.

## Verification

- Formatting, linting, unit and PostgreSQL integration tests pass.
- OpenAPI, static security, dependency and secret checks pass.
- Graphify was consulted and refreshed when structure changed.
- Phase acceptance evidence and known limitations are included.
