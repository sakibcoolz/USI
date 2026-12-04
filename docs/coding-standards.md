# Go coding standards

## Language and tooling

Use the Go version pinned by `go.mod` and CI. All code must pass `gofmt`, `go vet`, the configured linter and tests. Prefer the standard library unless a dependency provides clear value and is reviewed for maintenance and security.

## Packages and dependencies

Organize packages by domain capability, not technical type alone. Keep packages cohesive and dependency direction inward. Avoid generic `utils` packages. Export only what other packages require. Constructors validate required dependencies. Do not use global mutable state or hidden service locators.

## Naming and documentation

Use idiomatic Go names: short local names, descriptive exported names and initialisms such as `ID`, `HTTP` and `JWT`. Avoid redundant package-name prefixes. Exported declarations require useful comments when their purpose is not self-evident. Comments explain intent and trade-offs, not obvious syntax.

## Error handling

Handle every error. Wrap internal errors with context using `%w`; use `errors.Is` or `errors.As` for classification. Map domain errors to public HTTP errors in one place. Do not compare error strings or expose internal causes to clients. Log an error once at the boundary with request context.

## Context and concurrency

Pass `context.Context` as the first parameter for request-scoped work. Propagate cancellation and deadlines to database calls. Never store a context in a struct. Own goroutine lifecycles explicitly, recover failures at safe boundaries and avoid unbounded concurrency.

## HTTP handlers

Handlers have no business logic. Limit body size, validate content type, decode once, reject invalid input, call the service and encode through shared response helpers. Protected routes declare the required permission next to route registration.

## Services and repositories

Services enforce policy and own transactions. Repositories accept tenant ID explicitly for tenant-owned data, use parameterized SQL, list columns explicitly and check affected rows. Avoid `SELECT *`. Close rows, inspect `rows.Err()` and preserve database error classification without leaking it.

## Tests

Use table-driven tests where they improve clarity. Name cases by behavior. Test observable results rather than implementation details. Use a real PostgreSQL instance for SQL behavior. Every tenant repository method requires isolation coverage.

## Swagger and Graphify

Update `api/openapi.yaml` before or with endpoint changes and validate it in CI. Before editing code, consult Graphify to locate affected symbols, callers and tests; verify against source. Refresh the index after adding packages, moving symbols or changing dependency structure. Graphify assists navigation but never overrides the source, tests or these documents.
