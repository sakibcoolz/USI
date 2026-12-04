# AI agent development workflow

## 1. Orient

Read `AGENTS.md`, authoritative documents and the active phase. Inspect repository status, branch, recent changes and open work. Do not overwrite unrelated changes.

## 2. Build a dependency map

Consult the current Graphify index for affected symbols, callers, routes, repositories and tests. Verify the map in source code. If no index exists, Phase 1 creates it after Go source is present.

## 3. Define the contract

For HTTP work, update `api/openapi.yaml` first. For data work, design the migration, constraints and indexes. For authorization work, identify the permission and 401/403/404 behavior. State acceptance criteria before coding.

## 4. Implement by boundary

Make the smallest coherent vertical slice: domain model, repository, service, handler, route and wiring as applicable. Keep handlers free of policy, services responsible for transactions, and repositories responsible for parameterized tenant-scoped SQL.

## 5. Verify

Run formatting, linting and relevant unit tests. Run PostgreSQL integration tests for persistence, migrations, authorization and isolation. Test both allowed and denied paths, including tenant A attempting tenant B resources. Validate OpenAPI and inspect changed documentation links.

## 6. Review the diff

Check for secrets, unsafe logs, missing tenant predicates, unbounded queries, ignored errors, accidental public APIs, unrelated refactors and generated noise. Refresh Graphify after structural changes.

## 7. Prepare handoff

Summarize outcome, files changed, commands and tests run, migrations, security impact, remaining risks and acceptance evidence. Never claim a test passed unless it was actually run successfully.
