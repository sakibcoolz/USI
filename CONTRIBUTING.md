# Contributing

## Before making a change

Read `AGENTS.md`, the authoritative documents in `docs/` and the active phase. Confirm the change fits one phase and one pull request. Search existing issues and pull requests to avoid duplicate work.

## Branches and commits

Branch from `develop` using `phase-<number>/<short-description>`, `fix/<short-description>` or `docs/<short-description>`. Keep commits focused and write imperative messages. Do not force-push a shared branch without coordination.

## Pull request requirements

A pull request must include:

- purpose and phase;
- behavior and contract changes;
- database migration and rollback or repair notes;
- security and tenant-isolation impact;
- tests run and results;
- OpenAPI and documentation changes;
- Graphify refresh status;
- acceptance-criteria evidence;
- known limitations.

The pull request is not ready until formatting, linting, unit tests, PostgreSQL integration tests, OpenAPI validation, security checks and documentation links pass.

## Review priorities

Review correctness and tenant isolation before style. Check authorization defaults, transaction boundaries, SQL scoping, error behavior, token handling, secret exposure, migrations, query plans and regression coverage. Resolve blocking comments before merge.

## Compatibility

Do not break API contracts, stored data or migration order without an explicit decision record. Deprecations require documentation and a transition path.

## Track phase progress in Linear

When work starts on a phase task, move its issue to In Progress under the matching milestone in the [USI Linear project](https://linear.app/recruit-verse/project/usi-5827c950e591/overview). While work is underway, update the issue when a deliverable is ready, a blocker appears or clears, or a pull request opens. Include the GitHub PR link and the next step. Mark the task done after its acceptance criteria pass and the change merges.

If workspace limits prevent issue creation, record dated progress updates in the phase milestone description, preserving its scope and earlier entries. Transfer the updates to the issue once issue creation is available.
