# Instructions for coding agents

Read this file before changing USI.

## Required reading order

1. `docs/rules.md`
2. `docs/architecture.md`
3. `docs/security.md`
4. `docs/database.md`
5. `docs/api.md`
6. `docs/coding-standards.md`
7. The active `docs/phase-*.md`
8. `docs/testing.md` and `docs/review-checklist.md`

Use `docs/agent-workflow.md` for the execution procedure. Consult `docs/permissions.md`, `docs/error-catalog.md`, `docs/events.md`, `docs/configuration.md`, `docs/observability.md`, `docs/openapi-guidelines.md` and `docs/graphify.md` when affected.

## Non-negotiable constraints

- One implementation phase equals one pull request.
- Do not begin a later phase until the current phase acceptance criteria pass.
- Define or update OpenAPI before implementing endpoint behavior.
- Use Graphify before structural code changes and refresh it afterwards.
- Tenant context comes only from verified authentication state.
- Every tenant-owned database operation is scoped by `tenant_id`.
- Cross-tenant identifiers return `404` and produce no side effect.
- Handlers contain transport logic only; services own policy and transactions; repositories own parameterized SQL.
- Add unit and PostgreSQL integration tests with every behavior change.
- Do not commit secrets, credentials, generated binaries or environment-specific files.
- Do not alter architecture, security rules or public contracts without updating the relevant documents and recording a decision when required.

## Working safely

Inspect the current branch, status and existing changes before editing. Preserve user changes. Make the smallest coherent change for the active phase. Run formatters and relevant tests. In the pull request, list changed behavior, tests, migrations, OpenAPI changes, security impact and acceptance evidence. Stop and request a decision when requirements conflict or a change crosses phase boundaries.

## Track phase progress in Linear

When work starts on a phase task, move its issue to In Progress under the matching milestone in the [USI Linear project](https://linear.app/recruit-verse/project/usi-5827c950e591/overview). While work is underway, update the issue when a deliverable is ready, a blocker appears or clears, or a pull request opens. Include the GitHub PR link and the next step. Mark the task done after its acceptance criteria pass and the change merges.

If workspace limits prevent issue creation, record dated progress updates in the phase milestone description, preserving its scope and earlier entries. Transfer the updates to the issue once issue creation is available.

## graphify

This project has a knowledge graph at graphify-out/ with god nodes, community structure, and cross-file relationships. It is git-ignored; build it with `make graph`. See `docs/graphify.md`. The graph is a navigation aid: confirm what it reports in source code, and trust source when they disagree.

When the user types `/graphify`, use the installed graphify skill or instructions before doing anything else.

Rules:
- When graphify-out/graph.json exists, run `graphify query "<question>"` before your first grep, search or source-file read for a codebase question, and put this rule in every subagent prompt that explores code. Read raw files only for lines the graph or an earlier read already located. Use `graphify path "<A>" "<B>"` for relationships and `graphify explain "<concept>"` for focused concepts. When the answer is under a Markdown heading, `graphify section "<heading>"` prints that section's text, so the .md need not be opened. These return a scoped subgraph, usually much smaller than GRAPH_REPORT.md or raw grep output.
- Dirty graphify-out/ files are expected after hooks or incremental updates; dirty graph files are not a reason to skip graphify. Only skip graphify if the task is about stale or incorrect graph output, or the user explicitly says not to use it.
- If graphify-out/wiki/index.md exists, use it for broad navigation instead of raw source browsing.
- Read graphify-out/GRAPH_REPORT.md only for broad architecture review or when query/path/explain do not surface enough context.
- After modifying code, run `graphify update .` to keep the graph current (AST-only, no API cost).
