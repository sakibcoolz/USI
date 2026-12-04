# Architecture decision records

Material decisions are recorded in `docs/adr/` so agents and reviewers understand why constraints exist.

Create an ADR when changing tenancy strategy, package boundaries, authentication or token design, permission semantics, database ownership, API versioning, event delivery, caching, deployment topology or a major dependency.

ADR status is Proposed, Accepted, Superseded or Rejected. Number files sequentially as `NNNN-short-title.md`. An accepted ADR is immutable except for status and links; a new ADR supersedes it.

Use the template in `docs/adr/0000-template.md`. Documentation and implementation must link the relevant ADR when a decision changes behavior.
