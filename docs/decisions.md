# Architecture decision records

Material decisions are recorded in `docs/adr/` so agents and reviewers understand why constraints exist.

Create an ADR when changing tenancy strategy, package boundaries, authentication or token design, permission semantics, database ownership, API versioning, event delivery, caching, deployment topology or a major dependency.

ADR status is Proposed, Accepted, Superseded or Rejected. Number files sequentially as `NNNN-short-title.md`. An accepted ADR is immutable except for status and links; a new ADR supersedes it. When a later ADR changes only part of an earlier one, the later ADR states what it changes, and the earlier one lists it under `Amended by` with a one-line reason.

ADRs 0001 to 0008 were accepted on 2026-12-06, after Phase 8, once each had been checked against the implementation.

Use the template in `docs/adr/0000-template.md`. Documentation and implementation must link the relevant ADR when a decision changes behavior.
