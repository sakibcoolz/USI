# Git workflow

The default integration branch is `develop`. Implementation work uses short-lived branches and pull requests.

## Branch naming

- `phase-01/architecture-setup`
- `phase-02/database-schema`
- `fix/<issue-summary>`
- `docs/<topic>`

## Phase invariant

One implementation phase maps to one pull request. A phase pull request may contain multiple focused commits but must not include future-phase behavior. Cross-phase prerequisites require an explicit documented decision.

## Commit quality

Use imperative subjects, keep commits reviewable and avoid mixing formatting-only changes with behavior. Never commit secrets, local environment files, coverage output or build artifacts.

## Merge policy

The branch must be current with `develop`, required checks must pass and blocking review feedback must be resolved. Prefer squash merge for a clean phase history unless repository policy states otherwise. Tag releases only after the delivery phase verifies a clean checkout.
