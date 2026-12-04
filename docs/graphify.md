# Graphify workflow

Graphify is the navigation index for contributors and AI coding agents. Source code and tests remain authoritative.

## Initial setup

Phase 1 generates the index after the Go module and package structure exist. Record the exact indexing command and exclude vendor, generated artifacts, coverage output, secrets and large binary files.

Build or refresh the index from the repository root:

```sh
make graph        # runs: graphify update .
```

`graphify update` re-extracts code from the AST locally and makes no LLM or API calls. The index is written to `graphify-out/`, which is git-ignored, so each contributor builds it locally. `.graphifyignore` excludes `graphify-out/`, vendored code, build output, coverage files and `.env` files. `graphify extract . --code-only` performs a full rebuild.

For Claude Code, `.claude/settings.json` registers Graphify hooks that point agents at the index before searches and file reads. The hooks call `graphify` from `PATH`. Install it with `uv tool install graphifyy`.

## Before a change

Search Graphify for the target domain and inspect affected handlers, services, repositories, interfaces, wiring, callers and tests. Confirm results in source code. Identify architecture and tenant-isolation boundaries before editing.

## After a change

Refresh the index when packages, files, symbols, routes, interfaces or dependency relationships change. Confirm the new symbols and callers appear and stale paths are removed. Record refresh status in the pull request.

## Limitations

Graphify may be incomplete or stale. Never use it to justify skipping source inspection, tests, OpenAPI updates or documentation. If Graphify conflicts with source, trust source and refresh the index.
