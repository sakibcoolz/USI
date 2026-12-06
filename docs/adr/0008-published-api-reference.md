# ADR 0008: Publishing the API reference from the service

- Status: Accepted (2026-12-06)
- Date: 2026-12-06
- Deciders: USI maintainers
- Supersedes:
- Superseded by:

## Context

Phase 8 (`docs/phase-08-delivery.md`) requires published Swagger/OpenAPI documentation for the implemented routes, including a walkthrough from login to a protected request.

The contract, `api/openapi.yaml`, is already linted in CI, and `TestRoutesMatchOpenAPI` keeps it equal to the route table. It was only readable as a file in the repository, though.

An interactive viewer has a constraint: Swagger UI's **Try it out** sends requests from the browser. If the page is served from a different origin than the API, the API must allow that origin with CORS. `docs/security.md` asks for CORS to be configured narrowly, and only once a browser client exists.

## Decision

The API serves its own reference, at the same origin:

- `GET /openapi.yaml` returns the specification embedded in the binary (`api.Spec`, via `go:embed`). The published document is therefore exactly the one the build was tested against.
- `GET /docs` returns a small HTML page that renders `/openapi.yaml` with Swagger UI. Requests from **Try it out** go to the same origin, so the API needs no CORS.

Both routes are `public`, documented in the specification under the `Documentation` tag, and covered by the route-contract test. `DOCS_ENABLED=false` (default `true`) does not register them.

The page loads a pinned `swagger-ui-dist` release (5.36.0) from jsDelivr, locked down as follows:

- **Pinned bytes.** Both files carry Subresource Integrity (`sha384`) hashes, so the browser refuses any other bytes.
- **Restrictive policy.** The response's Content Security Policy:
  - allows scripts only from that CDN, plus the page's own init script by its SHA-256 hash;
  - allows requests (`connect-src`) only to the API's own origin;
  - forbids framing, `<base>` and form submission.
- **No third parties.** The Swagger validator badge is disabled, so the page contacts nothing else. Authorization is not persisted in browser storage.

The specification's server URL is `/`, relative to wherever the document is served, so **Try it out** works on any host and port.

`scripts/walkthrough.sh` (`make walkthrough`) runs the documented login-to-protected-request flow with `curl` against a running, seeded service. It checks every status code, including the 401, 403 and 404 cases.

## Consequences

- **CDN dependency.** Viewing `/docs` needs network access to jsDelivr. Offline, the page shows nothing, but `/openapi.yaml` still works and any OpenAPI tool can load it.
- **Public specification.** The specification is public. It contains no secrets, and every route it describes enforces its own authentication. Deployments that prefer not to expose it set `DOCS_ENABLED=false`.
- **Upgrades.** Upgrading Swagger UI means changing the version and both hashes in `internal/apidocs`. A test fails if an asset is unpinned or unhashed.
- **One inline style exception.** The CSP allows inline styles (`style-src 'unsafe-inline'`), because Swagger UI sets element styles at runtime. Inline scripts are still allowed only by hash.

## Alternatives considered

- **A separate Swagger UI container with CORS in the API.** Rejected. It adds a CORS allowlist and its tests, which are security surface, only to serve documentation.
- **Vendoring the Swagger UI assets into the repository** (about 2 MB of minified JavaScript). Rejected. It works offline, but it bloats the repository, and the vendored code still needs review and upgrades.
- **A static reference built with Redocly.** Rejected as the primary format, because it has no **Try it out**. It remains a simple addition.

## Validation

- **Unit tests** (`internal/apidocs`):
  - the specification is served byte for byte;
  - assets are pinned with SRI;
  - the CSP allows the init script by its exact hash and nothing broader;
  - no third-party validator is used.
- **Contract test:** `cmd/api` `TestRoutesMatchOpenAPI` covers both routes.
- **Manual and scripted checks:**
  - the page renders in headless Chrome with no CSP violations;
  - `make walkthrough` passes 21 requests against Docker Compose.
