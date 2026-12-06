# OpenAPI authoring guidelines

The canonical specification is `api/openapi.yaml`, using OpenAPI 3.1.

## Required endpoint content

Every operation defines a stable `operationId`, summary, tags, bearer security where applicable, path and query parameters, request schema, success response and relevant 400/401/403/404/409/422 responses.

Every operation also declares its access class in `x-usi-access` (`public`, `platform_admin` or `tenant_member`; see `docs/permissions.md`). Tenant member operations declare their permission key in `x-usi-permission`. Public operations set `security: []`. Reference the shared `components/responses` entries for errors rather than redefining them.

## Validation

- `make openapi-lint` validates the specification with Redocly CLI. `redocly.yaml` configures the rules.
- `TestRoutesMatchOpenAPI` in `cmd/api` fails when a registered route is missing from the specification, when a documented operation is not implemented, or when the access class or permission differ.
- Tenant member operations must document 401, 403 and 404.

Reuse schemas for IDs, timestamps, pagination, request metadata and the standard error envelope. Provide realistic examples that contain no credentials or secrets.

## Workflow

1. Add or change the contract.
2. Validate the specification.
3. Implement the handler and service behavior.
4. Run contract and integration tests.
5. Review the rendered Swagger UI at `http://localhost:8080/docs` (`make up`), and run `make walkthrough`.
6. Commit contract, implementation and tests together.

CI must reject invalid specifications and undocumented implemented routes. Generated server code, if introduced, is derived output and must not replace domain or service design.
