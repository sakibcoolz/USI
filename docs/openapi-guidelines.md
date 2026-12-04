# OpenAPI authoring guidelines

The canonical specification will be `api/openapi.yaml` using OpenAPI 3.1 unless Phase 1 records another decision.

## Required endpoint content

Every operation defines a stable `operationId`, summary, tags, bearer security where applicable, required permission in the description or extension, path and query parameters, request schema, success response and relevant 400/401/403/404/409/422 responses.

Reuse schemas for IDs, timestamps, pagination, request metadata and the standard error envelope. Provide realistic examples that contain no credentials or secrets.

## Workflow

1. Add or change the contract.
2. Validate the specification.
3. Implement the handler and service behavior.
4. Run contract and integration tests.
5. Review the rendered Swagger UI.
6. Commit contract, implementation and tests together.

CI must reject invalid specifications and undocumented implemented routes. Generated server code, if introduced, is derived output and must not replace domain or service design.
