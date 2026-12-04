// Package rbac owns tenant roles, the global permission catalog, grants
// and effective permissions.
//
// Layering: handler.go decodes and validates transport input and calls one
// service method; service.go owns business rules, authorization decisions
// and transactions; repository.go runs parameterized SQL. Every role
// and grant query takes tenant_id explicitly; composite keys keep grants
// inside one tenant. This package must not import internal/platform/httpx
// outside its handlers.
//
// Implementation begins in Phase 5.
package rbac
