// Package user owns global login identities and their tenant memberships.
//
// Layering: handler.go decodes and validates transport input and calls one
// service method; service.go owns business rules, authorization decisions
// and transactions; repository.go runs parameterized SQL. Every membership
// query takes tenant_id explicitly and cross-tenant identifiers behave
// as not found. This package must not import internal/platform/httpx
// outside its handlers.
//
// Implementation begins in Phase 3.
package user
