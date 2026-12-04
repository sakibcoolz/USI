// Package auth owns password verification, access tokens and tenant-bound
// refresh sessions.
//
// Layering: handler.go decodes and validates transport input and calls one
// service method; service.go owns business rules, authorization decisions
// and transactions; repository.go runs parameterized SQL. Session queries
// take tenant_id explicitly; only refresh-token digests are stored.
// This package must not import internal/platform/httpx outside its handlers.
//
// Implementation begins in Phase 4.
package auth
