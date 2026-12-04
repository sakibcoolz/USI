// Package tenant owns organization identity, unique code and lifecycle
// status (active, suspended).
//
// Layering: handler.go decodes and validates transport input and calls one
// service method; service.go owns business rules, authorization decisions
// and transactions; repository.go runs parameterized SQL. Tenant rows are
// the root of ownership; lifecycle changes are platform administration.
// This package must not import internal/platform/httpx outside its handlers.
//
// Implementation begins in Phase 3.
package tenant
