// Package audit owns the append-only audit event model and its persistence.
//
// Layering: handler.go decodes and validates transport input and calls one
// service method; service.go owns business rules, authorization decisions
// and transactions; repository.go runs parameterized SQL. Audit rows are
// written in the same transaction as the mutation they describe and never
// contain secrets. This package must not import internal/platform/httpx
// outside its handlers.
//
// Implementation begins in Phase 7.
package audit
