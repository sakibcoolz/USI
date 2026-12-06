// Package apperr defines transport-independent error classes shared by
// services and repositories. The HTTP layer maps these classes to public
// status codes and error codes in exactly one place (internal/platform/httpx).
//
// Domain code returns these errors, optionally wrapped with %w for context.
// It never chooses HTTP status codes itself.
package apperr

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Sentinel error classes. Classify with errors.Is.
var (
	// ErrNotFound covers both absent resources and resources that belong to
	// another tenant. Callers must not be able to tell the two apart.
	ErrNotFound = errors.New("resource not found")
	// ErrConflict covers uniqueness violations and invalid state transitions.
	ErrConflict = errors.New("conflict")
	// ErrValidation is wrapped by *ValidationError.
	ErrValidation = errors.New("validation failed")
	// ErrUnauthenticated means credentials are missing or invalid.
	ErrUnauthenticated = errors.New("authentication required")
	// ErrPermissionDenied means an authenticated principal lacks permission.
	ErrPermissionDenied = errors.New("permission denied")
	// ErrUnavailable means a required dependency cannot serve requests.
	ErrUnavailable = errors.New("service unavailable")
	// ErrRateLimited means the caller exceeded a request limit. It is
	// wrapped by *RateLimitedError, which says when to retry.
	ErrRateLimited = errors.New("rate limited")
)

// RateLimitedError carries how long the caller should wait. It matches
// ErrRateLimited through errors.Is.
type RateLimitedError struct {
	RetryAfter time.Duration
}

func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("%s: retry after %s", ErrRateLimited, e.RetryAfter)
}

// Unwrap lets errors.Is(err, ErrRateLimited) succeed.
func (e *RateLimitedError) Unwrap() error { return ErrRateLimited }

// Refinements of ErrUnauthenticated. Each matches ErrUnauthenticated through
// errors.Is, so callers that only care about "not authenticated" still work.
var (
	// ErrInvalidCredentials covers a failed login and an access or refresh
	// token that is malformed, unsigned, wrongly signed or of the wrong type.
	// Login uses it for every failure so responses do not reveal accounts.
	ErrInvalidCredentials = fmt.Errorf("%w: invalid credentials", ErrUnauthenticated)
	// ErrTokenExpired means a token was valid but has expired.
	ErrTokenExpired = fmt.Errorf("%w: token expired", ErrUnauthenticated)
	// ErrSessionRevoked means the token's session, or its user, membership
	// or tenant, is no longer active.
	ErrSessionRevoked = fmt.Errorf("%w: session revoked", ErrUnauthenticated)
)

// FieldError describes one invalid public request field. Field names are
// public JSON field names, never database columns or internal type names.
type FieldError struct {
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// ValidationError carries field-level details. It matches ErrValidation
// through errors.Is.
type ValidationError struct {
	Fields []FieldError
}

func (e *ValidationError) Error() string {
	if len(e.Fields) == 0 {
		return ErrValidation.Error()
	}
	parts := make([]string, 0, len(e.Fields))
	for _, f := range e.Fields {
		parts = append(parts, f.Field+": "+f.Reason)
	}
	return ErrValidation.Error() + ": " + strings.Join(parts, ", ")
}

// Unwrap lets errors.Is(err, ErrValidation) succeed.
func (e *ValidationError) Unwrap() error { return ErrValidation }

// Invalid returns a ValidationError for the given field errors.
func Invalid(fields ...FieldError) error {
	return &ValidationError{Fields: fields}
}
