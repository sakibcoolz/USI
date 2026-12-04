// Package apperr defines transport-independent error classes shared by
// services and repositories. The HTTP layer maps these classes to public
// status codes and error codes in exactly one place (internal/platform/httpx).
//
// Domain code returns these errors, optionally wrapped with %w for context.
// It never chooses HTTP status codes itself.
package apperr

import (
	"errors"
	"strings"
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
