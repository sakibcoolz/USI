package apperr_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/sakibcoolz/USI/internal/apperr"
)

func TestValidationErrorMatchesClassWhenWrapped(t *testing.T) {
	err := fmt.Errorf("create tenant: %w", apperr.Invalid(apperr.FieldError{Field: "code", Reason: "required"}))

	if !errors.Is(err, apperr.ErrValidation) {
		t.Fatalf("errors.Is(err, ErrValidation) = false, want true")
	}
	var verr *apperr.ValidationError
	if !errors.As(err, &verr) {
		t.Fatalf("errors.As(err, *ValidationError) = false, want true")
	}
	if len(verr.Fields) != 1 || verr.Fields[0].Field != "code" {
		t.Fatalf("fields = %+v, want one field named code", verr.Fields)
	}
}

func TestValidationErrorMessage(t *testing.T) {
	tests := []struct {
		name string
		err  *apperr.ValidationError
		want string
	}{
		{name: "no fields", err: &apperr.ValidationError{}, want: "validation failed"},
		{
			name: "two fields",
			err: &apperr.ValidationError{Fields: []apperr.FieldError{
				{Field: "name", Reason: "required"},
				{Field: "code", Reason: "too_long"},
			}},
			want: "validation failed: name: required, code: too_long",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Fatalf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestAuthErrorsAreUnauthenticated(t *testing.T) {
	for _, err := range []error{apperr.ErrInvalidCredentials, apperr.ErrTokenExpired, apperr.ErrSessionRevoked} {
		if !errors.Is(err, apperr.ErrUnauthenticated) {
			t.Errorf("%v does not match ErrUnauthenticated", err)
		}
	}
	if errors.Is(apperr.ErrTokenExpired, apperr.ErrSessionRevoked) {
		t.Fatal("refinements must be distinct")
	}
}
