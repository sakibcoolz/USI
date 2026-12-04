package validate_test

import (
	"errors"
	"testing"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/validate"
)

func TestValidatorRules(t *testing.T) {
	tests := []struct {
		name       string
		run        func(v *validate.Validator)
		wantReason string // empty means valid
	}{
		{name: "required passes", run: func(v *validate.Validator) { v.Required("f", "x") }},
		{name: "required rejects blank", run: func(v *validate.Validator) { v.Required("f", "  ") }, wantReason: validate.ReasonRequired},
		{name: "max length counts runes", run: func(v *validate.Validator) { v.MaxLen("f", "ééé", 3) }},
		{name: "max length rejects long", run: func(v *validate.Validator) { v.MaxLen("f", "abcd", 3) }, wantReason: validate.ReasonTooLong},
		{name: "min length rejects short", run: func(v *validate.Validator) { v.MinLen("f", "a", 2) }, wantReason: validate.ReasonTooShort},
		{name: "one of passes", run: func(v *validate.Validator) { v.OneOf("f", "active", "active", "suspended") }},
		{name: "one of rejects unknown", run: func(v *validate.Validator) { v.OneOf("f", "x", "active") }, wantReason: validate.ReasonInvalidValue},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v validate.Validator
			tt.run(&v)
			err := v.Err()
			if tt.wantReason == "" {
				if err != nil {
					t.Fatalf("Err() = %v, want nil", err)
				}
				return
			}
			var verr *apperr.ValidationError
			if !errors.As(err, &verr) {
				t.Fatalf("Err() = %v, want *apperr.ValidationError", err)
			}
			if got := verr.Fields[0]; got.Field != "f" || got.Reason != tt.wantReason {
				t.Fatalf("field error = %+v, want f/%s", got, tt.wantReason)
			}
		})
	}
}

func TestValidatorCollectsAllFailures(t *testing.T) {
	var v validate.Validator
	v.Required("name", "")
	v.MaxLen("code", "toolong", 3)

	var verr *apperr.ValidationError
	if !errors.As(v.Err(), &verr) {
		t.Fatal("expected validation error")
	}
	if len(verr.Fields) != 2 {
		t.Fatalf("got %d field errors, want 2", len(verr.Fields))
	}
}
