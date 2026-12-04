// Package validate collects field-level validation failures for request and
// command inputs. Services use it to enforce business validation; handlers use
// it for transport validation. Both produce *apperr.ValidationError, which the
// HTTP layer maps to 422 validation_failed.
package validate

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sakibcoolz/USI/internal/apperr"
)

// Stable reason codes returned in error details.
const (
	ReasonRequired      = "required"
	ReasonTooLong       = "too_long"
	ReasonTooShort      = "too_short"
	ReasonInvalidFormat = "invalid_format"
	ReasonInvalidValue  = "invalid_value"
	ReasonOutOfRange    = "out_of_range"
)

// Validator accumulates field errors. The zero value is ready to use.
type Validator struct {
	fields []apperr.FieldError
}

// Add records a failure for field with a reason code.
func (v *Validator) Add(field, reason string) {
	v.fields = append(v.fields, apperr.FieldError{Field: field, Reason: reason})
}

// Check records a failure when ok is false.
func (v *Validator) Check(ok bool, field, reason string) {
	if !ok {
		v.Add(field, reason)
	}
}

// Required fails when value is empty after trimming whitespace.
func (v *Validator) Required(field, value string) {
	v.Check(strings.TrimSpace(value) != "", field, ReasonRequired)
}

// MaxLen fails when value has more than max characters (runes).
func (v *Validator) MaxLen(field, value string, max int) {
	v.Check(utf8.RuneCountInString(value) <= max, field, ReasonTooLong)
}

// MinLen fails when value has fewer than min characters (runes).
func (v *Validator) MinLen(field, value string, min int) {
	v.Check(utf8.RuneCountInString(value) >= min, field, ReasonTooShort)
}

// OneOf fails when value is not in allowed.
func (v *Validator) OneOf(field, value string, allowed ...string) {
	v.Check(slices.Contains(allowed, value), field, ReasonInvalidValue)
}

// Valid reports whether no failures have been recorded.
func (v *Validator) Valid() bool { return len(v.fields) == 0 }

// Err returns nil when valid, otherwise a *apperr.ValidationError.
func (v *Validator) Err() error {
	if v.Valid() {
		return nil
	}
	return &apperr.ValidationError{Fields: slices.Clone(v.fields)}
}
