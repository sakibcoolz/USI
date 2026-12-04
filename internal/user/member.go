package user

import (
	"regexp"
	"strings"
	"time"

	"github.com/sakibcoolz/USI/internal/auth"
	"github.com/sakibcoolz/USI/internal/validate"
)

// Membership statuses.
const (
	StatusActive   = "active"
	StatusInactive = "inactive"
)

// MaxEmailLen matches users_email_format.
const MaxEmailLen = 254

var emailPattern = regexp.MustCompile(`^[^@\s]+@[^@\s]+$`)

// Member is a person's membership in one tenant, with the identity's email.
type Member struct {
	ID        string // membership ID
	UserID    string // global identity ID
	Email     string
	Status    string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// CreateInput adds a person to the principal's tenant.
type CreateInput struct {
	Email    string
	Password string
	// Status defaults to active.
	Status string
}

// ListFilter narrows a member listing. Empty fields do not filter.
type ListFilter struct {
	Status      string
	EmailPrefix string
}

// NormalizeEmail returns the canonical stored form of an email address.
func NormalizeEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// ValidateEmail records failures for a normalized email on field.
func ValidateEmail(v *validate.Validator, field, email string) {
	switch {
	case email == "":
		v.Add(field, validate.ReasonRequired)
	case len(email) > MaxEmailLen:
		v.Add(field, validate.ReasonTooLong)
	case !emailPattern.MatchString(email):
		v.Add(field, validate.ReasonInvalidFormat)
	}
}

func validateStatus(v *validate.Validator, status string) {
	v.OneOf("status", status, StatusActive, StatusInactive)
}

func (in CreateInput) normalized() CreateInput {
	in.Email = NormalizeEmail(in.Email)
	if in.Status == "" {
		in.Status = StatusActive
	}
	return in
}

func (in CreateInput) validate() error {
	var v validate.Validator
	ValidateEmail(&v, "email", in.Email)
	auth.ValidatePassword(&v, "password", in.Password)
	validateStatus(&v, in.Status)
	return v.Err()
}

func (f ListFilter) normalized() ListFilter {
	f.EmailPrefix = NormalizeEmail(f.EmailPrefix)
	return f
}

func (f ListFilter) validate() error {
	var v validate.Validator
	if f.Status != "" {
		validateStatus(&v, f.Status)
	}
	v.MaxLen("email", f.EmailPrefix, MaxEmailLen)
	return v.Err()
}
