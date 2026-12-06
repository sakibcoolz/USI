package tenant

import (
	"regexp"
	"strings"
	"time"

	"github.com/sakibcoolz/USI/internal/auth"
	"github.com/sakibcoolz/USI/internal/user"
	"github.com/sakibcoolz/USI/internal/validate"
)

// Tenant statuses.
const (
	StatusActive    = "active"
	StatusSuspended = "suspended"
)

// Field limits, matching migrations/0001_tenants_users.sql.
const (
	MaxCodeLen = 63
	MaxNameLen = 200
)

var codePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// Tenant is an organization.
type Tenant struct {
	ID        string
	Code      string
	Name      string
	Status    string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// CreateInput is a platform request to create a tenant and its first
// administrator (ADR 0005).
type CreateInput struct {
	Code  string
	Name  string
	Admin AdminInput
}

// AdminInput identifies the tenant's first administrator. An existing
// identity keeps its password; Password is then only validated.
type AdminInput struct {
	Email    string
	Password string
}

// ListFilter narrows a platform tenant listing. Empty fields do not filter.
type ListFilter struct {
	Status string
}

func validateName(v *validate.Validator, name string) {
	v.Required("name", name)
	v.MaxLen("name", name, MaxNameLen)
}

func (in CreateInput) normalized() CreateInput {
	return CreateInput{
		Code:  strings.TrimSpace(in.Code),
		Name:  strings.TrimSpace(in.Name),
		Admin: AdminInput{Email: user.NormalizeEmail(in.Admin.Email), Password: in.Admin.Password},
	}
}

func (in CreateInput) validate() error {
	var v validate.Validator
	switch {
	case in.Code == "":
		v.Add("code", validate.ReasonRequired)
	case len(in.Code) > MaxCodeLen:
		v.Add("code", validate.ReasonTooLong)
	case !codePattern.MatchString(in.Code):
		v.Add("code", validate.ReasonInvalidFormat)
	}
	validateName(&v, in.Name)
	user.ValidateEmail(&v, "admin.email", in.Admin.Email)
	auth.ValidatePassword(&v, "admin.password", in.Admin.Password)
	return v.Err()
}

func (f ListFilter) validate() error {
	var v validate.Validator
	if f.Status != "" {
		v.OneOf("status", f.Status, StatusActive, StatusSuspended)
	}
	return v.Err()
}
