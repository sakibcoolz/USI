package tenant

import (
	"regexp"
	"strings"
	"time"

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

// CreateInput is a platform request to create a tenant.
type CreateInput struct {
	Code string
	Name string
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
	return CreateInput{Code: strings.TrimSpace(in.Code), Name: strings.TrimSpace(in.Name)}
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
	return v.Err()
}

func (f ListFilter) validate() error {
	var v validate.Validator
	if f.Status != "" {
		v.OneOf("status", f.Status, StatusActive, StatusSuspended)
	}
	return v.Err()
}
