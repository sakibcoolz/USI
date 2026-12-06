package rbac

import (
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sakibcoolz/USI/internal/validate"
)

// Limits, matching roles_name_length and the OpenAPI schemas.
const (
	MaxRoleNameLen        = 100
	MaxRoleDescriptionLen = 500
	// SystemRoleName is the name given to every tenant's system role.
	SystemRoleName = "Administrator"
)

var keyPattern = regexp.MustCompile(`^[a-z][a-z_]*:[a-z][a-z_]*$`)

// Role is a tenant role.
type Role struct {
	ID          string
	Name        string
	Description string
	IsSystem    bool
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Permission is a catalog entry.
type Permission struct {
	ID          string
	Key         string
	Description string
}

// CreateRoleInput is a new role.
type CreateRoleInput struct {
	Name        string
	Description string
}

// UpdateRoleInput changes a role. Nil fields are left unchanged.
type UpdateRoleInput struct {
	Name        *string
	Description *string
}

func (in CreateRoleInput) normalized() CreateRoleInput {
	in.Name = strings.TrimSpace(in.Name)
	in.Description = strings.TrimSpace(in.Description)
	return in
}

func (in CreateRoleInput) validate() error {
	var v validate.Validator
	validateName(&v, in.Name)
	validateDescription(&v, in.Description)
	return v.Err()
}

func (in UpdateRoleInput) normalized() UpdateRoleInput {
	if in.Name != nil {
		n := strings.TrimSpace(*in.Name)
		in.Name = &n
	}
	if in.Description != nil {
		d := strings.TrimSpace(*in.Description)
		in.Description = &d
	}
	return in
}

func (in UpdateRoleInput) validate() error {
	var v validate.Validator
	if in.Name == nil && in.Description == nil {
		v.Add("name", validate.ReasonRequired)
	}
	if in.Name != nil {
		validateName(&v, *in.Name)
	}
	if in.Description != nil {
		validateDescription(&v, *in.Description)
	}
	return v.Err()
}

func validateName(v *validate.Validator, name string) {
	switch {
	case name == "":
		v.Add("name", validate.ReasonRequired)
	case utf8.RuneCountInString(name) > MaxRoleNameLen:
		v.Add("name", validate.ReasonTooLong)
	}
}

func validateDescription(v *validate.Validator, d string) {
	if utf8.RuneCountInString(d) > MaxRoleDescriptionLen {
		v.Add("description", validate.ReasonTooLong)
	}
}

// ValidKey reports whether key has the resource:action shape.
func ValidKey(key string) bool { return keyPattern.MatchString(key) }

// fields names the fields an update sets, for audit metadata.
func (in UpdateRoleInput) fields() []string {
	var out []string
	if in.Name != nil {
		out = append(out, "name")
	}
	if in.Description != nil {
		out = append(out, "description")
	}
	return out
}
