package auth

import (
	"context"
	"errors"
	"fmt"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	"github.com/sakibcoolz/USI/internal/validate"
)

// Password length limits. bcrypt ignores bytes beyond 72, so longer
// passwords are rejected instead of being silently truncated.
const (
	MinPasswordRunes = 12
	MaxPasswordBytes = 72
)

// Hasher turns a plaintext password into a stored hash.
type Hasher interface {
	Hash(ctx context.Context, password string) (string, error)
}

// Comparer checks a plaintext password against a stored hash.
type Comparer interface {
	Compare(hash, password string) bool
}

// BcryptHasher hashes with bcrypt at a fixed cost.
type BcryptHasher struct {
	cost int
}

// NewBcryptHasher returns a hasher. cost must be within bcrypt's limits.
func NewBcryptHasher(cost int) (*BcryptHasher, error) {
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		return nil, fmt.Errorf("auth: bcrypt cost %d outside %d..%d", cost, bcrypt.MinCost, bcrypt.MaxCost)
	}
	return &BcryptHasher{cost: cost}, nil
}

// Hash returns the bcrypt hash of password. It never includes the password
// in errors.
func (h *BcryptHasher) Hash(_ context.Context, password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), h.cost)
	if err != nil {
		return "", errors.New("auth: hash password failed")
	}
	return string(b), nil
}

// ValidatePassword records failures for a new password on field.
func ValidatePassword(v *validate.Validator, field, password string) {
	switch {
	case password == "":
		v.Add(field, validate.ReasonRequired)
	case utf8.RuneCountInString(password) < MinPasswordRunes:
		v.Add(field, validate.ReasonTooShort)
	case len(password) > MaxPasswordBytes:
		v.Add(field, validate.ReasonTooLong)
	case !utf8.ValidString(password):
		v.Add(field, validate.ReasonInvalidFormat)
	}
}

// Compare reports whether password matches hash. bcrypt compares in
// constant time. A password over MaxPasswordBytes never matches, because
// bcrypt would otherwise ignore its tail.
func (h *BcryptHasher) Compare(hash, password string) bool {
	if len(password) > MaxPasswordBytes {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}
