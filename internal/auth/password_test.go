package auth_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/auth"
	"github.com/sakibcoolz/USI/internal/validate"
)

func TestBcryptHasher(t *testing.T) {
	h, err := auth.NewBcryptHasher(bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	const pw = "correct-horse-battery"
	hash, err := h.Hash(context.Background(), pw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(hash, pw) || bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) != nil {
		t.Fatalf("hash %q does not verify or contains the password", hash)
	}
	other, _ := h.Hash(context.Background(), pw)
	if other == hash {
		t.Fatal("hashes of the same password must differ (salt)")
	}
}

func TestNewBcryptHasherRejectsBadCost(t *testing.T) {
	for _, cost := range []int{bcrypt.MinCost - 1, bcrypt.MaxCost + 1} {
		if _, err := auth.NewBcryptHasher(cost); err == nil {
			t.Errorf("cost %d accepted", cost)
		}
	}
}

func TestValidatePassword(t *testing.T) {
	tests := []struct {
		name, password, want string
	}{
		{name: "valid", password: "correct-horse-battery"},
		{name: "exactly minimum", password: strings.Repeat("a", 12)},
		{name: "exactly maximum bytes", password: strings.Repeat("a", 72)},
		{name: "empty", password: "", want: validate.ReasonRequired},
		{name: "too short", password: "short-pw", want: validate.ReasonTooShort},
		{name: "too long for bcrypt", password: strings.Repeat("a", 73), want: validate.ReasonTooLong},
		{name: "multibyte counted by runes for minimum", password: strings.Repeat("é", 11), want: validate.ReasonTooShort},
		{name: "invalid utf-8", password: "abcdefghijk\xff", want: validate.ReasonInvalidFormat},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v validate.Validator
			auth.ValidatePassword(&v, "password", tt.password)
			err := v.Err()
			if tt.want == "" {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
				return
			}
			var verr *apperr.ValidationError
			if !errors.As(err, &verr) || verr.Fields[0].Reason != tt.want {
				t.Fatalf("err = %v, want reason %s", err, tt.want)
			}
		})
	}
}
