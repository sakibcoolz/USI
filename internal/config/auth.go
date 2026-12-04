package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Token lifetime bounds. Access tokens stay short because they are bearer
// credentials; refresh sessions are bounded so a stolen refresh token cannot
// live forever.
const (
	MinAccessTokenTTL  = time.Minute
	MaxAccessTokenTTL  = 15 * time.Minute
	MinRefreshTokenTTL = time.Hour
	MaxRefreshTokenTTL = 30 * 24 * time.Hour
)

// Auth is the token configuration. Only the API loads it; usi-migrate does
// not need signing material.
type Auth struct {
	Issuer          string
	Audience        string
	SigningKey      ed25519.PrivateKey
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
}

// String never prints the key.
func (a Auth) String() string {
	return fmt.Sprintf("Auth{Issuer:%q Audience:%q SigningKey:%s AccessTokenTTL:%s RefreshTokenTTL:%s}",
		a.Issuer, a.Audience, redacted, a.AccessTokenTTL, a.RefreshTokenTTL)
}

// GoString never prints the key.
func (a Auth) GoString() string { return a.String() }

// LoadAuth reads and validates token configuration. JWT_SIGNING_KEY is the
// base64 encoding of a 32-byte Ed25519 seed (for example
// `openssl rand -base64 32`). Error messages never include the key.
func LoadAuth(lookup LookupFunc) (Auth, error) {
	l := loader{lookup: lookup}
	a := Auth{
		Issuer:          l.str("JWT_ISSUER", "usi"),
		Audience:        l.str("JWT_AUDIENCE", "usi-api"),
		AccessTokenTTL:  l.duration("ACCESS_TOKEN_TTL", 10*time.Minute),
		RefreshTokenTTL: l.duration("REFRESH_TOKEN_TTL", 7*24*time.Hour),
	}

	const keyName = "JWT_SIGNING_KEY"
	if raw, ok := l.raw(keyName); !ok {
		l.fail(keyName, "is required (base64 of 32 random bytes, e.g. `openssl rand -base64 32`)")
	} else if seed, err := decodeSeed(raw); err != nil {
		l.fail(keyName, err.Error())
	} else {
		a.SigningKey = ed25519.NewKeyFromSeed(seed)
	}

	if strings.ContainsAny(a.Issuer, " \t") || a.Issuer == "" {
		l.fail("JWT_ISSUER", "must be a non-empty string without spaces")
	}
	if strings.ContainsAny(a.Audience, " \t") || a.Audience == "" {
		l.fail("JWT_AUDIENCE", "must be a non-empty string without spaces")
	}
	if a.AccessTokenTTL < MinAccessTokenTTL || a.AccessTokenTTL > MaxAccessTokenTTL {
		l.fail("ACCESS_TOKEN_TTL", fmt.Sprintf("must be between %s and %s", MinAccessTokenTTL, MaxAccessTokenTTL))
	}
	if a.RefreshTokenTTL < MinRefreshTokenTTL || a.RefreshTokenTTL > MaxRefreshTokenTTL {
		l.fail("REFRESH_TOKEN_TTL", fmt.Sprintf("must be between %s and %s", MinRefreshTokenTTL, MaxRefreshTokenTTL))
	}

	if err := errors.Join(l.errs...); err != nil {
		return Auth{}, fmt.Errorf("invalid configuration: %w", err)
	}
	return a, nil
}

func decodeSeed(raw string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(raw); err == nil {
			if len(b) != ed25519.SeedSize {
				return nil, fmt.Errorf("must decode to %d bytes", ed25519.SeedSize)
			}
			return b, nil
		}
	}
	return nil, errors.New("must be base64")
}
