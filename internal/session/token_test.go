package session

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/config"
)

const (
	tUser    = "20000000-0000-7000-8000-000000000001"
	tTenant  = "10000000-0000-7000-8000-000000000001"
	tSession = "50000000-0000-7000-8000-000000000001"
)

func testAuth(seed byte) config.Auth {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed
	}
	return config.Auth{
		Issuer: "usi", Audience: "usi-api",
		SigningKey:     ed25519.NewKeyFromSeed(s),
		AccessTokenTTL: 10 * time.Minute, RefreshTokenTTL: time.Hour,
	}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestTokens(t *testing.T, cfg config.Auth, c *clock) *AccessTokens {
	t.Helper()
	tok, err := NewAccessTokens(cfg, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestIssueAndVerify(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}
	tok := newTestTokens(t, testAuth(1), c)

	raw, err := tok.Issue(TypeTenantAccess, tUser, tTenant, tSession)
	if err != nil {
		t.Fatal(err)
	}
	got, err := tok.Verify(raw)
	if err != nil {
		t.Fatalf("Verify() = %v", err)
	}
	if got.Subject != tUser || got.TenantID != tTenant || got.SessionID != tSession || got.TokenType != TypeTenantAccess {
		t.Fatalf("claims = %+v", got)
	}
	if got.Issuer != "usi" || len(got.Audience) != 1 || got.Audience[0] != "usi-api" {
		t.Fatalf("iss/aud = %q/%v", got.Issuer, got.Audience)
	}
	if exp := got.ExpiresAt.Time; !exp.Equal(c.t.Add(10 * time.Minute)) {
		t.Fatalf("exp = %v", exp)
	}

	platform, err := tok.Issue(TypePlatformAccess, tUser, "", tSession)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := tok.Verify(platform); err != nil || got.TokenType != TypePlatformAccess {
		t.Fatalf("Verify(platform) = %+v, %v", got, err)
	}
}

func TestVerifyExpiry(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}
	tok := newTestTokens(t, testAuth(1), c)
	raw, _ := tok.Issue(TypeTenantAccess, tUser, tTenant, tSession)

	c.t = c.t.Add(10*time.Minute + clockSkew - time.Second)
	if _, err := tok.Verify(raw); err != nil {
		t.Fatalf("within skew: %v", err)
	}
	c.t = c.t.Add(2 * time.Second)
	if _, err := tok.Verify(raw); !errors.Is(err, apperr.ErrTokenExpired) {
		t.Fatalf("after expiry: %v, want ErrTokenExpired", err)
	}

	// An expired token with a bad signature is invalid, not expired.
	other := newTestTokens(t, testAuth(2), &clock{t: c.t.Add(-time.Hour)})
	forged, _ := other.Issue(TypeTenantAccess, tUser, tTenant, tSession)
	if _, err := tok.Verify(forged); !errors.Is(err, apperr.ErrInvalidCredentials) {
		t.Fatalf("expired forgery: %v, want ErrInvalidCredentials", err)
	}

	// Issued in the future beyond the skew.
	future := newTestTokens(t, testAuth(1), &clock{t: c.t.Add(time.Hour)})
	early, _ := future.Issue(TypeTenantAccess, tUser, tTenant, tSession)
	if _, err := tok.Verify(early); !errors.Is(err, apperr.ErrInvalidCredentials) {
		t.Fatalf("future iat: %v, want ErrInvalidCredentials", err)
	}
}

func sign(t *testing.T, method jwt.SigningMethod, key any, header map[string]any, claims jwt.Claims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	for k, v := range header {
		tok.Header[k] = v
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVerifyRejects(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cfg := testAuth(1)
	tok := newTestTokens(t, cfg, &clock{t: now})
	kid := map[string]any{"kid": tok.keyID}
	good := func() Claims {
		return Claims{
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: "usi", Subject: tUser, Audience: jwt.ClaimStrings{"usi-api"},
				IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
			},
			TokenType: TypeTenantAccess, SessionID: tSession, TenantID: tTenant,
		}
	}
	with := func(f func(*Claims)) Claims { c := good(); f(&c); return c }
	pub := cfg.SigningKey.Public().(ed25519.PublicKey)

	valid := sign(t, jwt.SigningMethodEdDSA, cfg.SigningKey, kid, good())
	if _, err := tok.Verify(valid); err != nil {
		t.Fatalf("control token rejected: %v", err)
	}
	parts := strings.Split(valid, ".")

	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT","kid":"` + tok.keyID + `"}`))

	tests := map[string]string{
		"empty":                 "",
		"garbage":               "not.a.jwt",
		"alg none":              noneHeader + "." + parts[1] + ".",
		"HS256 with public key": sign(t, jwt.SigningMethodHS256, []byte(pub), kid, good()),
		"other ed25519 key":     sign(t, jwt.SigningMethodEdDSA, testAuth(9).SigningKey, kid, good()),
		"tampered payload":      parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"x"}`)) + "." + parts[2],
		"tampered signature":    parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2])),
		"unknown kid":           sign(t, jwt.SigningMethodEdDSA, cfg.SigningKey, map[string]any{"kid": "other"}, good()),
		"missing kid":           sign(t, jwt.SigningMethodEdDSA, cfg.SigningKey, nil, good()),
		"wrong issuer":          sign(t, jwt.SigningMethodEdDSA, cfg.SigningKey, kid, with(func(c *Claims) { c.Issuer = "evil" })),
		"wrong audience":        sign(t, jwt.SigningMethodEdDSA, cfg.SigningKey, kid, with(func(c *Claims) { c.Audience = jwt.ClaimStrings{"other"} })),
		"no expiry":             sign(t, jwt.SigningMethodEdDSA, cfg.SigningKey, kid, with(func(c *Claims) { c.ExpiresAt = nil })),
		"unknown type":          sign(t, jwt.SigningMethodEdDSA, cfg.SigningKey, kid, with(func(c *Claims) { c.TokenType = "refresh" })),
		"missing type":          sign(t, jwt.SigningMethodEdDSA, cfg.SigningKey, kid, with(func(c *Claims) { c.TokenType = "" })),
		"tenant without tid":    sign(t, jwt.SigningMethodEdDSA, cfg.SigningKey, kid, with(func(c *Claims) { c.TenantID = "" })),
		"platform with tid":     sign(t, jwt.SigningMethodEdDSA, cfg.SigningKey, kid, with(func(c *Claims) { c.TokenType = TypePlatformAccess })),
		"malformed subject":     sign(t, jwt.SigningMethodEdDSA, cfg.SigningKey, kid, with(func(c *Claims) { c.Subject = "alice" })),
		"missing session":       sign(t, jwt.SigningMethodEdDSA, cfg.SigningKey, kid, with(func(c *Claims) { c.SessionID = "" })),
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := tok.Verify(raw); !errors.Is(err, apperr.ErrInvalidCredentials) {
				t.Fatalf("Verify() = %v, want ErrInvalidCredentials", err)
			}
		})
	}
}

func TestNewAccessTokensRequiresKey(t *testing.T) {
	if _, err := NewAccessTokens(config.Auth{}, time.Now); err == nil {
		t.Fatal("NewAccessTokens() without a key succeeded")
	}
}

func TestRefreshTokenFormat(t *testing.T) {
	tok, digest := newRefreshToken(tenantRefreshPrefix)
	if !strings.HasPrefix(tok, "usi_rt_") || len(digest) != 32 {
		t.Fatalf("token %q digest %d bytes", tok, len(digest))
	}
	got, ok := refreshDigest(tenantRefreshPrefix, tok)
	if !ok || string(got) != string(digest) {
		t.Fatal("digest does not round-trip")
	}
	if _, ok := refreshDigest(platformRefreshPrefix, tok); ok {
		t.Fatal("tenant token accepted as a platform token")
	}
	ptok, _ := newRefreshToken(platformRefreshPrefix)
	if _, ok := refreshDigest(tenantRefreshPrefix, ptok); ok {
		t.Fatal("platform token accepted as a tenant token")
	}
	for _, bad := range []string{"", "usi_rt_", "usi_rt_short", tok + "x", tok[:len(tok)-1] + "!"} {
		if _, ok := refreshDigest(tenantRefreshPrefix, bad); ok {
			t.Errorf("refreshDigest(%q) accepted", bad)
		}
	}
	other, _ := newRefreshToken(tenantRefreshPrefix)
	if other == tok {
		t.Fatal("two refresh tokens are equal")
	}
}
