package session

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/config"
	"github.com/sakibcoolz/USI/internal/ids"
)

// Access token types. A token of one type is never accepted where the other
// is expected (ADR 0004).
const (
	TypeTenantAccess   = "tenant_access"
	TypePlatformAccess = "platform_access"
)

// clockSkew tolerates small clock differences between API replicas.
const clockSkew = 30 * time.Second

// Claims are the access-token claims.
//
//	iss  issuer (JWT_ISSUER)          aud  audience (JWT_AUDIENCE)
//	sub  user ID                      iat  issued at
//	exp  expiry                       sid  session ID
//	tid  tenant ID (tenant tokens)    token_type  tenant_access | platform_access
type Claims struct {
	jwt.RegisteredClaims
	TokenType string `json:"token_type"`
	SessionID string `json:"sid"`
	TenantID  string `json:"tid,omitempty"`
}

// AccessTokens signs and verifies access tokens with one Ed25519 key.
type AccessTokens struct {
	key      ed25519.PrivateKey
	public   ed25519.PublicKey
	keyID    string
	issuer   string
	audience string
	ttl      time.Duration
	now      func() time.Time
	parser   *jwt.Parser
}

// NewAccessTokens returns a signer and verifier. now is the clock; pass time.Now
// outside tests.
func NewAccessTokens(cfg config.Auth, now func() time.Time) (*AccessTokens, error) {
	if len(cfg.SigningKey) != ed25519.PrivateKeySize {
		return nil, errors.New("session: signing key is not an Ed25519 private key")
	}
	pub := cfg.SigningKey.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	t := &AccessTokens{
		key:      cfg.SigningKey,
		public:   pub,
		keyID:    base64.RawURLEncoding.EncodeToString(sum[:12]),
		issuer:   cfg.Issuer,
		audience: cfg.Audience,
		ttl:      cfg.AccessTokenTTL,
		now:      now,
	}
	t.parser = jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithIssuer(cfg.Issuer),
		jwt.WithAudience(cfg.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(clockSkew),
		jwt.WithTimeFunc(now),
	)
	return t, nil
}

// TTL is the access-token lifetime.
func (t *AccessTokens) TTL() time.Duration { return t.ttl }

// Issue signs an access token.
func (t *AccessTokens) Issue(tokenType, userID, tenantID, sessionID string) (string, error) {
	now := t.now()
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    t.issuer,
			Subject:   userID,
			Audience:  jwt.ClaimStrings{t.audience},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(t.ttl)),
		},
		TokenType: tokenType,
		SessionID: sessionID,
		TenantID:  tenantID,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = t.keyID
	signed, err := tok.SignedString(t.key)
	if err != nil {
		return "", fmt.Errorf("sign access token: %w", err)
	}
	return signed, nil
}

// Verify checks the signature, algorithm, key ID, issuer, audience, expiry
// and claim shape. It returns apperr.ErrTokenExpired for an expired but
// otherwise valid token and apperr.ErrInvalidCredentials for anything else.
func (t *AccessTokens) Verify(raw string) (Claims, error) {
	var c Claims
	_, err := t.parser.ParseWithClaims(raw, &c, func(tok *jwt.Token) (any, error) {
		if kid, _ := tok.Header["kid"].(string); kid != t.keyID {
			return nil, errors.New("unknown key ID")
		}
		return t.public, nil
	})
	switch {
	case errors.Is(err, jwt.ErrTokenExpired):
		// The parser checks expiry only after the signature verifies.
		return Claims{}, apperr.ErrTokenExpired
	case err != nil:
		return Claims{}, apperr.ErrInvalidCredentials
	}

	ok := ids.IsUUID(c.Subject) && ids.IsUUID(c.SessionID)
	switch c.TokenType {
	case TypeTenantAccess:
		ok = ok && ids.IsUUID(c.TenantID)
	case TypePlatformAccess:
		ok = ok && c.TenantID == ""
	default:
		ok = false
	}
	if !ok {
		return Claims{}, apperr.ErrInvalidCredentials
	}
	return c, nil
}
