package session

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

// Refresh tokens are opaque: a kind prefix plus 32 random bytes in
// unpadded base64url. The prefix lets secret scanners recognize them and
// makes a tenant token unusable on the platform endpoint and vice versa
// before any database lookup. Only the SHA-256 digest of the whole string
// is stored.
const (
	tenantRefreshPrefix   = "usi_rt_"
	platformRefreshPrefix = "usi_prt_"
	refreshEntropyBytes   = 32
)

var refreshBodyLen = base64.RawURLEncoding.EncodedLen(refreshEntropyBytes)

func newRefreshToken(prefix string) (token string, digest []byte) {
	var b [refreshEntropyBytes]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails.
	token = prefix + base64.RawURLEncoding.EncodeToString(b[:])
	sum := sha256.Sum256([]byte(token))
	return token, sum[:]
}

// refreshDigest returns the digest of token when it has the expected prefix
// and shape.
func refreshDigest(prefix, token string) ([]byte, bool) {
	body, ok := strings.CutPrefix(token, prefix)
	if !ok || len(body) != refreshBodyLen {
		return nil, false
	}
	if _, err := base64.RawURLEncoding.DecodeString(body); err != nil {
		return nil, false
	}
	sum := sha256.Sum256([]byte(token))
	return sum[:], true
}
