// Package session authenticates email/password identities and manages
// tenant and platform sessions: login, refresh-token rotation, logout and
// per-request verification of access tokens (ADR 0004).
package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/auth"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/principal"
	"github.com/sakibcoolz/USI/internal/user"
	"github.com/sakibcoolz/USI/internal/validate"
)

// Revocation reasons, matching the sessions and platform_sessions CHECKs.
const (
	reasonLogout       = "logout"
	reasonRefreshReuse = "refresh_reuse"
)

// Input bounds. Anything longer cannot match a stored value, so it fails
// like any wrong credential instead of reaching the database or bcrypt.
const (
	maxEmailLen      = user.MaxEmailLen
	maxTenantCodeLen = 63
)

// Store is the persistence the service needs.
type Store interface {
	FindTenantLogin(ctx context.Context, ex database.Executor, tenantCode, email string) (TenantLogin, error)
	FindPlatformLogin(ctx context.Context, ex database.Executor, email string) (PlatformLogin, error)
	CreateTenantSession(ctx context.Context, ex database.Executor, l TenantLogin, digest []byte, expiresAt time.Time) (string, error)
	CreatePlatformSession(ctx context.Context, ex database.Executor, userID string, digest []byte, expiresAt time.Time) (string, error)
	LockTenantRefresh(ctx context.Context, ex database.Executor, digest []byte) (RefreshState, error)
	LockPlatformRefresh(ctx context.Context, ex database.Executor, digest []byte) (RefreshState, error)
	RotateTenantRefresh(ctx context.Context, ex database.Executor, st RefreshState, digest []byte) error
	RotatePlatformRefresh(ctx context.Context, ex database.Executor, st RefreshState, digest []byte) error
	RevokeTenantSession(ctx context.Context, ex database.Executor, tenantID, sessionID, reason string) error
	RevokePlatformSession(ctx context.Context, ex database.Executor, sessionID, reason string) error
	ActiveTenantSession(ctx context.Context, ex database.Executor, tenantID, sessionID, userID string, now time.Time) (string, error)
	ActivePlatformSession(ctx context.Context, ex database.Executor, sessionID, userID string, now time.Time) error
	// TenantPermissions returns the sorted union of permission keys granted
	// by the membership's live roles (ADR 0005).
	TenantPermissions(ctx context.Context, ex database.Executor, tenantID, membershipID string) ([]string, error)
}

// Passwords hashes and compares passwords.
type Passwords interface {
	auth.Hasher
	auth.Comparer
}

// Tokens is the issued credential set.
type Tokens struct {
	AccessToken      string
	ExpiresIn        time.Duration
	RefreshToken     string
	RefreshExpiresAt time.Time
	SessionID        string
	UserID           string
	TenantID         string // empty for platform tokens
	MembershipID     string // empty for platform tokens
}

// Service implements login, refresh, logout and verification.
type Service struct {
	pool       database.Pool
	store      Store
	passwords  Passwords
	tokens     *AccessTokens
	refreshTTL time.Duration
	now        func() time.Time
	// dummyHash is compared when no identity matches, so a login for an
	// unknown email costs the same bcrypt work as a wrong password.
	dummyHash string
}

// NewService returns a Service. refreshTTL is the absolute session lifetime.
func NewService(ctx context.Context, pool database.Pool, store Store, passwords Passwords, tokens *AccessTokens, refreshTTL time.Duration, now func() time.Time) (*Service, error) {
	if pool == nil || store == nil || passwords == nil || tokens == nil || now == nil {
		return nil, errors.New("session: missing dependency")
	}
	var b [24]byte
	_, _ = rand.Read(b[:])
	dummy, err := passwords.Hash(ctx, hex.EncodeToString(b[:]))
	if err != nil {
		return nil, err
	}
	return &Service{pool: pool, store: store, passwords: passwords, tokens: tokens,
		refreshTTL: refreshTTL, now: now, dummyHash: dummy}, nil
}

// LoginInput is a tenant login request.
type LoginInput struct {
	TenantCode string
	Email      string
	Password   string
}

// Login verifies credentials and opens a session in the tenant named by
// TenantCode. Every failure after input validation is
// apperr.ErrInvalidCredentials, so callers cannot tell an unknown email, a
// wrong password, a missing membership or an inactive tenant apart.
func (s *Service) Login(ctx context.Context, in LoginInput) (Tokens, error) {
	var v validate.Validator
	v.Required("tenant_code", in.TenantCode)
	v.Required("email", in.Email)
	v.Required("password", in.Password)
	if err := v.Err(); err != nil {
		return Tokens{}, err
	}
	email := user.NormalizeEmail(in.Email)
	if len(email) > maxEmailLen || len(in.TenantCode) > maxTenantCodeLen {
		s.burn(in.Password)
		return Tokens{}, apperr.ErrInvalidCredentials
	}

	l, err := s.store.FindTenantLogin(ctx, s.pool, in.TenantCode, email)
	switch {
	case errors.Is(err, apperr.ErrNotFound):
		s.burn(in.Password)
		return Tokens{}, apperr.ErrInvalidCredentials
	case err != nil:
		return Tokens{}, err
	}
	if !s.passwords.Compare(l.PasswordHash, in.Password) {
		return Tokens{}, apperr.ErrInvalidCredentials
	}
	if !l.UserActive || l.TenantID == "" || !l.TenantActive || l.MembershipID == "" || !l.MembershipActive {
		return Tokens{}, apperr.ErrInvalidCredentials
	}

	refresh, digest := newRefreshToken(tenantRefreshPrefix)
	expiresAt := s.now().Add(s.refreshTTL)
	sessionID, err := s.store.CreateTenantSession(ctx, s.pool, l, digest, expiresAt)
	if err != nil {
		return Tokens{}, err
	}
	return s.issue(TypeTenantAccess, l.UserID, l.TenantID, l.MembershipID, sessionID, refresh, expiresAt)
}

// PlatformLoginInput is a platform login request.
type PlatformLoginInput struct {
	Email    string
	Password string
}

// PlatformLogin verifies credentials of a platform administrator and opens a
// platform session. Every failure is apperr.ErrInvalidCredentials.
func (s *Service) PlatformLogin(ctx context.Context, in PlatformLoginInput) (Tokens, error) {
	var v validate.Validator
	v.Required("email", in.Email)
	v.Required("password", in.Password)
	if err := v.Err(); err != nil {
		return Tokens{}, err
	}
	email := user.NormalizeEmail(in.Email)
	if len(email) > maxEmailLen {
		s.burn(in.Password)
		return Tokens{}, apperr.ErrInvalidCredentials
	}

	l, err := s.store.FindPlatformLogin(ctx, s.pool, email)
	switch {
	case errors.Is(err, apperr.ErrNotFound):
		s.burn(in.Password)
		return Tokens{}, apperr.ErrInvalidCredentials
	case err != nil:
		return Tokens{}, err
	}
	if !s.passwords.Compare(l.PasswordHash, in.Password) || !l.UserActive || !l.PlatformAdmin {
		return Tokens{}, apperr.ErrInvalidCredentials
	}

	refresh, digest := newRefreshToken(platformRefreshPrefix)
	expiresAt := s.now().Add(s.refreshTTL)
	sessionID, err := s.store.CreatePlatformSession(ctx, s.pool, l.UserID, digest, expiresAt)
	if err != nil {
		return Tokens{}, err
	}
	return s.issue(TypePlatformAccess, l.UserID, "", "", sessionID, refresh, expiresAt)
}

// Refresh rotates a tenant refresh token. The tenant comes only from the
// stored session.
func (s *Service) Refresh(ctx context.Context, refreshToken string) (Tokens, error) {
	if err := requireToken(refreshToken); err != nil {
		return Tokens{}, err
	}
	digest, ok := refreshDigest(tenantRefreshPrefix, refreshToken)
	if !ok {
		return Tokens{}, apperr.ErrInvalidCredentials
	}
	next, nextDigest := newRefreshToken(tenantRefreshPrefix)

	var st RefreshState
	outcome, err := s.rotate(ctx, func(ex database.Executor) (error, error) {
		var err error
		st, err = s.store.LockTenantRefresh(ctx, ex, digest)
		if err != nil {
			return nil, err
		}
		if verdict := s.judge(st); verdict != nil {
			if st.Rotated && !st.SessionRevoked {
				return verdict, s.store.RevokeTenantSession(ctx, ex, st.TenantID, st.SessionID, reasonRefreshReuse)
			}
			return verdict, nil
		}
		return nil, s.store.RotateTenantRefresh(ctx, ex, st, nextDigest)
	})
	if err != nil {
		return Tokens{}, err
	}
	if outcome != nil {
		return Tokens{}, outcome
	}
	return s.issue(TypeTenantAccess, st.UserID, st.TenantID, st.MembershipID, st.SessionID, next, st.ExpiresAt)
}

// PlatformRefresh rotates a platform refresh token.
func (s *Service) PlatformRefresh(ctx context.Context, refreshToken string) (Tokens, error) {
	if err := requireToken(refreshToken); err != nil {
		return Tokens{}, err
	}
	digest, ok := refreshDigest(platformRefreshPrefix, refreshToken)
	if !ok {
		return Tokens{}, apperr.ErrInvalidCredentials
	}
	next, nextDigest := newRefreshToken(platformRefreshPrefix)

	var st RefreshState
	outcome, err := s.rotate(ctx, func(ex database.Executor) (error, error) {
		var err error
		st, err = s.store.LockPlatformRefresh(ctx, ex, digest)
		if err != nil {
			return nil, err
		}
		if verdict := s.judge(st); verdict != nil {
			if st.Rotated && !st.SessionRevoked {
				return verdict, s.store.RevokePlatformSession(ctx, ex, st.SessionID, reasonRefreshReuse)
			}
			return verdict, nil
		}
		return nil, s.store.RotatePlatformRefresh(ctx, ex, st, nextDigest)
	})
	if err != nil {
		return Tokens{}, err
	}
	if outcome != nil {
		return Tokens{}, outcome
	}
	return s.issue(TypePlatformAccess, st.UserID, "", "", st.SessionID, next, st.ExpiresAt)
}

// rotate runs step in a transaction. step returns a verdict (a refusal to
// report after commit, so a reuse revocation persists) and an error (which
// rolls back). An unknown token is reported as invalid credentials.
func (s *Service) rotate(ctx context.Context, step func(ex database.Executor) (verdict, err error)) (error, error) {
	var verdict error
	err := s.pool.InTx(ctx, func(ex database.Executor) error {
		var err error
		verdict, err = step(ex)
		return err
	})
	if errors.Is(err, apperr.ErrNotFound) {
		return apperr.ErrInvalidCredentials, nil
	}
	return verdict, err
}

// judge decides whether a locked refresh token may be rotated.
func (s *Service) judge(st RefreshState) error {
	switch {
	case st.Rotated:
		// Reuse: someone presented a consumed token. The caller revokes.
		return apperr.ErrSessionRevoked
	case st.SessionRevoked:
		return apperr.ErrSessionRevoked
	case !s.now().Before(st.ExpiresAt):
		return apperr.ErrTokenExpired
	case !st.Active:
		return apperr.ErrSessionRevoked
	}
	return nil
}

// Logout revokes the caller's tenant session.
func (s *Service) Logout(ctx context.Context, p principal.Principal) error {
	if err := p.RequireTenantSession(); err != nil {
		return err
	}
	return s.store.RevokeTenantSession(ctx, s.pool, p.TenantID, p.SessionID, reasonLogout)
}

// PlatformLogout revokes the caller's platform session.
func (s *Service) PlatformLogout(ctx context.Context, p principal.Principal) error {
	if err := p.RequirePlatformAdmin(); err != nil {
		return err
	}
	if p.SessionID == "" {
		return apperr.ErrPermissionDenied
	}
	return s.store.RevokePlatformSession(ctx, s.pool, p.SessionID, reasonLogout)
}

// Verify turns an access token into a principal. It checks the token, then
// that its session is live and its user, membership and tenant (or platform
// grant) are active, so revocation takes effect on the next request.
//
// Tenant principals carry no permissions until role resolution arrives
// (Phases 5 and 6); tenant routes other than logout answer 403 until then.
func (s *Service) Verify(ctx context.Context, accessToken string) (principal.Principal, error) {
	c, err := s.tokens.Verify(accessToken)
	if err != nil {
		return principal.Principal{}, err
	}
	now := s.now()
	switch c.TokenType {
	case TypeTenantAccess:
		membershipID, err := s.store.ActiveTenantSession(ctx, s.pool, c.TenantID, c.SessionID, c.Subject, now)
		if errors.Is(err, apperr.ErrNotFound) {
			return principal.Principal{}, apperr.ErrSessionRevoked
		}
		if err != nil {
			return principal.Principal{}, err
		}
		// Resolved on every request, so grant and assignment changes apply
		// to tokens already issued (ADR 0005).
		perms, err := s.store.TenantPermissions(ctx, s.pool, c.TenantID, membershipID)
		if err != nil {
			return principal.Principal{}, err
		}
		p := principal.ForTenant(c.Subject, c.TenantID, membershipID, perms...)
		p.SessionID = c.SessionID
		return p, nil
	default: // TypePlatformAccess; Verify rejects every other type.
		err := s.store.ActivePlatformSession(ctx, s.pool, c.SessionID, c.Subject, now)
		if errors.Is(err, apperr.ErrNotFound) {
			return principal.Principal{}, apperr.ErrSessionRevoked
		}
		if err != nil {
			return principal.Principal{}, err
		}
		p := principal.ForPlatformAdmin(c.Subject)
		p.SessionID = c.SessionID
		return p, nil
	}
}

func (s *Service) issue(tokenType, userID, tenantID, membershipID, sessionID, refresh string, refreshExpiresAt time.Time) (Tokens, error) {
	access, err := s.tokens.Issue(tokenType, userID, tenantID, sessionID)
	if err != nil {
		return Tokens{}, err
	}
	return Tokens{
		AccessToken:      access,
		ExpiresIn:        s.tokens.TTL(),
		RefreshToken:     refresh,
		RefreshExpiresAt: refreshExpiresAt,
		SessionID:        sessionID,
		UserID:           userID,
		TenantID:         tenantID,
		MembershipID:     membershipID,
	}, nil
}

// burn spends the same bcrypt work as a real comparison.
func (s *Service) burn(password string) {
	_ = s.passwords.Compare(s.dummyHash, password)
}

func requireToken(token string) error {
	var v validate.Validator
	v.Required("refresh_token", token)
	return v.Err()
}
