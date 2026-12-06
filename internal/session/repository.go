package session

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/rbac"
)

// TenantLogin is everything login needs to decide, read in one query. The
// tenant and membership fields are empty when the tenant code is unknown or
// the user has no live membership in it.
type TenantLogin struct {
	UserID           string
	PasswordHash     string
	UserActive       bool
	TenantID         string
	TenantActive     bool
	MembershipID     string
	MembershipActive bool
}

// PlatformLogin is everything platform login needs.
type PlatformLogin struct {
	UserID        string
	PasswordHash  string
	UserActive    bool
	PlatformAdmin bool
}

// RefreshState is a locked refresh token with the state of everything it
// depends on.
type RefreshState struct {
	TokenID        string
	TenantID       string // empty for platform tokens
	SessionID      string
	UserID         string
	MembershipID   string // empty for platform tokens
	Rotated        bool
	ExpiresAt      time.Time
	SessionRevoked bool
	// Active is true when the user, and the membership and tenant or the
	// platform grant, are all still active.
	Active bool
}

// Repository holds the session SQL. It is stateless; every method takes the
// executor the service chose (pool or transaction).
type Repository struct{}

// FindTenantLogin looks up the identity by normalized email and its live
// membership in the tenant with code. It returns apperr.ErrNotFound when no
// identity has the email.
func (Repository) FindTenantLogin(ctx context.Context, ex database.Executor, tenantCode, email string) (TenantLogin, error) {
	var (
		l                  TenantLogin
		tenantID, memberID sql.NullString
		tenantOK, memberOK sql.NullBool
	)
	err := ex.QueryRowContext(ctx, `
		SELECT u.id, u.password_hash, u.status = 'active',
		       t.id, t.status = 'active',
		       tu.id, tu.status = 'active'
		FROM users u
		LEFT JOIN tenants t ON t.code = $1
		LEFT JOIN tenant_users tu
		       ON tu.tenant_id = t.id AND tu.user_id = u.id AND tu.deleted_at IS NULL
		WHERE u.email = $2`, tenantCode, email).
		Scan(&l.UserID, &l.PasswordHash, &l.UserActive, &tenantID, &tenantOK, &memberID, &memberOK)
	if errors.Is(err, sql.ErrNoRows) {
		return TenantLogin{}, apperr.ErrNotFound
	}
	if err != nil {
		return TenantLogin{}, fmt.Errorf("find tenant login: %w", err)
	}
	l.TenantID, l.TenantActive = tenantID.String, tenantOK.Bool
	l.MembershipID, l.MembershipActive = memberID.String, memberOK.Bool
	return l, nil
}

// FindPlatformLogin looks up the identity by normalized email and whether
// it holds a platform grant.
func (Repository) FindPlatformLogin(ctx context.Context, ex database.Executor, email string) (PlatformLogin, error) {
	var l PlatformLogin
	err := ex.QueryRowContext(ctx, `
		SELECT u.id, u.password_hash, u.status = 'active',
		       EXISTS (SELECT 1 FROM platform_admins pa WHERE pa.user_id = u.id)
		FROM users u
		WHERE u.email = $1`, email).
		Scan(&l.UserID, &l.PasswordHash, &l.UserActive, &l.PlatformAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		return PlatformLogin{}, apperr.ErrNotFound
	}
	if err != nil {
		return PlatformLogin{}, fmt.Errorf("find platform login: %w", err)
	}
	return l, nil
}

// CreateTenantSession inserts a session and its first refresh token.
func (Repository) CreateTenantSession(ctx context.Context, ex database.Executor, l TenantLogin, digest []byte, expiresAt time.Time) (string, error) {
	var id string
	err := ex.QueryRowContext(ctx, `
		WITH s AS (
			INSERT INTO sessions (tenant_id, user_id, tenant_user_id, expires_at)
			VALUES ($1, $2, $3, $4)
			RETURNING tenant_id, id, expires_at
		), rt AS (
			INSERT INTO refresh_tokens (tenant_id, session_id, token_hash, expires_at)
			SELECT tenant_id, id, $5, expires_at FROM s
		)
		SELECT id FROM s`, l.TenantID, l.UserID, l.MembershipID, expiresAt, digest).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("create session: %w", err)
	}
	return id, nil
}

// CreatePlatformSession inserts a platform session and its first refresh
// token.
func (Repository) CreatePlatformSession(ctx context.Context, ex database.Executor, userID string, digest []byte, expiresAt time.Time) (string, error) {
	var id string
	err := ex.QueryRowContext(ctx, `
		WITH s AS (
			INSERT INTO platform_sessions (user_id, expires_at)
			VALUES ($1, $2)
			RETURNING id, expires_at
		), rt AS (
			INSERT INTO platform_refresh_tokens (session_id, token_hash, expires_at)
			SELECT id, $3, expires_at FROM s
		)
		SELECT id FROM s`, userID, expiresAt, digest).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("create platform session: %w", err)
	}
	return id, nil
}

// LockTenantRefresh locks the refresh token with digest and its session
// (FOR UPDATE), so concurrent refreshes of one session serialize. A waiting
// transaction re-reads the row after the winner commits and sees it rotated.
func (Repository) LockTenantRefresh(ctx context.Context, ex database.Executor, digest []byte) (RefreshState, error) {
	var st RefreshState
	err := ex.QueryRowContext(ctx, `
		SELECT rt.id, rt.tenant_id, rt.session_id, s.user_id, s.tenant_user_id,
		       rt.rotated_at IS NOT NULL, rt.expires_at, s.revoked_at IS NOT NULL,
		       u.status = 'active' AND tu.status = 'active' AND tu.deleted_at IS NULL AND t.status = 'active'
		FROM refresh_tokens rt
		JOIN sessions s      ON s.tenant_id = rt.tenant_id AND s.id = rt.session_id
		JOIN users u         ON u.id = s.user_id
		JOIN tenant_users tu ON tu.tenant_id = s.tenant_id AND tu.id = s.tenant_user_id
		JOIN tenants t       ON t.id = s.tenant_id
		WHERE rt.token_hash = $1
		FOR UPDATE OF rt, s`, digest).
		Scan(&st.TokenID, &st.TenantID, &st.SessionID, &st.UserID, &st.MembershipID,
			&st.Rotated, &st.ExpiresAt, &st.SessionRevoked, &st.Active)
	if errors.Is(err, sql.ErrNoRows) {
		return RefreshState{}, apperr.ErrNotFound
	}
	if err != nil {
		return RefreshState{}, fmt.Errorf("lock refresh token: %w", err)
	}
	return st, nil
}

// LockPlatformRefresh is LockTenantRefresh for platform tokens.
func (Repository) LockPlatformRefresh(ctx context.Context, ex database.Executor, digest []byte) (RefreshState, error) {
	var st RefreshState
	err := ex.QueryRowContext(ctx, `
		SELECT rt.id, rt.session_id, s.user_id,
		       rt.rotated_at IS NOT NULL, rt.expires_at, s.revoked_at IS NOT NULL,
		       u.status = 'active' AND EXISTS (SELECT 1 FROM platform_admins pa WHERE pa.user_id = s.user_id)
		FROM platform_refresh_tokens rt
		JOIN platform_sessions s ON s.id = rt.session_id
		JOIN users u             ON u.id = s.user_id
		WHERE rt.token_hash = $1
		FOR UPDATE OF rt, s`, digest).
		Scan(&st.TokenID, &st.SessionID, &st.UserID,
			&st.Rotated, &st.ExpiresAt, &st.SessionRevoked, &st.Active)
	if errors.Is(err, sql.ErrNoRows) {
		return RefreshState{}, apperr.ErrNotFound
	}
	if err != nil {
		return RefreshState{}, fmt.Errorf("lock platform refresh token: %w", err)
	}
	return st, nil
}

// RotateTenantRefresh marks the presented token rotated and inserts its
// replacement, which keeps the session's absolute expiry.
func (Repository) RotateTenantRefresh(ctx context.Context, ex database.Executor, st RefreshState, digest []byte) error {
	res, err := ex.ExecContext(ctx, `
		WITH used AS (
			UPDATE refresh_tokens SET rotated_at = now()
			WHERE tenant_id = $1 AND id = $2 AND rotated_at IS NULL
			RETURNING tenant_id, session_id, expires_at
		), touched AS (
			UPDATE sessions SET last_used_at = now()
			WHERE tenant_id = $1 AND id = $3
		)
		INSERT INTO refresh_tokens (tenant_id, session_id, token_hash, expires_at)
		SELECT tenant_id, session_id, $4, expires_at FROM used`,
		st.TenantID, st.TokenID, st.SessionID, digest)
	if err != nil {
		return fmt.Errorf("rotate refresh token: %w", err)
	}
	return requireOne(res, "rotate refresh token")
}

// RotatePlatformRefresh is RotateTenantRefresh for platform tokens.
func (Repository) RotatePlatformRefresh(ctx context.Context, ex database.Executor, st RefreshState, digest []byte) error {
	res, err := ex.ExecContext(ctx, `
		WITH used AS (
			UPDATE platform_refresh_tokens SET rotated_at = now()
			WHERE id = $1 AND rotated_at IS NULL
			RETURNING session_id, expires_at
		), touched AS (
			UPDATE platform_sessions SET last_used_at = now() WHERE id = $2
		)
		INSERT INTO platform_refresh_tokens (session_id, token_hash, expires_at)
		SELECT session_id, $3, expires_at FROM used`,
		st.TokenID, st.SessionID, digest)
	if err != nil {
		return fmt.Errorf("rotate platform refresh token: %w", err)
	}
	return requireOne(res, "rotate platform refresh token")
}

// RevokeTenantSession revokes a live session. Revoking a revoked session is
// a no-op that keeps the first reason.
func (Repository) RevokeTenantSession(ctx context.Context, ex database.Executor, tenantID, sessionID, reason string) error {
	_, err := ex.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = now(), revoked_reason = $3
		WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL`, tenantID, sessionID, reason)
	if err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}
	return nil
}

// RevokePlatformSession is RevokeTenantSession for platform sessions.
func (Repository) RevokePlatformSession(ctx context.Context, ex database.Executor, sessionID, reason string) error {
	_, err := ex.ExecContext(ctx, `
		UPDATE platform_sessions SET revoked_at = now(), revoked_reason = $2
		WHERE id = $1 AND revoked_at IS NULL`, sessionID, reason)
	if err != nil {
		return fmt.Errorf("revoke platform session: %w", err)
	}
	return nil
}

// ActiveTenantSession returns the membership ID and the tenant's current
// authz_version when the session is live and its user, membership and
// tenant are active. Otherwise it returns apperr.ErrNotFound. It runs on
// every authenticated tenant request.
func (Repository) ActiveTenantSession(ctx context.Context, ex database.Executor, tenantID, sessionID, userID string, now time.Time) (string, int64, error) {
	var (
		membershipID string
		version      int64
	)
	err := ex.QueryRowContext(ctx, `
		SELECT s.tenant_user_id, t.authz_version
		FROM sessions s
		JOIN users u         ON u.id = s.user_id
		JOIN tenant_users tu ON tu.tenant_id = s.tenant_id AND tu.id = s.tenant_user_id
		JOIN tenants t       ON t.id = s.tenant_id
		WHERE s.tenant_id = $1 AND s.id = $2 AND s.user_id = $3
		  AND s.revoked_at IS NULL AND s.expires_at > $4
		  AND u.status = 'active'
		  AND tu.status = 'active' AND tu.deleted_at IS NULL
		  AND t.status = 'active'`, tenantID, sessionID, userID, now).Scan(&membershipID, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, apperr.ErrNotFound
	}
	if err != nil {
		return "", 0, fmt.Errorf("check session: %w", err)
	}
	return membershipID, version, nil
}

// TenantPermissions delegates to rbac.Repository.EffectivePermissions.
func (Repository) TenantPermissions(ctx context.Context, ex database.Executor, tenantID, membershipID string) ([]string, error) {
	return rbac.Repository{}.EffectivePermissions(ctx, ex, tenantID, membershipID)
}

// ActivePlatformSession returns nil when the platform session is live, the
// user is active and still holds a platform grant.
func (Repository) ActivePlatformSession(ctx context.Context, ex database.Executor, sessionID, userID string, now time.Time) error {
	var one int
	err := ex.QueryRowContext(ctx, `
		SELECT 1
		FROM platform_sessions s
		JOIN users u           ON u.id = s.user_id
		JOIN platform_admins pa ON pa.user_id = s.user_id
		WHERE s.id = $1 AND s.user_id = $2
		  AND s.revoked_at IS NULL AND s.expires_at > $3
		  AND u.status = 'active'`, sessionID, userID, now).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return apperr.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("check platform session: %w", err)
	}
	return nil
}

func requireOne(res sql.Result, op string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if n != 1 {
		return fmt.Errorf("%s: %d rows affected, want 1", op, n)
	}
	return nil
}
