//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/sakibcoolz/USI/internal/audit"
	"github.com/sakibcoolz/USI/internal/auth"
	"github.com/sakibcoolz/USI/internal/config"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
	"github.com/sakibcoolz/USI/internal/platformadmin"
	"github.com/sakibcoolz/USI/internal/rbac"
	"github.com/sakibcoolz/USI/internal/session"
	"github.com/sakibcoolz/USI/internal/tenant"
	"github.com/sakibcoolz/USI/internal/user"
)

const devPassword = "usi-dev-password"

func authConfig(seed byte) config.Auth {
	s := bytes.Repeat([]byte{seed}, ed25519.SeedSize)
	return config.Auth{
		Issuer: "usi", Audience: "usi-api",
		SigningKey:     ed25519.NewKeyFromSeed(s),
		AccessTokenTTL: 10 * time.Minute, RefreshTokenTTL: 24 * time.Hour,
	}
}

// authAPI is the production wiring (cmd/api newHandler) over a test
// database, with an adjustable clock.
type authAPI struct {
	t       *testing.T
	db      *sql.DB
	handler http.Handler
	tokens  *session.AccessTokens
	routes  []httpx.Route
}

func newAuthAPI(t *testing.T, db *sql.DB, now func() time.Time) *authAPI {
	t.Helper()
	return newReplica(t, db, now, replicaOptions{cacheSize: 1000})
}

// replicaOptions vary one API replica. Every replica shares db, as
// production replicas share PostgreSQL, but keeps its own permission cache.
type replicaOptions struct {
	cacheSize int
	limits    *session.Limits
}

// newReplica builds one API replica over db.
func newReplica(t *testing.T, db *sql.DB, now func() time.Time, opts replicaOptions) *authAPI {
	t.Helper()
	pool := database.SQLPool{DB: db}
	hasher, err := auth.NewBcryptHasher(4)
	if err != nil {
		t.Fatal(err)
	}
	// Seeded hashes use cost 12, which takes seconds per login under -race.
	// Re-hash the documented development password at the minimum cost.
	fast, err := hasher.Hash(context.Background(), devPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(context.Background(), `UPDATE users SET password_hash = $1`, fast); err != nil {
		t.Fatal(err)
	}
	cfg := authConfig(7)
	tokens, err := session.NewAccessTokens(cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	auditLog := audit.Repository{}
	sessions, err := session.NewService(context.Background(), pool, session.Repository{}, hasher, tokens, cfg.RefreshTokenTTL, now,
		auditLog, session.NewLRUCache(opts.cacheSize))
	if err != nil {
		t.Fatal(err)
	}
	tenants, err := tenant.NewService(pool, tenant.Repository{}, hasher, auditLog)
	if err != nil {
		t.Fatal(err)
	}
	users, err := user.NewService(pool, user.Repository{}, hasher, auditLog)
	if err != nil {
		t.Fatal(err)
	}
	sh := session.NewHandler(sessions)
	if opts.limits != nil {
		sh.WithLimits(*opts.limits)
	}
	rt := &httpx.Router{Authenticate: sh.Authenticate}
	sh.Routes(rt)
	tenant.NewHandler(tenants).Routes(rt)
	user.NewHandler(users).Routes(rt)
	roles, err := rbac.NewService(pool, rbac.Repository{}, auditLog)
	if err != nil {
		t.Fatal(err)
	}
	rbac.NewHandler(roles).Routes(rt)
	audits, err := audit.NewService(pool, auditLog)
	if err != nil {
		t.Fatal(err)
	}
	audit.NewHandler(audits).Routes(rt)
	// The same middleware chain as cmd/api, so error bodies carry request IDs.
	h := httpx.Chain(rt.Handler(), httpx.WithRequestID(slog.New(slog.DiscardHandler)), httpx.WithAccessLog, httpx.WithRecovery)
	return &authAPI{t: t, db: db, handler: h, tokens: tokens, routes: rt.Routes()}
}

type tokenBody struct {
	TokenType    string `json:"token_type"`
	AccessToken  string `json:"access_token"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	SessionID    string `json:"session_id"`
	UserID       string `json:"user_id"`
	TenantID     string `json:"tenant_id"`
	MembershipID string `json:"membership_id"`
}

type authResponse struct {
	Status int
	Header http.Header
	Body   []byte
	Data   json.RawMessage `json:"data"`
	Error  struct {
		Code string `json:"code"`
	} `json:"error"`
}

func (a *authAPI) do(method, path, bearer string, body any) authResponse {
	a.t.Helper()
	// A []byte body is sent as is, so tests can send malformed JSON.
	raw, isRaw := body.([]byte)
	if body != nil && !isRaw {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			a.t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	a.handler.ServeHTTP(rec, req)
	res := authResponse{Status: rec.Code, Header: rec.Header(), Body: rec.Body.Bytes()}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			a.t.Fatalf("%s %s: decode %q: %v", method, path, rec.Body.String(), err)
		}
	}
	return res
}

func (a *authAPI) expect(res authResponse, status int, code string) {
	a.t.Helper()
	if res.Status != status || res.Error.Code != code {
		a.t.Fatalf("response = %d %q, want %d %q", res.Status, res.Error.Code, status, code)
	}
}

func (a *authAPI) login(code, email string) tokenBody {
	a.t.Helper()
	res := a.do(http.MethodPost, "/api/v1/auth/login", "", map[string]any{"tenant_code": code, "email": email, "password": devPassword})
	if res.Status != http.StatusOK {
		a.t.Fatalf("login %s@%s = %d %s", email, code, res.Status, res.Error.Code)
	}
	return decode[tokenBody](a.t, res.Data)
}

func (a *authAPI) platformLogin(email string) tokenBody {
	a.t.Helper()
	res := a.do(http.MethodPost, "/api/v1/platform/auth/login", "", map[string]any{"email": email, "password": devPassword})
	if res.Status != http.StatusOK {
		a.t.Fatalf("platform login %s = %d %s", email, res.Status, res.Error.Code)
	}
	return decode[tokenBody](a.t, res.Data)
}

func (a *authAPI) sessionRevokedReason(table, id string) string {
	a.t.Helper()
	var reason sql.NullString
	// table is a fixed identifier chosen by the test, never input.
	if err := a.db.QueryRowContext(context.Background(), "SELECT revoked_reason FROM "+table+" WHERE id = $1", id).Scan(&reason); err != nil {
		a.t.Fatal(err)
	}
	return reason.String
}

func (a *authAPI) exec(query string, args ...any) {
	a.t.Helper()
	if _, err := a.db.ExecContext(context.Background(), query, args...); err != nil {
		a.t.Fatal(err)
	}
}

func TestLoginIssuesTenantBoundCredentials(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)

	res := a.do(http.MethodPost, "/api/v1/auth/login", "", map[string]any{"tenant_code": "acme", "email": " ALICE@example.com", "password": devPassword})
	if res.Status != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("login = %d, Cache-Control %q", res.Status, res.Header.Get("Cache-Control"))
	}
	tok := decode[tokenBody](t, res.Data)
	if tok.TokenType != "Bearer" || tok.ExpiresIn != 600 || tok.TenantID != tenantAcme || tok.MembershipID != memberAliceAcme || tok.UserID != userAlice {
		t.Fatalf("tokens = %+v", tok)
	}
	claims, err := a.tokens.Verify(tok.AccessToken)
	if err != nil || claims.TenantID != tenantAcme || claims.SessionID != tok.SessionID || claims.Subject != userAlice {
		t.Fatalf("claims = %+v, %v", claims, err)
	}

	// Only the digest is stored.
	var stored []byte
	if err := a.db.QueryRowContext(context.Background(),
		`SELECT token_hash FROM refresh_tokens WHERE session_id = $1`, tok.SessionID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(tok.RefreshToken))
	if !bytes.Equal(stored, sum[:]) {
		t.Fatal("stored refresh token is not the SHA-256 of the issued token")
	}

	// The same identity signs in to its other tenant with a separate session.
	globex := a.login("globex", "alice@example.com")
	if globex.TenantID != tenantGlobex || globex.SessionID == tok.SessionID {
		t.Fatalf("globex tokens = %+v", globex)
	}

	// Permissions come from alice's roles in acme (ADR 0005).
	if res := a.do(http.MethodGet, "/api/v1/tenant", tok.AccessToken, nil); res.Status != http.StatusOK {
		t.Fatalf("GET /api/v1/tenant = %d %s, want 200", res.Status, res.Error.Code)
	}
	if res := a.do(http.MethodPost, "/api/v1/auth/logout", tok.AccessToken, nil); res.Status != http.StatusNoContent {
		t.Fatalf("logout = %d %s", res.Status, res.Error.Code)
	}
	if r := a.sessionRevokedReason("sessions", tok.SessionID); r != "logout" {
		t.Fatalf("revoked_reason = %q", r)
	}
	a.expect(a.do(http.MethodPost, "/api/v1/auth/logout", tok.AccessToken, nil), http.StatusUnauthorized, "session_revoked")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": tok.RefreshToken}), http.StatusUnauthorized, "session_revoked")
	if r := a.sessionRevokedReason("sessions", globex.SessionID); r != "" {
		t.Fatalf("logging out of acme revoked the globex session (%q)", r)
	}
}

func TestIncorrectCredentials(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	a.exec(`UPDATE tenant_users SET status = 'inactive' WHERE id = $1`, memberBobAcme)

	for _, tt := range []struct {
		name string
		body map[string]any
	}{
		{"wrong password", map[string]any{"tenant_code": "acme", "email": "alice@example.com", "password": "wrong-password"}},
		{"unknown email", map[string]any{"tenant_code": "acme", "email": "nobody@example.com", "password": devPassword}},
		{"unknown tenant", map[string]any{"tenant_code": "initech", "email": "alice@example.com", "password": devPassword}},
		{"not a member", map[string]any{"tenant_code": "globex", "email": "bob@example.com", "password": devPassword}},
		{"inactive membership", map[string]any{"tenant_code": "acme", "email": "bob@example.com", "password": devPassword}},
		{"platform admin has no tenant", map[string]any{"tenant_code": "acme", "email": "ops@example.com", "password": devPassword}},
		{"password over 72 bytes", map[string]any{"tenant_code": "acme", "email": "alice@example.com", "password": devPassword + string(bytes.Repeat([]byte("x"), 80))}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a.expect(a.do(http.MethodPost, "/api/v1/auth/login", "", tt.body), http.StatusUnauthorized, "invalid_credentials")
		})
	}
	for _, tt := range []struct {
		name string
		body map[string]any
	}{
		{"tenant member", map[string]any{"email": "alice@example.com", "password": devPassword}},
		{"wrong password", map[string]any{"email": "ops@example.com", "password": "wrong-password"}},
	} {
		t.Run("platform "+tt.name, func(t *testing.T) {
			a.expect(a.do(http.MethodPost, "/api/v1/platform/auth/login", "", tt.body), http.StatusUnauthorized, "invalid_credentials")
		})
	}
	a.expect(a.do(http.MethodPost, "/api/v1/auth/login", "", map[string]any{"email": "alice@example.com"}), http.StatusUnprocessableEntity, "validation_failed")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/login", "", map[string]any{"tenant_code": "acme", "email": "alice@example.com", "password": devPassword, "tenant_id": tenantGlobex}), http.StatusBadRequest, "invalid_json")

	var n int
	if err := a.db.QueryRowContext(context.Background(), `SELECT (SELECT count(*) FROM sessions) + (SELECT count(*) FROM platform_sessions)`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("failed logins created %d sessions (%v)", n, err)
	}
}

func TestExpiredAndInvalidTokens(t *testing.T) {
	db := seededDB(t)
	a := newAuthAPI(t, db, time.Now)
	tok := a.login("acme", "alice@example.com")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/logout", "", nil), http.StatusUnauthorized, "authentication_required")

	// Access token issued 11 minutes ago with the same key.
	past := newAuthAPI(t, db, func() time.Time { return time.Now().Add(-11 * time.Minute) })
	stale, err := past.tokens.Issue(session.TypeTenantAccess, userAlice, tenantAcme, tok.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	res := a.do(http.MethodPost, "/api/v1/auth/logout", stale, nil)
	a.expect(res, http.StatusUnauthorized, "token_expired")
	if res.Header.Get("WWW-Authenticate") == "" {
		t.Fatal("401 without WWW-Authenticate")
	}

	// A token signed by another key, and a tampered one.
	other, err := session.NewAccessTokens(authConfig(8), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	forged, _ := other.Issue(session.TypeTenantAccess, userAlice, tenantAcme, tok.SessionID)
	a.expect(a.do(http.MethodPost, "/api/v1/auth/logout", forged, nil), http.StatusUnauthorized, "invalid_credentials")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/logout", tok.AccessToken+"x", nil), http.StatusUnauthorized, "invalid_credentials")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/logout", "not-a-jwt", nil), http.StatusUnauthorized, "invalid_credentials")

	// A validly signed token whose tenant does not match its session is
	// refused by the per-request session check.
	mismatched, _ := a.tokens.Issue(session.TypeTenantAccess, userAlice, tenantGlobex, tok.SessionID)
	a.expect(a.do(http.MethodPost, "/api/v1/auth/logout", mismatched, nil), http.StatusUnauthorized, "session_revoked")

	if r := a.sessionRevokedReason("sessions", tok.SessionID); r != "" {
		t.Fatalf("rejected tokens changed the session: %q", r)
	}

	// An expired refresh token: the session ends 24h after login.
	future := newAuthAPI(t, db, func() time.Time { return time.Now().Add(25 * time.Hour) })
	future.expect(future.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": tok.RefreshToken}), http.StatusUnauthorized, "token_expired")
	// The expiry check did not consume the token.
	if res := a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": tok.RefreshToken}); res.Status != http.StatusOK {
		t.Fatalf("refresh after a refused expired attempt = %d %s", res.Status, res.Error.Code)
	}
}

func TestSuspendedTenantAndInactiveMembership(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	ops := a.platformLogin("ops@example.com")
	alice := a.login("acme", "alice@example.com")
	bob := a.login("acme", "bob@example.com")
	aliceGlobex := a.login("globex", "alice@example.com")

	// Suspension through the real platform route.
	if res := a.do(http.MethodPost, "/api/v1/platform/tenants/"+tenantAcme+"/suspend", ops.AccessToken, nil); res.Status != http.StatusOK {
		t.Fatalf("suspend = %d %s", res.Status, res.Error.Code)
	}
	a.expect(a.do(http.MethodPost, "/api/v1/auth/logout", alice.AccessToken, nil), http.StatusUnauthorized, "session_revoked")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": alice.RefreshToken}), http.StatusUnauthorized, "session_revoked")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/login", "", map[string]any{"tenant_code": "acme", "email": "alice@example.com", "password": devPassword}), http.StatusUnauthorized, "invalid_credentials")
	if r := a.sessionRevokedReason("sessions", alice.SessionID); r != "tenant_suspended" {
		t.Fatalf("acme session revoked_reason = %q", r)
	}
	// The other tenant is unaffected.
	if res := a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": aliceGlobex.RefreshToken}); res.Status != http.StatusOK {
		t.Fatalf("globex refresh = %d %s", res.Status, res.Error.Code)
	}

	// Reactivation does not resurrect revoked sessions; a new login works.
	if res := a.do(http.MethodPost, "/api/v1/platform/tenants/"+tenantAcme+"/reactivate", ops.AccessToken, nil); res.Status != http.StatusOK {
		t.Fatalf("reactivate = %d", res.Status)
	}
	a.expect(a.do(http.MethodPost, "/api/v1/auth/logout", bob.AccessToken, nil), http.StatusUnauthorized, "session_revoked")
	bob = a.login("acme", "bob@example.com")

	// A membership made inactive without revocation is refused on the next
	// request by the per-request check.
	a.exec(`UPDATE tenant_users SET status = 'inactive' WHERE id = $1`, memberBobAcme)
	a.expect(a.do(http.MethodPost, "/api/v1/auth/logout", bob.AccessToken, nil), http.StatusUnauthorized, "session_revoked")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": bob.RefreshToken}), http.StatusUnauthorized, "session_revoked")

	// A disabled identity is refused everywhere.
	a.exec(`UPDATE users SET status = 'disabled' WHERE id = $1`, userAlice)
	a.expect(a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": aliceGlobex.RefreshToken}), http.StatusUnauthorized, "session_revoked")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/login", "", map[string]any{"tenant_code": "globex", "email": "alice@example.com", "password": devPassword}), http.StatusUnauthorized, "invalid_credentials")
}

func TestConcurrentRefresh(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	tok := a.login("acme", "alice@example.com")

	const racers = 8
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		statuses = map[int]int{}
		codes    = map[string]int{}
		start    = make(chan struct{})
	)
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res := a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": tok.RefreshToken})
			mu.Lock()
			statuses[res.Status]++
			codes[res.Error.Code]++
			mu.Unlock()
		}()
	}
	close(start)
	wg.Wait()

	if statuses[http.StatusOK] != 1 || statuses[http.StatusUnauthorized] != racers-1 {
		t.Fatalf("statuses = %v, want exactly one 200 and the rest 401", statuses)
	}
	if statuses[http.StatusUnauthorized] != codes["session_revoked"] {
		t.Fatalf("refusal codes = %v, want all session_revoked", codes)
	}
	// Any second presentation of the same token is reuse, which revokes the
	// session, including the winner's new tokens.
	if r := a.sessionRevokedReason("sessions", tok.SessionID); r != "refresh_reuse" {
		t.Fatalf("revoked_reason = %q, want refresh_reuse", r)
	}
	var unrotated int
	if err := a.db.QueryRowContext(context.Background(),
		`SELECT count(*) FROM refresh_tokens WHERE session_id = $1 AND rotated_at IS NULL`, tok.SessionID).Scan(&unrotated); err != nil || unrotated > 1 {
		t.Fatalf("unrotated tokens = %d (%v), want at most 1", unrotated, err)
	}
}

func TestRefreshRotationAndReuse(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	first := a.login("acme", "alice@example.com")

	res := a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": first.RefreshToken})
	if res.Status != http.StatusOK {
		t.Fatalf("refresh = %d %s", res.Status, res.Error.Code)
	}
	second := decode[tokenBody](t, res.Data)
	if second.SessionID != first.SessionID || second.RefreshToken == first.RefreshToken || second.TenantID != tenantAcme {
		t.Fatalf("rotated = %+v", second)
	}
	if res := a.do(http.MethodPost, "/api/v1/auth/logout", second.AccessToken, nil); res.Status != http.StatusNoContent {
		// Logout proves the new access token is accepted; log back in below.
		t.Fatalf("logout with rotated token = %d", res.Status)
	}

	third := a.login("acme", "alice@example.com")
	next := decode[tokenBody](t, a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": third.RefreshToken}).Data)
	// Replaying the consumed token revokes the session and the new token.
	a.expect(a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": third.RefreshToken}), http.StatusUnauthorized, "session_revoked")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": next.RefreshToken}), http.StatusUnauthorized, "session_revoked")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/logout", next.AccessToken, nil), http.StatusUnauthorized, "session_revoked")
	if r := a.sessionRevokedReason("sessions", third.SessionID); r != "refresh_reuse" {
		t.Fatalf("revoked_reason = %q", r)
	}
}

// TestRefreshNeverCrossesTenants: a refresh credential for one tenant must
// never mint credentials for another.
func TestRefreshNeverCrossesTenants(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	acme := a.login("acme", "alice@example.com")
	globex := a.login("globex", "alice@example.com")

	// The request cannot name a tenant.
	a.expect(a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": acme.RefreshToken, "tenant_code": "globex"}), http.StatusBadRequest, "invalid_json")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": acme.RefreshToken, "tenant_id": tenantGlobex}), http.StatusBadRequest, "invalid_json")

	for _, tc := range []struct {
		tok        tokenBody
		wantTenant string
		wantMember string
	}{
		{acme, tenantAcme, memberAliceAcme},
		{globex, tenantGlobex, memberAliceGlobex},
	} {
		res := a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": tc.tok.RefreshToken})
		got := decode[tokenBody](t, res.Data)
		claims, err := a.tokens.Verify(got.AccessToken)
		if err != nil || got.TenantID != tc.wantTenant || claims.TenantID != tc.wantTenant || got.MembershipID != tc.wantMember || got.SessionID != tc.tok.SessionID {
			t.Fatalf("refresh of %s session = %+v (claims %+v, %v)", tc.wantTenant, got, claims, err)
		}
	}

	// Tenant and platform refresh tokens are not interchangeable.
	ops := a.platformLogin("ops@example.com")
	a.expect(a.do(http.MethodPost, "/api/v1/platform/auth/refresh", "", map[string]any{"refresh_token": globex.RefreshToken}), http.StatusUnauthorized, "invalid_credentials")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": ops.RefreshToken}), http.StatusUnauthorized, "invalid_credentials")
}

func TestPlatformSessions(t *testing.T) {
	db := seededDB(t)
	a := newAuthAPI(t, db, time.Now)
	ops := a.platformLogin("OPS@example.com")
	if ops.TenantID != "" || ops.MembershipID != "" {
		t.Fatalf("platform tokens carry a tenant: %+v", ops)
	}
	alice := a.login("acme", "alice@example.com")

	if res := a.do(http.MethodGet, "/api/v1/platform/tenants", ops.AccessToken, nil); res.Status != http.StatusOK {
		t.Fatalf("list tenants = %d %s", res.Status, res.Error.Code)
	}
	// Token types are never interchangeable.
	a.expect(a.do(http.MethodGet, "/api/v1/platform/tenants", alice.AccessToken, nil), http.StatusForbidden, "permission_denied")
	a.expect(a.do(http.MethodPost, "/api/v1/platform/auth/logout", alice.AccessToken, nil), http.StatusForbidden, "permission_denied")
	a.expect(a.do(http.MethodGet, "/api/v1/users", ops.AccessToken, nil), http.StatusForbidden, "permission_denied")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/logout", ops.AccessToken, nil), http.StatusForbidden, "permission_denied")

	// Rotation.
	res := a.do(http.MethodPost, "/api/v1/platform/auth/refresh", "", map[string]any{"refresh_token": ops.RefreshToken})
	if res.Status != http.StatusOK {
		t.Fatalf("platform refresh = %d %s", res.Status, res.Error.Code)
	}
	rotated := decode[tokenBody](t, res.Data)

	// Revoking the grant ends the platform session at once.
	if revoked, err := platformadmin.Revoke(context.Background(), db, "ops@example.com"); err != nil || !revoked {
		t.Fatalf("Revoke() = %v, %v", revoked, err)
	}
	a.expect(a.do(http.MethodGet, "/api/v1/platform/tenants", rotated.AccessToken, nil), http.StatusUnauthorized, "session_revoked")
	a.expect(a.do(http.MethodPost, "/api/v1/platform/auth/refresh", "", map[string]any{"refresh_token": rotated.RefreshToken}), http.StatusUnauthorized, "session_revoked")
	a.expect(a.do(http.MethodPost, "/api/v1/platform/auth/login", "", map[string]any{"email": "ops@example.com", "password": devPassword}), http.StatusUnauthorized, "invalid_credentials")
	if r := a.sessionRevokedReason("platform_sessions", ops.SessionID); r != "grant_revoked" {
		t.Fatalf("platform session revoked_reason = %q", r)
	}

	// Logout.
	if _, err := platformadmin.Grant(context.Background(), db, "ops@example.com", ""); err != nil {
		t.Fatal(err)
	}
	again := a.platformLogin("ops@example.com")
	if res := a.do(http.MethodPost, "/api/v1/platform/auth/logout", again.AccessToken, nil); res.Status != http.StatusNoContent {
		t.Fatalf("platform logout = %d %s", res.Status, res.Error.Code)
	}
	a.expect(a.do(http.MethodGet, "/api/v1/platform/tenants", again.AccessToken, nil), http.StatusUnauthorized, "session_revoked")
	if r := a.sessionRevokedReason("platform_sessions", again.SessionID); r != "logout" {
		t.Fatalf("revoked_reason = %q", r)
	}
}
