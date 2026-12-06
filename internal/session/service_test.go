package session

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/audit/audittest"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/principal"
)

const (
	tMember = "30000000-0000-7000-8000-000000000001"
	goodPW  = "usi-dev-password"
)

type fakePool struct {
	database.Executor
	committed, rolledBack int
}

func (p *fakePool) InTx(_ context.Context, fn func(database.Executor) error) error {
	if err := fn(nil); err != nil {
		p.rolledBack++
		return err
	}
	p.committed++
	return nil
}

// fakePasswords treats "hash:<pw>" as the hash of pw and counts compares,
// so tests can check that every failed login does bcrypt-equivalent work.
type fakePasswords struct{ compares int }

func (f *fakePasswords) Hash(_ context.Context, pw string) (string, error) { return "hash:" + pw, nil }
func (f *fakePasswords) Compare(hash, pw string) bool {
	f.compares++
	return hash == "hash:"+pw
}

type fakeStore struct {
	tenantLogin   map[string]TenantLogin // key: code|email
	platformLogin map[string]PlatformLogin
	refresh       map[string]RefreshState // key: digest
	activeTenant  bool
	activePlat    bool
	permissions   []string
	permsErr      error
	authzVersion  int64

	calls   []string
	revoked []string
}

func (f *fakeStore) FindTenantLogin(_ context.Context, _ database.Executor, code, email string) (TenantLogin, error) {
	f.calls = append(f.calls, "find")
	l, ok := f.tenantLogin[code+"|"+email]
	if !ok {
		return TenantLogin{}, apperr.ErrNotFound
	}
	return l, nil
}

func (f *fakeStore) FindPlatformLogin(_ context.Context, _ database.Executor, email string) (PlatformLogin, error) {
	f.calls = append(f.calls, "find-platform")
	l, ok := f.platformLogin[email]
	if !ok {
		return PlatformLogin{}, apperr.ErrNotFound
	}
	return l, nil
}

func (f *fakeStore) CreateTenantSession(_ context.Context, _ database.Executor, l TenantLogin, digest []byte, _ time.Time) (string, error) {
	f.calls = append(f.calls, "create:"+l.TenantID)
	if len(digest) != 32 {
		return "", errors.New("bad digest")
	}
	return tSession, nil
}

func (f *fakeStore) CreatePlatformSession(context.Context, database.Executor, string, []byte, time.Time) (string, error) {
	f.calls = append(f.calls, "create-platform")
	return tSession, nil
}

func (f *fakeStore) LockTenantRefresh(_ context.Context, _ database.Executor, digest []byte) (RefreshState, error) {
	f.calls = append(f.calls, "lock")
	st, ok := f.refresh[string(digest)]
	if !ok {
		return RefreshState{}, apperr.ErrNotFound
	}
	return st, nil
}

func (f *fakeStore) LockPlatformRefresh(_ context.Context, _ database.Executor, digest []byte) (RefreshState, error) {
	f.calls = append(f.calls, "lock-platform")
	st, ok := f.refresh[string(digest)]
	if !ok {
		return RefreshState{}, apperr.ErrNotFound
	}
	return st, nil
}

func (f *fakeStore) RotateTenantRefresh(context.Context, database.Executor, RefreshState, []byte) error {
	f.calls = append(f.calls, "rotate")
	return nil
}

func (f *fakeStore) RotatePlatformRefresh(context.Context, database.Executor, RefreshState, []byte) error {
	f.calls = append(f.calls, "rotate-platform")
	return nil
}

func (f *fakeStore) RevokeTenantSession(_ context.Context, _ database.Executor, tenantID, sessionID, reason string) error {
	f.revoked = append(f.revoked, tenantID+"|"+sessionID+"|"+reason)
	return nil
}

func (f *fakeStore) RevokePlatformSession(_ context.Context, _ database.Executor, sessionID, reason string) error {
	f.revoked = append(f.revoked, "platform|"+sessionID+"|"+reason)
	return nil
}

func (f *fakeStore) ActiveTenantSession(context.Context, database.Executor, string, string, string, time.Time) (string, int64, error) {
	f.calls = append(f.calls, "active")
	if !f.activeTenant {
		return "", 0, apperr.ErrNotFound
	}
	return tMember, f.authzVersion, nil
}

func (f *fakeStore) TenantPermissions(_ context.Context, _ database.Executor, tenantID, membershipID string) ([]string, error) {
	f.calls = append(f.calls, "permissions:"+tenantID+":"+membershipID)
	return f.permissions, f.permsErr
}

func (f *fakeStore) ActivePlatformSession(context.Context, database.Executor, string, string, time.Time) error {
	f.calls = append(f.calls, "active-platform")
	if !f.activePlat {
		return apperr.ErrNotFound
	}
	return nil
}

type harness struct {
	audit *audittest.Recorder
	cache *LRUCache
	svc   *Service
	store *fakeStore
	pool  *fakePool
	pw    *fakePasswords
	clock *clock
	toks  *AccessTokens
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{
		store: &fakeStore{tenantLogin: map[string]TenantLogin{}, platformLogin: map[string]PlatformLogin{}, refresh: map[string]RefreshState{}},
		pool:  &fakePool{},
		pw:    &fakePasswords{},
		clock: &clock{t: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)},
		audit: &audittest.Recorder{},
		cache: NewLRUCache(16),
	}
	h.toks = newTestTokens(t, testAuth(1), h.clock)
	svc, err := NewService(context.Background(), h.pool, h.store, h.pw, h.toks, time.Hour, h.clock.now, h.audit, h.cache)
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	return h
}

func activeLogin() TenantLogin {
	return TenantLogin{UserID: tUser, PasswordHash: "hash:" + goodPW, UserActive: true,
		TenantID: tTenant, TenantActive: true, MembershipID: tMember, MembershipActive: true}
}

func TestLoginSucceeds(t *testing.T) {
	h := newHarness(t)
	h.store.tenantLogin["acme|alice@example.com"] = activeLogin()

	got, err := h.svc.Login(context.Background(), LoginInput{TenantCode: "acme", Email: " Alice@Example.com ", Password: goodPW})
	if err != nil {
		t.Fatal(err)
	}
	if got.TenantID != tTenant || got.MembershipID != tMember || got.SessionID != tSession || got.ExpiresIn != 10*time.Minute {
		t.Fatalf("tokens = %+v", got)
	}
	if !got.RefreshExpiresAt.Equal(h.clock.t.Add(time.Hour)) || !strings.HasPrefix(got.RefreshToken, tenantRefreshPrefix) {
		t.Fatalf("refresh = %q expires %v", got.RefreshToken, got.RefreshExpiresAt)
	}
	c, err := h.toks.Verify(got.AccessToken)
	if err != nil || c.TenantID != tTenant || c.SessionID != tSession || c.Subject != tUser || c.TokenType != TypeTenantAccess {
		t.Fatalf("access claims = %+v, %v", c, err)
	}
}

func TestLoginFailuresAreIndistinguishable(t *testing.T) {
	tests := []struct {
		name  string
		login func(*TenantLogin)
		in    LoginInput
	}{
		{name: "unknown email", in: LoginInput{TenantCode: "acme", Email: "nobody@example.com", Password: goodPW}},
		{name: "wrong password", in: LoginInput{TenantCode: "acme", Email: "alice@example.com", Password: "wrong-password"}},
		{name: "disabled user", login: func(l *TenantLogin) { l.UserActive = false }},
		{name: "unknown tenant", login: func(l *TenantLogin) { l.TenantID, l.TenantActive = "", false }},
		{name: "suspended tenant", login: func(l *TenantLogin) { l.TenantActive = false }},
		{name: "no membership", login: func(l *TenantLogin) { l.MembershipID, l.MembershipActive = "", false }},
		{name: "inactive membership", login: func(l *TenantLogin) { l.MembershipActive = false }},
		{name: "email too long", in: LoginInput{TenantCode: "acme", Email: strings.Repeat("a", 250) + "@example.com", Password: goodPW}},
		{name: "tenant code too long", in: LoginInput{TenantCode: strings.Repeat("a", 64), Email: "alice@example.com", Password: goodPW}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			l := activeLogin()
			if tt.login != nil {
				tt.login(&l)
			}
			h.store.tenantLogin["acme|alice@example.com"] = l
			in := tt.in
			if in == (LoginInput{}) {
				in = LoginInput{TenantCode: "acme", Email: "alice@example.com", Password: goodPW}
			}
			h.pw.compares = 0
			_, err := h.svc.Login(context.Background(), in)
			if !errors.Is(err, apperr.ErrInvalidCredentials) {
				t.Fatalf("Login() = %v, want ErrInvalidCredentials", err)
			}
			if h.pw.compares != 1 {
				t.Fatalf("password compares = %d, want exactly 1 on every path", h.pw.compares)
			}
			for _, c := range h.store.calls {
				if strings.HasPrefix(c, "create") {
					t.Fatal("a failed login created a session")
				}
			}
		})
	}
}

func TestLoginValidation(t *testing.T) {
	h := newHarness(t)
	_, err := h.svc.Login(context.Background(), LoginInput{Email: "alice@example.com"})
	var verr *apperr.ValidationError
	if !errors.As(err, &verr) || len(verr.Fields) != 2 {
		t.Fatalf("Login() = %v, want tenant_code and password required", err)
	}
	if len(h.store.calls) != 0 {
		t.Fatal("invalid input reached the store")
	}
}

func TestPlatformLogin(t *testing.T) {
	h := newHarness(t)
	h.store.platformLogin["ops@example.com"] = PlatformLogin{UserID: tUser, PasswordHash: "hash:" + goodPW, UserActive: true, PlatformAdmin: true}
	h.store.platformLogin["alice@example.com"] = PlatformLogin{UserID: tUser, PasswordHash: "hash:" + goodPW, UserActive: true}

	got, err := h.svc.PlatformLogin(context.Background(), PlatformLoginInput{Email: "ops@example.com", Password: goodPW})
	if err != nil || got.TenantID != "" || !strings.HasPrefix(got.RefreshToken, platformRefreshPrefix) {
		t.Fatalf("PlatformLogin() = %+v, %v", got, err)
	}
	if c, err := h.toks.Verify(got.AccessToken); err != nil || c.TokenType != TypePlatformAccess {
		t.Fatalf("claims = %+v, %v", c, err)
	}
	for _, in := range []PlatformLoginInput{
		{Email: "alice@example.com", Password: goodPW}, // not a platform admin
		{Email: "ops@example.com", Password: "wrong-password"},
		{Email: "nobody@example.com", Password: goodPW},
	} {
		if _, err := h.svc.PlatformLogin(context.Background(), in); !errors.Is(err, apperr.ErrInvalidCredentials) {
			t.Errorf("PlatformLogin(%s) = %v", in.Email, err)
		}
	}
}

func (h *harness) seedRefresh(prefix string, st RefreshState) string {
	tok, digest := newRefreshToken(prefix)
	h.store.refresh[string(digest)] = st
	return tok
}

func liveState() RefreshState {
	return RefreshState{TokenID: "rt1", TenantID: tTenant, SessionID: tSession, UserID: tUser, MembershipID: tMember,
		ExpiresAt: time.Date(2026, 12, 4, 13, 0, 0, 0, time.UTC), Active: true}
}

func TestRefreshRotates(t *testing.T) {
	h := newHarness(t)
	tok := h.seedRefresh(tenantRefreshPrefix, liveState())

	got, err := h.svc.Refresh(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if got.RefreshToken == tok || got.TenantID != tTenant || !got.RefreshExpiresAt.Equal(liveState().ExpiresAt) {
		t.Fatalf("Refresh() = %+v", got)
	}
	if h.pool.committed != 1 || h.store.calls[len(h.store.calls)-1] != "rotate" {
		t.Fatalf("calls = %v committed = %d", h.store.calls, h.pool.committed)
	}
	if c, _ := h.toks.Verify(got.AccessToken); c.TenantID != tTenant {
		t.Fatalf("new access token tenant = %q", c.TenantID)
	}
}

func TestRefreshRefusals(t *testing.T) {
	tests := []struct {
		name        string
		state       func(*RefreshState)
		want        error
		wantRevoked string
	}{
		{name: "reuse revokes the session", state: func(s *RefreshState) { s.Rotated = true }, want: apperr.ErrSessionRevoked, wantRevoked: tTenant + "|" + tSession + "|refresh_reuse"},
		{name: "reuse of a revoked session", state: func(s *RefreshState) { s.Rotated, s.SessionRevoked = true, true }, want: apperr.ErrSessionRevoked},
		{name: "revoked session", state: func(s *RefreshState) { s.SessionRevoked = true }, want: apperr.ErrSessionRevoked},
		{name: "expired", state: func(s *RefreshState) { s.ExpiresAt = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC) }, want: apperr.ErrTokenExpired},
		{name: "inactive user, membership or tenant", state: func(s *RefreshState) { s.Active = false }, want: apperr.ErrSessionRevoked},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			st := liveState()
			tt.state(&st)
			tok := h.seedRefresh(tenantRefreshPrefix, st)
			if _, err := h.svc.Refresh(context.Background(), tok); !errors.Is(err, tt.want) {
				t.Fatalf("Refresh() = %v, want %v", err, tt.want)
			}
			for _, c := range h.store.calls {
				if c == "rotate" {
					t.Fatal("a refused refresh rotated the token")
				}
			}
			if tt.wantRevoked == "" && len(h.store.revoked) != 0 || tt.wantRevoked != "" && (len(h.store.revoked) != 1 || h.store.revoked[0] != tt.wantRevoked) {
				t.Fatalf("revoked = %v, want %q", h.store.revoked, tt.wantRevoked)
			}
			// The revocation must commit even though the call fails.
			if h.pool.committed != 1 {
				t.Fatalf("committed = %d, want 1", h.pool.committed)
			}
		})
	}
}

func TestRefreshRejectsForeignAndMalformedTokens(t *testing.T) {
	h := newHarness(t)
	platformTok := h.seedRefresh(platformRefreshPrefix, liveState())
	tenantTok := h.seedRefresh(tenantRefreshPrefix, liveState())

	for _, tok := range []string{platformTok, "usi_rt_garbage", "Bearer " + tenantTok} {
		if _, err := h.svc.Refresh(context.Background(), tok); !errors.Is(err, apperr.ErrInvalidCredentials) {
			t.Errorf("Refresh(%.12s…) = %v", tok, err)
		}
	}
	if _, err := h.svc.PlatformRefresh(context.Background(), tenantTok); !errors.Is(err, apperr.ErrInvalidCredentials) {
		t.Errorf("PlatformRefresh(tenant token) = %v", err)
	}
	if len(h.store.calls) != 0 {
		t.Fatalf("foreign tokens reached the store: %v", h.store.calls)
	}
	unknown, _ := newRefreshToken(tenantRefreshPrefix)
	if _, err := h.svc.Refresh(context.Background(), unknown); !errors.Is(err, apperr.ErrInvalidCredentials) {
		t.Fatalf("Refresh(unknown) = %v", err)
	}
	if _, err := h.svc.Refresh(context.Background(), ""); !errors.Is(err, apperr.ErrValidation) {
		t.Fatalf("Refresh(empty) = %v", err)
	}
}

func TestPlatformRefreshReuse(t *testing.T) {
	h := newHarness(t)
	st := liveState()
	st.TenantID, st.MembershipID, st.Rotated = "", "", true
	tok := h.seedRefresh(platformRefreshPrefix, st)
	if _, err := h.svc.PlatformRefresh(context.Background(), tok); !errors.Is(err, apperr.ErrSessionRevoked) {
		t.Fatalf("PlatformRefresh() = %v", err)
	}
	if len(h.store.revoked) != 1 || h.store.revoked[0] != "platform|"+tSession+"|refresh_reuse" {
		t.Fatalf("revoked = %v", h.store.revoked)
	}
}

func TestLogout(t *testing.T) {
	h := newHarness(t)
	member := principal.ForTenant(tUser, tTenant, tMember)
	member.SessionID = tSession
	if err := h.svc.Logout(context.Background(), member); err != nil {
		t.Fatal(err)
	}
	if len(h.store.revoked) != 1 || h.store.revoked[0] != tTenant+"|"+tSession+"|logout" {
		t.Fatalf("revoked = %v", h.store.revoked)
	}

	ops := principal.ForPlatformAdmin(tUser)
	ops.SessionID = tSession
	if err := h.svc.Logout(context.Background(), ops); !errors.Is(err, apperr.ErrPermissionDenied) {
		t.Fatalf("Logout(platform) = %v", err)
	}
	if err := h.svc.PlatformLogout(context.Background(), member); !errors.Is(err, apperr.ErrPermissionDenied) {
		t.Fatalf("PlatformLogout(tenant) = %v", err)
	}
	if err := h.svc.PlatformLogout(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyCachesPermissionsByAuthzVersion(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tok, _ := h.toks.Issue(TypeTenantAccess, tUser, tTenant, tSession)
	h.store.activeTenant = true
	h.store.authzVersion = 7
	h.store.permissions = []string{"user:list"}

	lookups := func() int {
		n := 0
		for _, c := range h.store.calls {
			if strings.HasPrefix(c, "permissions:") {
				n++
			}
		}
		return n
	}
	for range 3 {
		p, err := h.svc.Verify(ctx, tok)
		if err != nil || !p.Has("user:list") {
			t.Fatalf("Verify() = %+v, %v", p, err)
		}
	}
	if got := lookups(); got != 1 {
		t.Fatalf("permission lookups = %d, want 1 (then cached)", got)
	}
	// The session check still runs on every request.
	if n := strings.Count(strings.Join(h.store.calls, ","), "active"); n != 3 {
		t.Fatalf("session checks = %d, want 3", n)
	}

	// A permission change bumps authz_version (on any replica); the next
	// request sees the new version in the session check and reloads.
	h.store.authzVersion = 8
	h.store.permissions = nil
	p, err := h.svc.Verify(ctx, tok)
	if err != nil || p.Has("user:list") {
		t.Fatalf("Verify(after bump) = %+v, %v; want the revoked permission gone", p, err)
	}
	if got := lookups(); got != 2 {
		t.Fatalf("permission lookups = %d, want 2", got)
	}

	// The revoked session is refused even with a warm cache.
	h.store.activeTenant = false
	if _, err := h.svc.Verify(ctx, tok); !errors.Is(err, apperr.ErrSessionRevoked) {
		t.Fatalf("Verify(revoked) = %v", err)
	}
}

func TestVerify(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tenantTok, _ := h.toks.Issue(TypeTenantAccess, tUser, tTenant, tSession)
	platformTok, _ := h.toks.Issue(TypePlatformAccess, tUser, "", tSession)

	if _, err := h.svc.Verify(ctx, tenantTok); !errors.Is(err, apperr.ErrSessionRevoked) {
		t.Fatalf("Verify(revoked tenant session) = %v", err)
	}
	h.store.activeTenant = true
	h.store.permissions = []string{"role:read", "user:list"}
	p, err := h.svc.Verify(ctx, tenantTok)
	if err != nil || p.TenantID != tTenant || p.MembershipID != tMember || p.SessionID != tSession || p.PlatformAdmin {
		t.Fatalf("Verify(tenant) = %+v, %v", p, err)
	}
	if !p.Has("user:list") || !p.Has("role:read") || p.Has("user:create") {
		t.Fatalf("Verify(tenant) permissions = %+v, want exactly role:read and user:list", p)
	}
	if last := h.store.calls[len(h.store.calls)-1]; last != "permissions:"+tTenant+":"+tMember {
		t.Fatalf("permissions resolved with %q, want the token's tenant and session membership", last)
	}
	// A new authz_version misses the cache, so the store is asked again.
	h.store.authzVersion++
	h.store.permsErr = errors.New("boom")
	if _, err := h.svc.Verify(ctx, tenantTok); err == nil || errors.Is(err, apperr.ErrUnauthenticated) {
		t.Fatalf("Verify(permission lookup failure) = %v, want an internal error", err)
	}
	h.store.permsErr = nil

	if _, err := h.svc.Verify(ctx, platformTok); !errors.Is(err, apperr.ErrSessionRevoked) {
		t.Fatalf("Verify(revoked platform session) = %v", err)
	}
	h.store.activePlat = true
	p, err = h.svc.Verify(ctx, platformTok)
	if err != nil || !p.PlatformAdmin || p.TenantID != "" || p.SessionID != tSession {
		t.Fatalf("Verify(platform) = %+v, %v", p, err)
	}

	h.clock.t = h.clock.t.Add(time.Hour)
	if _, err := h.svc.Verify(ctx, tenantTok); !errors.Is(err, apperr.ErrTokenExpired) {
		t.Fatalf("Verify(expired) = %v", err)
	}
}

type verifyOnly struct {
	Operations
	got string
}

func (v *verifyOnly) Verify(_ context.Context, tok string) (principal.Principal, error) {
	v.got = tok
	return principal.ForPlatformAdmin(tUser), nil
}

func TestAuthenticateHeader(t *testing.T) {
	tests := []struct {
		header  string
		want    error
		anon    bool
		wantTok string
	}{
		{header: "", anon: true},
		{header: "Bearer abc.def.ghi", wantTok: "abc.def.ghi"},
		{header: "bearer abc.def.ghi", wantTok: "abc.def.ghi"},
		{header: "Basic dXNlcjpwYXNz", want: apperr.ErrInvalidCredentials},
		{header: "Bearer", want: apperr.ErrInvalidCredentials},
		{header: "Bearer ", want: apperr.ErrInvalidCredentials},
		{header: "Bearer a b", want: apperr.ErrInvalidCredentials},
	}
	for _, tt := range tests {
		t.Run(tt.header, func(t *testing.T) {
			ops := &verifyOnly{}
			h := NewHandler(ops)
			r := httptest.NewRequest("GET", "/", nil)
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}
			p, err := h.Authenticate(r)
			switch {
			case tt.want != nil:
				if !errors.Is(err, tt.want) || ops.got != "" {
					t.Fatalf("Authenticate() = %v (verified %q), want %v", err, ops.got, tt.want)
				}
			case tt.anon:
				if err != nil || p.Authenticated() || ops.got != "" {
					t.Fatalf("Authenticate() = %+v, %v; want anonymous", p, err)
				}
			default:
				if err != nil || ops.got != tt.wantTok {
					t.Fatalf("Authenticate() verified %q, %v", ops.got, err)
				}
			}
		})
	}
}
