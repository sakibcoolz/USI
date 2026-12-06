package session

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
	"github.com/sakibcoolz/USI/internal/ratelimit"
)

// countingLimiter allows limit attempts per rule and key.
type countingLimiter struct {
	limit int
	seen  map[string]int
	keys  []string
}

func (c *countingLimiter) Allow(_ context.Context, r ratelimit.Rule, key string) error {
	if !r.Enabled() {
		return nil
	}
	c.keys = append(c.keys, r.Name+"|"+key)
	c.seen[r.Name+"|"+key]++
	if c.seen[r.Name+"|"+key] > c.limit {
		return &apperr.RateLimitedError{RetryAfter: 30 * time.Second}
	}
	return nil
}

type stubOps struct {
	Operations
	logins, refreshes int
}

func (s *stubOps) Login(context.Context, LoginInput) (Tokens, error) {
	s.logins++
	return Tokens{}, apperr.ErrInvalidCredentials
}

func (s *stubOps) PlatformLogin(context.Context, PlatformLoginInput) (Tokens, error) {
	s.logins++
	return Tokens{}, apperr.ErrInvalidCredentials
}

func (s *stubOps) Refresh(context.Context, string) (Tokens, error) {
	s.refreshes++
	return Tokens{}, apperr.ErrInvalidCredentials
}

func limitedRouter(ops Operations, lim *countingLimiter) http.Handler {
	h := NewHandler(ops).WithLimits(Limits{
		Limiter:      lim,
		LoginIP:      ratelimit.Rule{Name: "login_ip", Limit: 1, Window: time.Minute},
		LoginAccount: ratelimit.Rule{Name: "login_account", Limit: 1, Window: time.Minute},
		RefreshIP:    ratelimit.Rule{Name: "refresh_ip", Limit: 1, Window: time.Minute},
	})
	rt := &httpx.Router{Authenticate: h.Authenticate}
	h.Routes(rt)
	return rt.Handler()
}

func post(h http.Handler, path, remote, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = remote
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestLoginLimitsByAddressAndAccount(t *testing.T) {
	ops := &stubOps{}
	lim := &countingLimiter{limit: 2, seen: map[string]int{}}
	h := limitedRouter(ops, lim)
	body := `{"tenant_code":"acme","email":"Alice@Example.com","password":"x"}`

	// The account rule normalizes case and space, so these are one account
	// from two addresses.
	post(h, "/api/v1/auth/login", "198.51.100.1:4000", body)
	post(h, "/api/v1/auth/login", "198.51.100.2:4000", `{"tenant_code":"ACME","email":" alice@example.com","password":"x"}`)
	rec := post(h, "/api/v1/auth/login", "198.51.100.3:4000", body)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "30" {
		t.Fatalf("third attempt on one account = %d Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if ops.logins != 2 {
		t.Fatalf("service called %d times; a limited attempt must not reach it", ops.logins)
	}
	for _, k := range lim.keys {
		if strings.Contains(k, "203.0.113.9") {
			t.Fatalf("forwarding header was trusted: %v", lim.keys)
		}
	}

	// The address rule counts every attempt, whatever the account, and
	// runs before the body is read.
	post(h, "/api/v1/auth/login", "198.51.100.1:4000", `{"tenant_code":"acme","email":"bob@example.com","password":"x"}`)
	rec = post(h, "/api/v1/auth/login", "198.51.100.1:4000", `not json`)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("address over its limit = %d, want 429", rec.Code)
	}
}

func TestPlatformLoginAndRefreshLimits(t *testing.T) {
	ops := &stubOps{}
	lim := &countingLimiter{limit: 1, seen: map[string]int{}}
	h := limitedRouter(ops, lim)

	post(h, "/api/v1/platform/auth/login", "198.51.100.1:1", `{"email":"ops@example.com","password":"x"}`)
	if rec := post(h, "/api/v1/platform/auth/login", "198.51.100.2:1", `{"email":"OPS@example.com","password":"x"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("platform account over its limit = %d", rec.Code)
	}
	// Tenant and platform accounts are separate keys.
	if rec := post(h, "/api/v1/auth/login", "198.51.100.3:1", `{"tenant_code":"platform","email":"ops@example.com","password":"x"}`); rec.Code == http.StatusTooManyRequests {
		t.Fatal("a tenant account shared the platform account's counter")
	}

	post(h, "/api/v1/auth/refresh", "198.51.100.9:1", `{"refresh_token":"x"}`)
	if rec := post(h, "/api/v1/auth/refresh", "198.51.100.9:2", `{"refresh_token":"y"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("refresh over its limit = %d", rec.Code)
	}
	if ops.refreshes != 1 {
		t.Fatalf("refreshes = %d", ops.refreshes)
	}
}

func TestHandlerWithoutLimits(t *testing.T) {
	ops := &stubOps{}
	h := NewHandler(ops)
	rt := &httpx.Router{Authenticate: h.Authenticate}
	h.Routes(rt)
	for range 5 {
		if rec := post(rt.Handler(), "/api/v1/auth/refresh", "198.51.100.1:1", `{"refresh_token":"x"}`); rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d", rec.Code)
		}
	}
}
