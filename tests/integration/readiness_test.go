//go:build integration

// Package integration holds tests that need a real PostgreSQL server.
//
// Run with:
//
//	USI_TEST_DATABASE_URL=postgres://... go test -tags=integration ./tests/integration/...
//
// The tests fail, rather than skip, when USI_TEST_DATABASE_URL is unset, so a
// misconfigured CI job cannot pass silently.
package integration

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"testing"
	"time"

	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/platform/health"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
)

func databaseURL(t *testing.T) string {
	t.Helper()
	url := os.Getenv("USI_TEST_DATABASE_URL")
	if url == "" {
		t.Fatal("USI_TEST_DATABASE_URL must be set for integration tests")
	}
	return url
}

func readyStatus(t *testing.T, url string) (int, string) {
	t.Helper()
	db, err := database.Open(url, database.PoolConfig{MaxOpenConns: 2, MaxIdleConns: 1, ConnMaxLifetime: time.Minute})
	if err != nil {
		t.Fatalf("database.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	h, err := health.NewHandler(3*time.Second, health.Check{Name: "postgres", Checker: db})
	if err != nil {
		t.Fatal(err)
	}
	handler := httpx.WithRequestID(slog.New(slog.DiscardHandler))(http.HandlerFunc(h.Ready))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health/ready", nil))

	var body struct {
		Data  struct{ Status string } `json:"data"`
		Error struct{ Code string }   `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Data.Status != "" {
		return rec.Code, body.Data.Status
	}
	return rec.Code, body.Error.Code
}

func TestReadinessWithPostgresAvailable(t *testing.T) {
	status, got := readyStatus(t, databaseURL(t))
	if status != http.StatusOK || got != "ready" {
		t.Fatalf("ready = %d %q, want 200 ready", status, got)
	}
}

func TestReadinessWithPostgresUnavailable(t *testing.T) {
	// Same server credentials, but a port where nothing listens.
	status, got := readyStatus(t, "postgres://usi:unused@127.0.0.1:1/usi?sslmode=disable&connect_timeout=1")
	if status != http.StatusServiceUnavailable || got != "service_unavailable" {
		t.Fatalf("ready = %d %q, want 503 service_unavailable", status, got)
	}
}

func TestReadinessWithWrongCredentials(t *testing.T) {
	u, err := neturl.Parse(databaseURL(t))
	if err != nil || u.User == nil {
		t.Fatal("USI_TEST_DATABASE_URL must be a postgres:// URL with a user")
	}
	u.User = neturl.UserPassword(u.User.Username(), "definitely-wrong-password")

	status, got := readyStatus(t, u.String())
	if status != http.StatusServiceUnavailable || got != "service_unavailable" {
		t.Fatalf("ready = %d %q, want 503 service_unavailable", status, got)
	}
}
