package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestRunFailsFastOnInvalidConfig(t *testing.T) {
	err := run(context.Background(), func(string) (string, bool) { return "", false }, &syncBuffer{}, nil)
	if err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Fatalf("run() error = %v, want DATABASE_URL configuration error", err)
	}
}

// TestRunServesWithoutDatabase starts the real server with a database that
// cannot be reached. Liveness must pass, readiness must report 503, the
// password must never be logged, and shutdown must be clean.
func TestRunServesWithoutDatabase(t *testing.T) {
	const password = "unit-test-password"
	// A fixed, obviously fake 32-byte seed built at runtime, so no key-shaped
	// literal sits in the repository.
	signingKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	env := map[string]string{
		"APP_ENV":          "test",
		"HTTP_ADDR":        "127.0.0.1:0",
		"DATABASE_URL":     "postgres://usi:" + password + "@127.0.0.1:1/usi?sslmode=disable&connect_timeout=1",
		"SHUTDOWN_TIMEOUT": "5s",
		"BCRYPT_COST":      "4",
		"JWT_SIGNING_KEY":  signingKey,
	}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }

	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, lookup, logs, ready) }()

	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("run() exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not start")
	}

	client := &http.Client{Timeout: 5 * time.Second}
	get := func(path string) (int, map[string]any) {
		t.Helper()
		resp, err := client.Get("http://" + addr + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		var body map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("GET %s: decode: %v", path, err)
		}
		return resp.StatusCode, body
	}

	if status, _ := get("/health/live"); status != http.StatusOK {
		t.Errorf("live status = %d, want 200", status)
	}
	status, body := get("/health/ready")
	if status != http.StatusServiceUnavailable {
		t.Errorf("ready status = %d, want 503", status)
	}
	if code := body["error"].(map[string]any)["code"]; code != "service_unavailable" {
		t.Errorf("ready code = %v, want service_unavailable", code)
	}
	if status, _ := get("/api/v1/unknown"); status != http.StatusNotFound {
		t.Errorf("unknown route status = %d, want 404", status)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run() error after shutdown = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server did not shut down")
	}

	out := logs.String()
	if strings.Contains(out, password) || strings.Contains(out, signingKey) {
		t.Fatalf("logs contain a secret:\n%s", out)
	}
	for _, want := range []string{`"msg":"server started"`, `"msg":"readiness check failed"`, `"msg":"server stopped"`} {
		if !strings.Contains(out, want) {
			t.Errorf("logs missing %s", want)
		}
	}
}
