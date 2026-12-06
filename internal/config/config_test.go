package config_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sakibcoolz/USI/internal/config"
)

const testPassword = "s3cret-test-value"

func env(m map[string]string) config.LookupFunc {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func validLocal() map[string]string {
	return map[string]string{
		"DATABASE_URL": "postgres://usi:" + testPassword + "@localhost:5432/usi?sslmode=disable",
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := config.Load(env(validLocal()))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Env != config.EnvLocal || cfg.HTTPAddr != ":8080" || cfg.DBMaxOpenConns != 10 ||
		cfg.DBMaxIdleConns != 5 || cfg.DBConnMaxLife != 30*time.Minute ||
		cfg.LogLevel != slog.LevelInfo || cfg.ShutdownTimeout != 15*time.Second || cfg.BcryptCost != 12 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.DatabaseURL.Reveal() != validLocal()["DATABASE_URL"] {
		t.Fatal("DatabaseURL.Reveal() did not return the configured value")
	}
}

func TestLoadOverrides(t *testing.T) {
	m := validLocal()
	m["APP_ENV"] = "test"
	m["HTTP_ADDR"] = "127.0.0.1:9000"
	m["DB_MAX_OPEN_CONNS"] = "20"
	m["DB_MAX_IDLE_CONNS"] = "20"
	m["DB_CONN_MAX_LIFETIME"] = "5m"
	m["LOG_LEVEL"] = "debug"
	m["SHUTDOWN_TIMEOUT"] = "3s"

	cfg, err := config.Load(env(m))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Env != "test" || cfg.HTTPAddr != "127.0.0.1:9000" || cfg.DBMaxOpenConns != 20 ||
		cfg.DBMaxIdleConns != 20 || cfg.DBConnMaxLife != 5*time.Minute ||
		cfg.LogLevel != slog.LevelDebug || cfg.ShutdownTimeout != 3*time.Second {
		t.Fatalf("overrides not applied: %+v", cfg)
	}
}

func TestLoadRejectsInvalidSettings(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(m map[string]string)
		wantKey string
	}{
		{name: "missing database url", mutate: func(m map[string]string) { delete(m, "DATABASE_URL") }, wantKey: "DATABASE_URL"},
		{name: "blank database url", mutate: func(m map[string]string) { m["DATABASE_URL"] = "  " }, wantKey: "DATABASE_URL"},
		{name: "wrong scheme", mutate: func(m map[string]string) { m["DATABASE_URL"] = "mysql://u:p@h/db" }, wantKey: "DATABASE_URL"},
		{name: "unknown env", mutate: func(m map[string]string) { m["APP_ENV"] = "prod" }, wantKey: "APP_ENV"},
		{name: "bad address", mutate: func(m map[string]string) { m["HTTP_ADDR"] = "8080" }, wantKey: "HTTP_ADDR"},
		{name: "non-integer pool", mutate: func(m map[string]string) { m["DB_MAX_OPEN_CONNS"] = "many" }, wantKey: "DB_MAX_OPEN_CONNS"},
		{name: "zero pool", mutate: func(m map[string]string) { m["DB_MAX_OPEN_CONNS"] = "0" }, wantKey: "DB_MAX_OPEN_CONNS"},
		{name: "idle above open", mutate: func(m map[string]string) { m["DB_MAX_IDLE_CONNS"] = "50" }, wantKey: "DB_MAX_IDLE_CONNS"},
		{name: "bad lifetime", mutate: func(m map[string]string) { m["DB_CONN_MAX_LIFETIME"] = "forever" }, wantKey: "DB_CONN_MAX_LIFETIME"},
		{name: "negative shutdown", mutate: func(m map[string]string) { m["SHUTDOWN_TIMEOUT"] = "-1s" }, wantKey: "SHUTDOWN_TIMEOUT"},
		{name: "bad log level", mutate: func(m map[string]string) { m["LOG_LEVEL"] = "loud" }, wantKey: "LOG_LEVEL"},
		{name: "bcrypt cost too low", mutate: func(m map[string]string) { m["BCRYPT_COST"] = "3" }, wantKey: "BCRYPT_COST"},
		{name: "bcrypt cost too high", mutate: func(m map[string]string) { m["BCRYPT_COST"] = "16" }, wantKey: "BCRYPT_COST"},
		{
			name: "weak bcrypt cost in production",
			mutate: func(m map[string]string) {
				m["APP_ENV"] = "production"
				m["DATABASE_URL"] = "postgres://usi:" + testPassword + "@db.internal:5432/usi?sslmode=verify-full"
				m["BCRYPT_COST"] = "10"
			},
			wantKey: "BCRYPT_COST",
		},
		{
			name: "production without tls",
			mutate: func(m map[string]string) {
				m["APP_ENV"] = "production"
			},
			wantKey: "DATABASE_URL",
		},
		{
			name: "staging without credentials",
			mutate: func(m map[string]string) {
				m["APP_ENV"] = "staging"
				m["DATABASE_URL"] = "postgres://db.internal:5432/usi?sslmode=verify-full"
			},
			wantKey: "DATABASE_URL",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := validLocal()
			tt.mutate(m)
			_, err := config.Load(env(m))
			if err == nil {
				t.Fatal("Load() error = nil, want error")
			}
			if !strings.Contains(err.Error(), tt.wantKey) {
				t.Fatalf("error %q does not name %s", err, tt.wantKey)
			}
			if strings.Contains(err.Error(), testPassword) {
				t.Fatalf("error leaks the database password: %q", err)
			}
		})
	}
}

func TestLoadAcceptsProductionWithTLS(t *testing.T) {
	m := map[string]string{
		"APP_ENV":      "production",
		"DATABASE_URL": "postgres://usi:" + testPassword + "@db.internal:5432/usi?sslmode=verify-full",
	}
	if _, err := config.Load(env(m)); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
}

func TestLoadReportsAllProblems(t *testing.T) {
	_, err := config.Load(env(map[string]string{"APP_ENV": "nope", "HTTP_ADDR": "x"}))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, key := range []string{"APP_ENV", "HTTP_ADDR", "DATABASE_URL"} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("error %q does not mention %s", err, key)
		}
	}
}

func TestSecretNeverRendersValue(t *testing.T) {
	cfg, err := config.Load(env(validLocal()))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("config", "cfg", cfg, "url", cfg.DatabaseURL)
	jsonBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}

	outputs := map[string]string{
		"%v":   fmt.Sprintf("%v", cfg),
		"%+v":  fmt.Sprintf("%+v", cfg),
		"%#v":  fmt.Sprintf("%#v", cfg),
		"%s":   fmt.Sprintf("%s", cfg.DatabaseURL),
		"%q":   fmt.Sprintf("%q", cfg.DatabaseURL),
		"slog": logBuf.String(),
		"json": string(jsonBytes),
	}
	for name, out := range outputs {
		if strings.Contains(out, testPassword) || strings.Contains(out, "localhost:5432") {
			t.Errorf("%s output leaks the database URL: %s", name, out)
		}
	}
}

func TestLoadScaleDefaults(t *testing.T) {
	cfg, err := config.Load(env(validLocal()))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AuthzCacheSize != 10000 ||
		cfg.RateLimitLoginIP != (config.RateLimit{Limit: 20, Window: time.Minute}) ||
		cfg.RateLimitLoginAccount != (config.RateLimit{Limit: 10, Window: 15 * time.Minute}) ||
		cfg.RateLimitRefreshIP != (config.RateLimit{Limit: 60, Window: time.Minute}) {
		t.Fatalf("unexpected scale defaults: %+v", cfg)
	}
}

func TestLoadDocsEnabled(t *testing.T) {
	cfg, err := config.Load(env(validLocal()))
	if err != nil || !cfg.DocsEnabled {
		t.Fatalf("default DocsEnabled = %v, %v; want true", cfg.DocsEnabled, err)
	}
	m := validLocal()
	m["DOCS_ENABLED"] = "false"
	if cfg, err := config.Load(env(m)); err != nil || cfg.DocsEnabled {
		t.Fatalf("DOCS_ENABLED=false: %v, %v", cfg.DocsEnabled, err)
	}
	m["DOCS_ENABLED"] = "maybe"
	if _, err := config.Load(env(m)); err == nil || !strings.Contains(err.Error(), "DOCS_ENABLED") {
		t.Fatalf("DOCS_ENABLED=maybe: err = %v", err)
	}
}

func TestLoadRateLimits(t *testing.T) {
	m := validLocal()
	m["RATE_LIMIT_LOGIN_IP"] = "5/30s"
	m["RATE_LIMIT_LOGIN_ACCOUNT"] = "0"
	m["AUTHZ_CACHE_SIZE"] = "0"
	cfg, err := config.Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RateLimitLoginIP != (config.RateLimit{Limit: 5, Window: 30 * time.Second}) {
		t.Fatalf("login ip = %+v", cfg.RateLimitLoginIP)
	}
	if cfg.RateLimitLoginAccount.Enabled() || cfg.AuthzCacheSize != 0 {
		t.Fatalf("expected disabled: %+v", cfg)
	}
}

func TestLoadRejectsBadRateLimits(t *testing.T) {
	for _, v := range []string{"20", "x/1m", "-1/1m", "5/0s", "5/forever", "5/48h"} {
		m := validLocal()
		m["RATE_LIMIT_REFRESH_IP"] = v
		if _, err := config.Load(env(m)); err == nil || !strings.Contains(err.Error(), "RATE_LIMIT_REFRESH_IP") {
			t.Errorf("%q: err = %v", v, err)
		}
	}
	m := validLocal()
	m["AUTHZ_CACHE_SIZE"] = "-1"
	if _, err := config.Load(env(m)); err == nil || !strings.Contains(err.Error(), "AUTHZ_CACHE_SIZE") {
		t.Errorf("negative cache: err = %v", err)
	}
}
