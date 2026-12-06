// Package config loads and validates process configuration from environment
// variables. Secrets are held in the Secret type, which never prints its value.
//
// Settings for later phases (JWT issuer, audience, signing key and token
// lifetimes) are added with the phase that uses them.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Environment names accepted in APP_ENV.
const (
	EnvLocal      = "local"
	EnvTest       = "test"
	EnvStaging    = "staging"
	EnvProduction = "production"
)

const redacted = "[REDACTED]"

// Secret holds sensitive configuration. Its String, GoString, LogValue and
// MarshalText methods all return a redaction marker, so it is safe to pass to
// fmt, slog and encoders. Call Reveal only where the raw value is required.
type Secret struct{ value string }

// NewSecret wraps v.
func NewSecret(v string) Secret { return Secret{value: v} }

// Reveal returns the raw secret value.
func (s Secret) Reveal() string { return s.value }

// IsZero reports whether the secret is empty.
func (s Secret) IsZero() bool { return s.value == "" }

func (s Secret) String() string                { return redacted }
func (s Secret) GoString() string              { return redacted }
func (s Secret) LogValue() slog.Value          { return slog.StringValue(redacted) }
func (s Secret) MarshalText() ([]byte, error)  { return []byte(redacted), nil }
func (s Secret) Format(f fmt.State, verb rune) { _, _ = f.Write([]byte(redacted)) }

// Config is the validated process configuration.
type Config struct {
	Env             string
	HTTPAddr        string
	DatabaseURL     Secret
	DBMaxOpenConns  int
	DBMaxIdleConns  int
	DBConnMaxLife   time.Duration
	LogLevel        slog.Level
	ShutdownTimeout time.Duration
	BcryptCost      int

	// DocsEnabled publishes GET /openapi.yaml and the Swagger UI page at
	// GET /docs (ADR 0008).
	DocsEnabled bool

	// AuthzCacheSize bounds the per-replica permission cache, in
	// memberships; 0 disables it (ADR 0007).
	AuthzCacheSize int
	// Shared PostgreSQL rate limits (ADR 0007). A zero limit disables a rule.
	RateLimitLoginIP      RateLimit
	RateLimitLoginAccount RateLimit
	RateLimitRefreshIP    RateLimit
}

// RateLimit allows Limit attempts per fixed Window. The zero value disables
// the rule.
type RateLimit struct {
	Limit  int
	Window time.Duration
}

// Enabled reports whether the rule limits anything.
func (r RateLimit) Enabled() bool { return r.Limit > 0 }

// LookupFunc returns an environment value and whether it was set.
// os.LookupEnv satisfies it.
type LookupFunc func(key string) (string, bool)

// Load reads and validates configuration. It returns every problem found,
// joined, and never includes secret values in error messages.
func Load(lookup LookupFunc) (Config, error) {
	l := loader{lookup: lookup}

	cfg := Config{
		Env:             l.str("APP_ENV", EnvLocal),
		HTTPAddr:        l.str("HTTP_ADDR", ":8080"),
		DatabaseURL:     NewSecret(l.str("DATABASE_URL", "")),
		DBMaxOpenConns:  l.int("DB_MAX_OPEN_CONNS", 10),
		DBMaxIdleConns:  l.int("DB_MAX_IDLE_CONNS", 5),
		DBConnMaxLife:   l.duration("DB_CONN_MAX_LIFETIME", 30*time.Minute),
		LogLevel:        l.level("LOG_LEVEL", slog.LevelInfo),
		ShutdownTimeout: l.duration("SHUTDOWN_TIMEOUT", 15*time.Second),
		BcryptCost:      l.int("BCRYPT_COST", 12),

		DocsEnabled:           l.bool("DOCS_ENABLED", true),
		AuthzCacheSize:        l.int("AUTHZ_CACHE_SIZE", 10000),
		RateLimitLoginIP:      l.rateLimit("RATE_LIMIT_LOGIN_IP", RateLimit{Limit: 20, Window: time.Minute}),
		RateLimitLoginAccount: l.rateLimit("RATE_LIMIT_LOGIN_ACCOUNT", RateLimit{Limit: 10, Window: 15 * time.Minute}),
		RateLimitRefreshIP:    l.rateLimit("RATE_LIMIT_REFRESH_IP", RateLimit{Limit: 60, Window: time.Minute}),
	}

	l.validate(&cfg)
	if err := errors.Join(l.errs...); err != nil {
		return Config{}, fmt.Errorf("invalid configuration: %w", err)
	}
	return cfg, nil
}

// IsDeployed reports whether the environment is shared (staging or
// production), where stricter rules apply.
func (c Config) IsDeployed() bool {
	return c.Env == EnvStaging || c.Env == EnvProduction
}

type loader struct {
	lookup LookupFunc
	errs   []error
}

func (l *loader) raw(key string) (string, bool) {
	v, ok := l.lookup(key)
	v = strings.TrimSpace(v)
	return v, ok && v != ""
}

func (l *loader) fail(key, problem string) {
	l.errs = append(l.errs, fmt.Errorf("%s: %s", key, problem))
}

func (l *loader) str(key, def string) string {
	if v, ok := l.raw(key); ok {
		return v
	}
	return def
}

func (l *loader) int(key string, def int) int {
	v, ok := l.raw(key)
	if !ok {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		l.fail(key, "must be an integer")
		return def
	}
	return n
}

func (l *loader) duration(key string, def time.Duration) time.Duration {
	v, ok := l.raw(key)
	if !ok {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		l.fail(key, "must be a duration such as 30s or 5m")
		return def
	}
	return d
}

func (l *loader) bool(key string, def bool) bool {
	v, ok := l.raw(key)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		l.fail(key, "must be true or false")
		return def
	}
	return b
}

// rateLimit parses "N/duration", such as 20/1m, or "0" to disable.
func (l *loader) rateLimit(key string, def RateLimit) RateLimit {
	v, ok := l.raw(key)
	if !ok {
		return def
	}
	if v == "0" {
		return RateLimit{}
	}
	n, w, found := strings.Cut(v, "/")
	limit, err := strconv.Atoi(n)
	if !found || err != nil || limit < 1 {
		l.fail(key, "must be N/duration such as 20/1m, or 0 to disable")
		return def
	}
	window, err := time.ParseDuration(w)
	if err != nil || window < time.Second || window > 24*time.Hour {
		l.fail(key, "window must be a duration between 1s and 24h")
		return def
	}
	return RateLimit{Limit: limit, Window: window}
}

func (l *loader) level(key string, def slog.Level) slog.Level {
	v, ok := l.raw(key)
	if !ok {
		return def
	}
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(v)); err != nil {
		l.fail(key, "must be debug, info, warn or error")
		return def
	}
	return lvl
}

func (l *loader) validate(c *Config) {
	if !slices.Contains([]string{EnvLocal, EnvTest, EnvStaging, EnvProduction}, c.Env) {
		l.fail("APP_ENV", "must be local, test, staging or production")
	}

	if _, _, err := net.SplitHostPort(c.HTTPAddr); err != nil {
		l.fail("HTTP_ADDR", "must be host:port or :port")
	}

	l.validateDatabaseURL(c)

	if c.DBMaxOpenConns < 1 {
		l.fail("DB_MAX_OPEN_CONNS", "must be at least 1")
	}
	if c.DBMaxIdleConns < 0 {
		l.fail("DB_MAX_IDLE_CONNS", "must not be negative")
	}
	if c.DBMaxIdleConns > c.DBMaxOpenConns {
		l.fail("DB_MAX_IDLE_CONNS", "must not exceed DB_MAX_OPEN_CONNS")
	}
	if c.DBConnMaxLife <= 0 {
		l.fail("DB_CONN_MAX_LIFETIME", "must be positive")
	}
	if c.ShutdownTimeout <= 0 {
		l.fail("SHUTDOWN_TIMEOUT", "must be positive")
	}
	if c.AuthzCacheSize < 0 || c.AuthzCacheSize > 1_000_000 {
		l.fail("AUTHZ_CACHE_SIZE", "must be between 0 and 1000000")
	}
	// bcrypt accepts 4..31; above 15 a single hash takes seconds.
	switch {
	case c.BcryptCost < 4 || c.BcryptCost > 15:
		l.fail("BCRYPT_COST", "must be between 4 and 15")
	case c.IsDeployed() && c.BcryptCost < 12:
		l.fail("BCRYPT_COST", "must be at least 12 in staging and production")
	}
}

// validateDatabaseURL checks the URL shape without echoing it, because it
// contains the database password.
func (l *loader) validateDatabaseURL(c *Config) {
	const key = "DATABASE_URL"
	if c.DatabaseURL.IsZero() {
		l.fail(key, "is required")
		return
	}
	u, err := url.Parse(c.DatabaseURL.Reveal())
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
		l.fail(key, "must be a postgres:// URL with a host")
		return
	}
	if c.IsDeployed() {
		switch u.Query().Get("sslmode") {
		case "require", "verify-ca", "verify-full":
		default:
			l.fail(key, "must set sslmode to require, verify-ca or verify-full in staging and production")
		}
		if _, hasPassword := u.User.Password(); !hasPassword && u.Query().Get("password") == "" {
			// Password may also come from PGPASSWORD or a passfile; this is
			// only a guard against an obviously incomplete URL.
			if _, ok := l.lookup("PGPASSWORD"); !ok {
				l.fail(key, "must include credentials, or PGPASSWORD must be set, in staging and production")
			}
		}
	}
}
