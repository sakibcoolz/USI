// Package ratelimit enforces fixed-window request limits shared by every
// replica through PostgreSQL (ADR 0007).
//
// Each attempt is one upsert into rate_limits. The window is computed from
// the database clock, so replicas with skewed clocks still agree on it. Keys
// are stored only as SHA-256 hashes of the rule name and the limited value,
// so the table never holds an address or an email.
package ratelimit

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/platform/database"
)

// Rule limits Limit attempts per Window for one kind of key. A Rule with
// Limit < 1 allows everything and touches no storage.
type Rule struct {
	Name   string
	Limit  int
	Window time.Duration
}

// Enabled reports whether the rule limits anything.
func (r Rule) Enabled() bool { return r.Limit > 0 }

// pruneOneIn is how often, on average, an attempt also deletes counters
// whose windows ended long ago. Rows are disposable, so this only bounds the
// table size.
const pruneOneIn = 100

// maxWindow bounds rule windows; pruning keeps rows this long.
const maxWindow = 24 * time.Hour

// Limiter counts attempts in PostgreSQL.
type Limiter struct {
	ex   database.Executor
	roll func() bool
}

// New returns a Limiter that stores counters through ex.
func New(ex database.Executor) (*Limiter, error) {
	if ex == nil {
		return nil, errors.New("ratelimit: New requires an executor")
	}
	return &Limiter{ex: ex, roll: func() bool { return rand.IntN(pruneOneIn) == 0 }}, nil
}

// Validate reports a rule that cannot be stored.
func (r Rule) Validate() error {
	if r.Name == "" {
		return errors.New("ratelimit: rule needs a name")
	}
	if r.Enabled() && (r.Window < time.Second || r.Window > maxWindow) {
		return fmt.Errorf("ratelimit: rule %s window must be between 1s and %s", r.Name, maxWindow)
	}
	return nil
}

// Allow records one attempt for key under rule. It returns
// *apperr.RateLimitedError, which matches apperr.ErrRateLimited, once the
// attempt exceeds the rule's limit in the current window.
func (l *Limiter) Allow(ctx context.Context, rule Rule, key string) error {
	if !rule.Enabled() {
		return nil
	}
	if err := rule.Validate(); err != nil {
		return err
	}
	var (
		hits      int64
		remaining float64
	)
	err := l.ex.QueryRowContext(ctx, upsertSQL, rule.Name, Hash(rule.Name, key), int64(rule.Window/time.Second)).Scan(&hits, &remaining)
	if err != nil {
		return fmt.Errorf("ratelimit: count %s: %w", rule.Name, err)
	}
	if l.roll() {
		// Best effort: a failed prune only leaves stale rows behind.
		_, _ = l.ex.ExecContext(ctx, pruneSQL)
	}
	if hits > int64(rule.Limit) {
		return &apperr.RateLimitedError{RetryAfter: time.Duration(remaining * float64(time.Second))}
	}
	return nil
}

// Hash returns the stored key: SHA-256 over the rule name, a separator and
// the limited value.
func Hash(rule, key string) []byte {
	h := sha256.New()
	h.Write([]byte(rule))
	h.Write([]byte{0})
	h.Write([]byte(key))
	return h.Sum(nil)
}

// upsertSQL starts a new window or counts one more attempt in the current
// one, and returns the count and the seconds left in the window. $3 is the
// window length in whole seconds.
const upsertSQL = `
WITH w AS (
    SELECT to_timestamp(floor(extract(epoch FROM statement_timestamp()) / $3::bigint) * $3::bigint) AS start
)
INSERT INTO rate_limits (rule, key_hash, window_start, hits)
SELECT $1, $2, w.start, 1 FROM w
ON CONFLICT (rule, key_hash) DO UPDATE SET
    hits = CASE WHEN rate_limits.window_start = EXCLUDED.window_start
                THEN LEAST(rate_limits.hits, 2147483646) + 1
                ELSE 1 END,
    window_start = EXCLUDED.window_start
RETURNING hits,
    extract(epoch FROM (window_start + make_interval(secs => $3::bigint) - statement_timestamp()))::float8`

// pruneSQL deletes a bounded batch of counters older than any window.
const pruneSQL = `
DELETE FROM rate_limits
WHERE ctid IN (
    SELECT ctid FROM rate_limits
    WHERE window_start < statement_timestamp() - interval '24 hours'
    LIMIT 1000
)`
