// Package migrate applies ordered, forward-only SQL migrations to PostgreSQL.
//
// Migration files are named NNNN_description.sql. Each one runs in its own
// transaction together with the insert that records it in
// schema_migrations, so a failed migration leaves no partial state. A
// session-level advisory lock serializes concurrent runners, so starting
// several at once is safe. Applied migrations are immutable: the runner
// stores a SHA-256 checksum per version and refuses to continue if an applied
// file changed or disappeared.
package migrate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"time"
)

// lockKey is the pg_advisory_lock key reserved for migrations ("usi-mig").
const lockKey int64 = 0x7573692d6d6967

var fileName = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`)

// Migration is one parsed migration file.
type Migration struct {
	Version  int
	Name     string
	SQL      string
	Checksum string
}

// Applied is a row of schema_migrations.
type Applied struct {
	Version   int
	Name      string
	Checksum  string
	AppliedAt time.Time
}

// Status pairs a known migration with its applied record, if any.
type Status struct {
	Migration
	AppliedAt *time.Time
}

// ErrChecksumMismatch means an applied migration file was edited.
var ErrChecksumMismatch = errors.New("migrate: applied migration changed")

// ErrUnknownApplied means the database has a version that no file provides,
// usually because the binary is older than the database.
var ErrUnknownApplied = errors.New("migrate: database has a migration unknown to this build")

// Load reads and validates every *.sql file at the root of fsys. Versions
// must be unique, positive and contiguous from 1.
func Load(fsys fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("migrate: read migrations: %w", err)
	}

	var out []Migration
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".sql" {
			continue
		}
		m := fileName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("migrate: %s: name must match NNNN_description.sql", e.Name())
		}
		version, _ := strconv.Atoi(m[1])
		body, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return nil, fmt.Errorf("migrate: read %s: %w", e.Name(), err)
		}
		sum := sha256.Sum256(body)
		out = append(out, Migration{Version: version, Name: m[2], SQL: string(body), Checksum: hex.EncodeToString(sum[:])})
	}

	slices.SortFunc(out, func(a, b Migration) int { return a.Version - b.Version })
	for i, m := range out {
		if m.Version != i+1 {
			return nil, fmt.Errorf("migrate: versions must be contiguous from 0001; found %04d at position %d", m.Version, i+1)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("migrate: no migrations found")
	}
	return out, nil
}

// Runner applies migrations to one database.
type Runner struct {
	db         *sql.DB
	migrations []Migration
}

// New loads migrations from fsys and returns a Runner for db.
func New(db *sql.DB, fsys fs.FS) (*Runner, error) {
	if db == nil {
		return nil, errors.New("migrate: nil database")
	}
	ms, err := Load(fsys)
	if err != nil {
		return nil, err
	}
	return &Runner{db: db, migrations: ms}, nil
}

// Latest returns the highest known migration version.
func (r *Runner) Latest() int { return r.migrations[len(r.migrations)-1].Version }

const createTable = `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    integer     PRIMARY KEY,
    name       text        NOT NULL,
    checksum   text        NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
)`

// Up applies every pending migration and returns the versions applied.
func (r *Runner) Up(ctx context.Context) ([]int, error) {
	conn, err := r.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("migrate: connect: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, lockKey); err != nil {
		return nil, fmt.Errorf("migrate: acquire lock: %w", err)
	}
	defer func() {
		// Use a fresh context so the lock is released even after cancellation.
		_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, lockKey)
	}()

	if _, err := conn.ExecContext(ctx, createTable); err != nil {
		return nil, fmt.Errorf("migrate: create schema_migrations: %w", err)
	}

	applied, err := readApplied(ctx, conn)
	if err != nil {
		return nil, err
	}
	if err := r.verify(applied); err != nil {
		return nil, err
	}

	var done []int
	for _, m := range r.migrations {
		if _, ok := applied[m.Version]; ok {
			continue
		}
		if err := apply(ctx, conn, m); err != nil {
			return done, err
		}
		done = append(done, m.Version)
	}
	return done, nil
}

func apply(ctx context.Context, conn *sql.Conn, m Migration) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("migrate: %04d_%s: begin: %w", m.Version, m.Name, err)
	}
	defer func() { _ = tx.Rollback() }()

	// No arguments, so the driver uses the simple protocol, which allows
	// several statements in one call.
	if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
		return fmt.Errorf("migrate: %04d_%s: %w", m.Version, m.Name, err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, name, checksum) VALUES ($1, $2, $3)`,
		m.Version, m.Name, m.Checksum,
	); err != nil {
		return fmt.Errorf("migrate: %04d_%s: record: %w", m.Version, m.Name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("migrate: %04d_%s: commit: %w", m.Version, m.Name, err)
	}
	return nil
}

// Status reports every known migration and when it was applied. It does
// not create schema_migrations.
func (r *Runner) Status(ctx context.Context) ([]Status, error) {
	applied, err := r.applied(ctx)
	if err != nil {
		return nil, err
	}
	if err := r.verify(applied); err != nil {
		return nil, err
	}
	out := make([]Status, 0, len(r.migrations))
	for _, m := range r.migrations {
		s := Status{Migration: m}
		if a, ok := applied[m.Version]; ok {
			at := a.AppliedAt
			s.AppliedAt = &at
		}
		out = append(out, s)
	}
	return out, nil
}

// ErrSchemaBehind means migrations are pending.
var ErrSchemaBehind = errors.New("migrate: schema is behind this build")

// PingContext reports whether the database schema exactly matches this
// build: every migration applied, none unknown, no checksum drift. It lets a
// Runner serve as a readiness check.
func (r *Runner) PingContext(ctx context.Context) error {
	applied, err := r.applied(ctx)
	if err != nil {
		return err
	}
	if err := r.verify(applied); err != nil {
		return err
	}
	if len(applied) < len(r.migrations) {
		return fmt.Errorf("%w: %d of %d applied", ErrSchemaBehind, len(applied), len(r.migrations))
	}
	return nil
}

func (r *Runner) applied(ctx context.Context) (map[int]Applied, error) {
	var exists bool
	if err := r.db.QueryRowContext(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&exists); err != nil {
		return nil, fmt.Errorf("migrate: check schema_migrations: %w", err)
	}
	if !exists {
		return map[int]Applied{}, nil
	}
	return readApplied(ctx, r.db)
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func readApplied(ctx context.Context, q querier) (map[int]Applied, error) {
	rows, err := q.QueryContext(ctx, `SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, fmt.Errorf("migrate: read schema_migrations: %w", err)
	}
	defer rows.Close()

	out := map[int]Applied{}
	for rows.Next() {
		var a Applied
		if err := rows.Scan(&a.Version, &a.Name, &a.Checksum, &a.AppliedAt); err != nil {
			return nil, fmt.Errorf("migrate: scan schema_migrations: %w", err)
		}
		out[a.Version] = a
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("migrate: read schema_migrations: %w", err)
	}
	return out, nil
}

// verify checks applied rows against the known files.
func (r *Runner) verify(applied map[int]Applied) error {
	known := map[int]Migration{}
	for _, m := range r.migrations {
		known[m.Version] = m
	}
	versions := make([]int, 0, len(applied))
	for v := range applied {
		versions = append(versions, v)
	}
	slices.Sort(versions)
	for _, v := range versions {
		m, ok := known[v]
		if !ok {
			return fmt.Errorf("%w: version %04d", ErrUnknownApplied, v)
		}
		if applied[v].Checksum != m.Checksum {
			return fmt.Errorf("%w: %04d_%s", ErrChecksumMismatch, m.Version, m.Name)
		}
	}
	return nil
}
