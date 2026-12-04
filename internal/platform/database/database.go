// Package database opens the PostgreSQL connection pool and defines the
// executor interface repositories depend on.
package database

import (
	"context"
	"database/sql"
	"errors"
	"time"

	// Registers the "pgx" database/sql driver.
	_ "github.com/jackc/pgx/v5/stdlib"
)

// Executor is implemented by both *sql.DB and *sql.Tx, so repository code
// runs unchanged inside or outside a service-owned transaction.
type Executor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

var (
	_ Executor = (*sql.DB)(nil)
	_ Executor = (*sql.Tx)(nil)
)

// PoolConfig sets connection-pool limits. Budget limits across replicas:
// replicas * MaxOpenConns + reserve <= database max_connections.
type PoolConfig struct {
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
}

// ErrInvalidSettings is returned when the connection URL cannot be parsed.
// The URL itself is never included because it contains credentials.
var ErrInvalidSettings = errors.New("open database: invalid connection settings")

// Open configures a pool for url. It does not connect: the API starts even
// when PostgreSQL is down and reports that through readiness instead.
func Open(url string, pool PoolConfig) (*sql.DB, error) {
	db, err := sql.Open("pgx", url)
	if err != nil {
		return nil, ErrInvalidSettings
	}
	db.SetMaxOpenConns(pool.MaxOpenConns)
	db.SetMaxIdleConns(pool.MaxIdleConns)
	db.SetConnMaxLifetime(pool.ConnMaxLifetime)
	return db, nil
}
