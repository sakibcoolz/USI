//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	neturl "net/url"
	"testing"
	"time"

	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/platform/migrate"
	"github.com/sakibcoolz/USI/migrations"
	"github.com/sakibcoolz/USI/seeds"
)

// Seed fixture IDs, mirrored from seeds/dev.sql.
const (
	tenantAcme   = "10000000-0000-7000-8000-000000000001"
	tenantGlobex = "10000000-0000-7000-8000-000000000002"

	userAlice = "20000000-0000-7000-8000-000000000001"
	userBob   = "20000000-0000-7000-8000-000000000002"
	userCarol = "20000000-0000-7000-8000-000000000003"

	memberAliceAcme   = "30000000-0000-7000-8000-000000000001"
	memberBobAcme     = "30000000-0000-7000-8000-000000000002"
	memberAliceGlobex = "30000000-0000-7000-8000-000000000003"
	memberCarolGlobex = "30000000-0000-7000-8000-000000000004"

	roleAcmeAdmin     = "40000000-0000-7000-8000-000000000001"
	roleAcmeViewer    = "40000000-0000-7000-8000-000000000002"
	roleGlobexAuditor = "40000000-0000-7000-8000-000000000003"

	auditAcme   = "60000000-0000-7000-8000-000000000001"
	auditGlobex = "60000000-0000-7000-8000-000000000002"
)

// freshDB creates an empty database on the server named by
// USI_TEST_DATABASE_URL and drops it when the test ends.
func freshDB(t *testing.T) *sql.DB {
	t.Helper()
	ctx := context.Background()

	admin, err := database.Open(databaseURL(t), database.PoolConfig{MaxOpenConns: 1, ConnMaxLifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })

	var b [6]byte
	_, _ = rand.Read(b[:])
	name := "usi_test_" + hex.EncodeToString(b[:])
	// name is generated from hex digits only, so formatting it into DDL is safe.
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create database: %v", err)
	}

	u, err := neturl.Parse(databaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	db, err := database.Open(u.String(), database.PoolConfig{MaxOpenConns: 5, MaxIdleConns: 2, ConnMaxLifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_ = db.Close()
		if _, err := admin.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)"); err != nil {
			t.Errorf("drop database %s: %v", name, err)
		}
	})
	return db
}

func newRunner(t *testing.T, db *sql.DB) *migrate.Runner {
	t.Helper()
	r, err := migrate.New(db, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// migratedDB returns a fresh database with every migration applied.
func migratedDB(t *testing.T) *sql.DB {
	t.Helper()
	db := freshDB(t)
	if _, err := newRunner(t, db).Up(context.Background()); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	return db
}

// seededDB returns a migrated database loaded with development seeds.
func seededDB(t *testing.T) *sql.DB {
	t.Helper()
	db := migratedDB(t)
	if err := seeds.Apply(context.Background(), db); err != nil {
		t.Fatalf("apply seeds: %v", err)
	}
	return db
}
