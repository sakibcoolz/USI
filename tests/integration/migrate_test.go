//go:build integration

package integration

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/sakibcoolz/USI/internal/platform/health"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
	"github.com/sakibcoolz/USI/internal/platform/migrate"
	"github.com/sakibcoolz/USI/migrations"
	"github.com/sakibcoolz/USI/seeds"
)

func TestMigrationsApplyToCleanDatabase(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := freshDB(t)
	r := newRunner(t, db)

	applied, err := r.Up(ctx)
	if err != nil {
		t.Fatalf("Up() error = %v", err)
	}
	if !slices.Equal(applied, []int{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("Up() applied %v, want [1 2 3 4 5 6 7 8]", applied)
	}

	again, err := r.Up(ctx)
	if err != nil || len(again) != 0 {
		t.Fatalf("second Up() = %v, %v; want nothing applied", again, err)
	}

	statuses, err := r.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range statuses {
		if s.AppliedAt == nil {
			t.Errorf("%04d_%s not applied", s.Version, s.Name)
		}
	}
	if err := r.PingContext(ctx); err != nil {
		t.Fatalf("PingContext() after Up = %v", err)
	}

	var tables []string
	rows, err := db.QueryContext(ctx, `SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	want := []string{"audit_logs", "permissions", "platform_admins", "platform_refresh_tokens", "platform_sessions", "rate_limits", "refresh_tokens", "role_permissions", "roles", "schema_migrations", "sessions", "tenant_users", "tenants", "user_roles", "users"}
	if !slices.Equal(tables, want) {
		t.Fatalf("tables = %v, want %v", tables, want)
	}

	var permissionCount int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM permissions`).Scan(&permissionCount); err != nil {
		t.Fatal(err)
	}
	if permissionCount != 20 {
		t.Fatalf("permission catalog has %d keys, want 20 (docs/permissions.md)", permissionCount)
	}
}

func TestConcurrentRunnersApplyEachMigrationOnce(t *testing.T) {
	t.Parallel()
	db := freshDB(t)

	const runners = 4
	var wg sync.WaitGroup
	results := make([][]int, runners)
	errs := make([]error, runners)
	for i := range runners {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := migrate.New(db, migrations.FS)
			if err != nil {
				errs[i] = err
				return
			}
			results[i], errs[i] = r.Up(context.Background())
		}()
	}
	wg.Wait()

	var all []int
	for i := range runners {
		if errs[i] != nil {
			t.Fatalf("runner %d: %v", i, errs[i])
		}
		all = append(all, results[i]...)
	}
	slices.Sort(all)
	if !slices.Equal(all, []int{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("migrations applied across runners = %v, want each exactly once", all)
	}
}

func TestFailedMigrationLeavesNoPartialState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := freshDB(t)

	r, err := migrate.New(db, fstest.MapFS{
		"0001_ok.sql":     {Data: []byte("CREATE TABLE first_table (id int);")},
		"0002_broken.sql": {Data: []byte("CREATE TABLE half_done (id int); SELECT 1/0;")},
	})
	if err != nil {
		t.Fatal(err)
	}

	applied, err := r.Up(ctx)
	if err == nil {
		t.Fatal("Up() error = nil, want division-by-zero failure")
	}
	if !slices.Equal(applied, []int{1}) {
		t.Fatalf("applied = %v, want [1]", applied)
	}

	var halfDone, recorded bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('half_done') IS NOT NULL`).Scan(&halfDone); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 2)`).Scan(&recorded); err != nil {
		t.Fatal(err)
	}
	if halfDone || recorded {
		t.Fatalf("failed migration left state: table=%v recorded=%v", halfDone, recorded)
	}
}

func TestAppliedMigrationsAreImmutable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := freshDB(t)

	original := fstest.MapFS{
		"0001_a.sql": {Data: []byte("CREATE TABLE a (id int);")},
		"0002_b.sql": {Data: []byte("CREATE TABLE b (id int);")},
	}
	r, err := migrate.New(db, original)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Up(ctx); err != nil {
		t.Fatal(err)
	}

	t.Run("edited file", func(t *testing.T) {
		edited, err := migrate.New(db, fstest.MapFS{
			"0001_a.sql": {Data: []byte("CREATE TABLE a (id bigint);")},
			"0002_b.sql": original["0002_b.sql"],
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := edited.Up(ctx); !errors.Is(err, migrate.ErrChecksumMismatch) {
			t.Fatalf("Up() error = %v, want ErrChecksumMismatch", err)
		}
		if err := edited.PingContext(ctx); !errors.Is(err, migrate.ErrChecksumMismatch) {
			t.Fatalf("PingContext() error = %v, want ErrChecksumMismatch", err)
		}
	})

	t.Run("older build", func(t *testing.T) {
		older, err := migrate.New(db, fstest.MapFS{"0001_a.sql": original["0001_a.sql"]})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := older.Up(ctx); !errors.Is(err, migrate.ErrUnknownApplied) {
			t.Fatalf("Up() error = %v, want ErrUnknownApplied", err)
		}
	})
}

// TestReadinessRequiresCurrentSchema exercises the readiness wiring used by
// cmd/api: 503 before migrations, 200 after.
func TestReadinessRequiresCurrentSchema(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := freshDB(t)
	r := newRunner(t, db)

	h, err := health.NewHandler(0,
		health.Check{Name: "postgres", Checker: db},
		health.Check{Name: "schema", Checker: r},
	)
	if err != nil {
		t.Fatal(err)
	}
	ready := func() int {
		rec := httptest.NewRecorder()
		httpx.WithRequestID(slog.New(slog.DiscardHandler))(http.HandlerFunc(h.Ready)).
			ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
		return rec.Code
	}

	if err := r.PingContext(ctx); !errors.Is(err, migrate.ErrSchemaBehind) {
		t.Fatalf("PingContext() before Up = %v, want ErrSchemaBehind", err)
	}
	if got := ready(); got != http.StatusServiceUnavailable {
		t.Fatalf("ready before migrations = %d, want 503", got)
	}
	if _, err := r.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if got := ready(); got != http.StatusOK {
		t.Fatalf("ready after migrations = %d, want 200", got)
	}
}

func TestSeedsAreRepeatable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := migratedDB(t)

	counts := func() map[string]int {
		out := map[string]int{}
		for _, table := range []string{"tenants", "users", "tenant_users", "roles", "role_permissions", "user_roles", "platform_admins"} {
			var n int
			// Table names come from the fixed list above.
			if err := db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil {
				t.Fatal(err)
			}
			out[table] = n
		}
		return out
	}

	want := map[string]int{"tenants": 2, "users": 4, "tenant_users": 4, "roles": 6, "role_permissions": 63, "user_roles": 6, "platform_admins": 1}
	for run := 1; run <= 2; run++ {
		if err := seeds.Apply(ctx, db); err != nil {
			t.Fatalf("seed run %d: %v", run, err)
		}
		got := counts()
		for table, n := range want {
			if got[table] != n {
				t.Errorf("after run %d: %s has %d rows, want %d", run, table, got[table], n)
			}
		}
	}

	// alice is the shared user: one identity, one membership in each tenant.
	var aliceTenants int
	if err := db.QueryRowContext(ctx,
		`SELECT count(DISTINCT tenant_id) FROM tenant_users WHERE user_id = $1 AND deleted_at IS NULL`, userAlice,
	).Scan(&aliceTenants); err != nil {
		t.Fatal(err)
	}
	if aliceTenants != 2 {
		t.Fatalf("alice belongs to %d tenants, want 2", aliceTenants)
	}

	// The two tenants' custom roles grant non-overlapping permission sets.
	// System roles grant everything and are excluded.
	var shared int
	if err := db.QueryRowContext(ctx, `
		SELECT count(*) FROM (
			SELECT rp.permission_id FROM role_permissions rp
			JOIN roles r ON r.tenant_id = rp.tenant_id AND r.id = rp.role_id
			WHERE rp.tenant_id = $1 AND NOT r.is_system
			INTERSECT
			SELECT rp.permission_id FROM role_permissions rp
			JOIN roles r ON r.tenant_id = rp.tenant_id AND r.id = rp.role_id
			WHERE rp.tenant_id = $2 AND NOT r.is_system
		) overlap`, tenantAcme, tenantGlobex,
	).Scan(&shared); err != nil {
		t.Fatal(err)
	}
	if shared != 0 {
		t.Fatalf("tenants share %d granted permissions, want 0", shared)
	}
}
