//go:build integration

package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sakibcoolz/USI/internal/audit"
	"github.com/sakibcoolz/USI/internal/pagination"
	"github.com/sakibcoolz/USI/internal/rbac"
	"github.com/sakibcoolz/USI/internal/user"
)

// Workload for the plan checks (docs/performance.md). One large tenant
// shares every table with a second, noisy tenant and the seeded ones, so
// the planner must use the tenant-leading indexes to stay fast.
const (
	tenantBig   = "1f000000-0000-7000-8000-000000000001"
	tenantNoise = "1f000000-0000-7000-8000-000000000002"

	bigMembers  = 50_000
	auditRows   = 300_000 // two thirds in tenantBig, one third in tenantNoise
	bigRoles    = 2_000
	actorPool   = 500
	targetPool  = 20_000
	pageLimit   = pagination.DefaultPageSize
	planTimeout = 2 * time.Minute
)

var workloadSQL = []string{
	`INSERT INTO tenants (id, code, name) VALUES ('` + tenantBig + `', 'bigco', 'Big Co'), ('` + tenantNoise + `', 'noise', 'Noise')`,
	fmt.Sprintf(`INSERT INTO users (email, password_hash)
		SELECT 'u' || g || '@big.example', 'not-a-hash' FROM generate_series(1, %d) g`, bigMembers),
	// Memberships join over two minutes, one per few milliseconds; 1%% inactive.
	`INSERT INTO tenant_users (tenant_id, user_id, status, created_at)
		SELECT '` + tenantBig + `', id,
		       CASE WHEN row_number() OVER (ORDER BY id) % 100 = 0 THEN 'inactive' ELSE 'active' END,
		       now() - interval '1 day' + (row_number() OVER (ORDER BY id)) * interval '2 milliseconds'
		FROM users WHERE email LIKE '%@big.example'`,
	fmt.Sprintf(`INSERT INTO roles (tenant_id, name, created_at)
		SELECT '`+tenantBig+`', 'role-' || g, now() - interval '1 day' + g * interval '1 second'
		FROM generate_series(1, %d) g`, bigRoles),
	// Twelve event kinds, one of them rare; 500 actors; 20k targets; one
	// entry a second going back about three and a half days.
	fmt.Sprintf(`WITH actors AS (
		    SELECT array_agg(id) AS ids FROM (SELECT id FROM users WHERE email LIKE '%%@big.example' ORDER BY id LIMIT %d) s
		)
		INSERT INTO audit_logs (tenant_id, event, actor_user_id, target_type, target_id, outcome, metadata, created_at)
		SELECT CASE WHEN g %% 3 = 0 THEN '`+tenantNoise+`'::uuid ELSE '`+tenantBig+`'::uuid END,
		       CASE WHEN g %% 1000 = 0 THEN 'tenant.updated'
		            ELSE (ARRAY['auth.login.succeeded','auth.login.failed','auth.session.refreshed','auth.session.revoked',
		                        'membership.created','membership.updated','role.created','role.updated',
		                        'role.permission_granted','member.role_assigned','member.role_revoked'])[1 + g %% 11] END,
		       actors.ids[1 + g %% %d], 'membership', 'm-' || (g %% %d), 'success', '{}'::jsonb,
		       now() - g * interval '1 second'
		FROM generate_series(1, %d) g, actors`, actorPool, actorPool, targetPool, auditRows),
	// Every member holds one custom role; every custom role grants three keys.
	`INSERT INTO user_roles (tenant_id, tenant_user_id, role_id)
		SELECT tm.tenant_id, tm.id, r.id
		FROM (SELECT tenant_id, id, row_number() OVER (ORDER BY id) AS n FROM tenant_users WHERE tenant_id = '` + tenantBig + `') tm
		JOIN (SELECT id, row_number() OVER (ORDER BY id) AS n FROM roles WHERE tenant_id = '` + tenantBig + `') r
		  ON r.n = 1 + tm.n % 2000`,
	`INSERT INTO role_permissions (tenant_id, role_id, permission_id)
		SELECT r.tenant_id, r.id, p.id
		FROM roles r CROSS JOIN LATERAL (SELECT id FROM permissions ORDER BY key LIMIT 3) p
		WHERE r.tenant_id = '` + tenantBig + `'`,
	`ANALYZE`,
}

// planCapture is a database.Executor that runs EXPLAIN ANALYZE for every
// query it is given, then runs the query itself. Repositories run their
// real SQL through it unchanged.
type planCapture struct {
	db    *sql.DB
	plans []planResult
	err   error // an EXPLAIN failure inside QueryRowContext
}

type planNode struct {
	NodeType          string     `json:"Node Type"`
	RelationName      string     `json:"Relation Name"`
	IndexName         string     `json:"Index Name"`
	ActualRows        float64    `json:"Actual Rows"`
	ActualLoops       float64    `json:"Actual Loops"`
	RowsRemovedFilter float64    `json:"Rows Removed by Filter"`
	SharedHit         float64    `json:"Shared Hit Blocks"`
	SharedRead        float64    `json:"Shared Read Blocks"`
	Plans             []planNode `json:"Plans"`
}

type planResult struct {
	Plan          planNode `json:"Plan"`
	PlanningTime  float64  `json:"Planning Time"`
	ExecutionTime float64  `json:"Execution Time"`
}

func (p *planCapture) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	return p.db.ExecContext(ctx, q, args...)
}

func (p *planCapture) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	if err := p.explain(ctx, q, args); err != nil && p.err == nil {
		p.err = err
	}
	return p.db.QueryRowContext(ctx, q, args...)
}

func (p *planCapture) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	if err := p.explain(ctx, q, args); err != nil {
		return nil, err
	}
	return p.db.QueryContext(ctx, q, args...)
}

func (p *planCapture) explain(ctx context.Context, q string, args []any) error {
	var raw []byte
	if err := p.db.QueryRowContext(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+q, args...).Scan(&raw); err != nil {
		return fmt.Errorf("explain: %w", err)
	}
	var out []planResult
	if err := json.Unmarshal(raw, &out); err != nil || len(out) != 1 {
		return fmt.Errorf("decode plan: %v", err)
	}
	p.plans = append(p.plans, out[0])
	return nil
}

func (p *planCapture) last() planResult { return p.plans[len(p.plans)-1] }

func walk(n planNode, fn func(planNode)) {
	fn(n)
	for _, c := range n.Plans {
		walk(c, fn)
	}
}

// summary renders the plan's scan nodes on one line.
func (r planResult) summary() string {
	var parts []string
	walk(r.Plan, func(n planNode) {
		if !strings.Contains(n.NodeType, "Scan") {
			return
		}
		s := n.NodeType + " " + n.RelationName
		if n.IndexName != "" {
			s += " using " + n.IndexName
		}
		s += fmt.Sprintf(" rows=%.0f loops=%.0f", n.ActualRows, n.ActualLoops)
		if n.RowsRemovedFilter > 0 {
			s += fmt.Sprintf(" removed=%.0f", n.RowsRemovedFilter)
		}
		parts = append(parts, s)
	})
	return strings.Join(parts, "; ")
}

// scanOf returns the scan node on table.
func (r planResult) scanOf(table string) (planNode, bool) {
	var found planNode
	ok := false
	walk(r.Plan, func(n planNode) {
		if n.RelationName == table && strings.Contains(n.NodeType, "Scan") && !ok {
			found, ok = n, true
		}
	})
	return found, ok
}

// TestListQueryPlans loads the workload, runs every tenant list query
// shape through its repository and checks that each one is served by a
// tenant-leading index. Measurements are logged with -v and recorded in
// docs/performance.md.
func TestListQueryPlans(t *testing.T) {
	if testing.Short() {
		t.Skip("loads a large workload")
	}
	db := seededDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), planTimeout)
	defer cancel()

	start := time.Now()
	for _, q := range workloadSQL {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("workload: %v\n%s", err, q)
		}
	}
	t.Logf("workload: %d members, %d roles, %d audit entries (%d in bigco), loaded in %s",
		bigMembers, bigRoles, auditRows, auditRows-auditRows/3, time.Since(start).Round(time.Millisecond))

	pc := &planCapture{db: db}
	var actor string
	if err := db.QueryRowContext(ctx, `SELECT actor_user_id FROM audit_logs WHERE tenant_id = $1 LIMIT 1`, tenantBig).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	// A cursor about half way through bigco's history.
	var mid pagination.Key
	if err := db.QueryRowContext(ctx, `SELECT created_at, id FROM audit_logs WHERE tenant_id = $1 ORDER BY created_at DESC, id DESC OFFSET 100000 LIMIT 1`, tenantBig).
		Scan(&mid.CreatedAt, &mid.ID); err != nil {
		t.Fatal(err)
	}
	var midMember pagination.Key
	if err := db.QueryRowContext(ctx, `SELECT created_at, id FROM tenant_users WHERE tenant_id = $1 ORDER BY created_at, id OFFSET 25000 LIMIT 1`, tenantBig).
		Scan(&midMember.CreatedAt, &midMember.ID); err != nil {
		t.Fatal(err)
	}
	since := time.Now().Add(-26 * time.Hour)
	until := time.Now().Add(-25 * time.Hour)

	first := pagination.Params{Limit: pageLimit}
	cases := []struct {
		name  string
		run   func() error
		table string
		index string
		// exact: the index returns rows already filtered and in order,
		// so the scan reads at most one page plus one row.
		exact bool
	}{
		{"audit: first page", func() error { _, err := audit.Repository{}.List(ctx, pc, tenantBig, audit.Filter{}, first); return err },
			"audit_logs", "audit_logs_tenant_history_idx", true},
		{"audit: deep page", func() error {
			_, err := audit.Repository{}.List(ctx, pc, tenantBig, audit.Filter{}, pagination.Params{Limit: pageLimit, After: &mid})
			return err
		}, "audit_logs", "audit_logs_tenant_history_idx", true},
		{"audit: common event", func() error {
			_, err := audit.Repository{}.List(ctx, pc, tenantBig, audit.Filter{Event: "role.created"}, first)
			return err
		}, "audit_logs", "audit_logs_tenant_event_idx", true},
		{"audit: rare event", func() error {
			_, err := audit.Repository{}.List(ctx, pc, tenantBig, audit.Filter{Event: "tenant.updated"}, first)
			return err
		}, "audit_logs", "audit_logs_tenant_event_idx", true},
		{"audit: actor", func() error {
			_, err := audit.Repository{}.List(ctx, pc, tenantBig, audit.Filter{ActorUserID: actor}, first)
			return err
		}, "audit_logs", "audit_logs_tenant_actor_idx", true},
		{"audit: target", func() error {
			_, err := audit.Repository{}.List(ctx, pc, tenantBig, audit.Filter{TargetType: "membership", TargetID: "m-42"}, first)
			return err
		}, "audit_logs", "audit_logs_tenant_target_idx", true},
		{"audit: one-hour window", func() error {
			_, err := audit.Repository{}.List(ctx, pc, tenantBig, audit.Filter{Since: &since, Until: &until}, first)
			return err
		}, "audit_logs", "audit_logs_tenant_history_idx", true},
		{"members: first page", func() error {
			_, err := user.Repository{}.List(ctx, pc, tenantBig, user.ListFilter{}, first)
			return err
		},
			"tenant_users", "tenant_users_tenant_live_list_idx", true},
		{"members: inactive (1%)", func() error {
			_, err := user.Repository{}.List(ctx, pc, tenantBig, user.ListFilter{Status: "inactive"}, first)
			return err
		}, "tenant_users", "tenant_users_tenant_live_list_idx", false},
		{"members: email prefix", func() error {
			_, err := user.Repository{}.List(ctx, pc, tenantBig, user.ListFilter{EmailPrefix: "u4999"}, first)
			return err
		}, "users", "users_email_pattern_idx", false},
		{"members: deep page", func() error {
			_, err := user.Repository{}.List(ctx, pc, tenantBig, user.ListFilter{}, pagination.Params{Limit: pageLimit, After: &midMember})
			return err
		}, "tenant_users", "tenant_users_tenant_live_list_idx", true},
		{"effective permissions", func() error {
			_, err := rbac.Repository{}.EffectivePermissions(ctx, pc, tenantBig, midMember.ID)
			return err
		}, "user_roles", "user_roles_pkey", false},
		{"roles: first page", func() error { _, err := rbac.Repository{}.ListRoles(ctx, pc, tenantBig, first); return err },
			"roles", "roles_tenant_live_list_idx", true},
	}

	for _, c := range cases {
		// The second run is the measured one, with a warm cache.
		for range 2 {
			if err := c.run(); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if pc.err != nil {
				t.Fatalf("%s: %v", c.name, pc.err)
			}
		}
		r := pc.last()
		t.Logf("%-24s exec=%.3fms plan=%.3fms | %s", c.name, r.ExecutionTime, r.PlanningTime, r.summary())

		walk(r.Plan, func(n planNode) {
			if n.NodeType == "Seq Scan" && n.RelationName != "permissions" {
				t.Errorf("%s: sequential scan on %s: %s", c.name, n.RelationName, r.summary())
			}
		})
		scan, ok := r.scanOf(c.table)
		if !ok || scan.IndexName != c.index {
			t.Errorf("%s: %s scanned via %q, want %s: %s", c.name, c.table, scan.IndexName, c.index, r.summary())
			continue
		}
		if c.exact && (scan.ActualRows > float64(pageLimit+1) || scan.RowsRemovedFilter > 0) {
			t.Errorf("%s: index scan read %.0f rows and discarded %.0f; want at most %d and none", c.name, scan.ActualRows, scan.RowsRemovedFilter, pageLimit+1)
		}
	}
}
