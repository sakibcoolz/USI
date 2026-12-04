//go:build integration

package integration

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// SQLSTATE codes asserted below.
const (
	uniqueViolation     = "23505"
	foreignKeyViolation = "23503"
	checkViolation      = "23514"
	insufficientPriv    = "42501"
)

type constraintCase struct {
	name  string
	setup []string // statements that must succeed first
	stmt  string   // statement under test
	// wantCode empty means stmt must succeed.
	wantCode       string
	wantConstraint string
}

// runConstraintCases runs each case in its own rolled-back transaction on a
// seeded database, so cases cannot affect each other.
func runConstraintCases(t *testing.T, cases []constraintCase) {
	t.Helper()
	db := seededDB(t)
	ctx := context.Background()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()

			for _, s := range tc.setup {
				if _, err := tx.ExecContext(ctx, s); err != nil {
					t.Fatalf("setup %q: %v", s, err)
				}
			}
			_, err = tx.ExecContext(ctx, tc.stmt)

			if tc.wantCode == "" {
				if err != nil {
					t.Fatalf("statement failed, want success: %v", err)
				}
				return
			}
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) {
				t.Fatalf("error = %v, want PostgreSQL error %s", err, tc.wantCode)
			}
			if pgErr.Code != tc.wantCode {
				t.Fatalf("SQLSTATE = %s (%s), want %s", pgErr.Code, pgErr.Message, tc.wantCode)
			}
			if tc.wantConstraint != "" && pgErr.ConstraintName != tc.wantConstraint {
				t.Fatalf("constraint = %q, want %q", pgErr.ConstraintName, tc.wantConstraint)
			}
		})
	}
}

// TestPhase2AcceptanceConstraints proves the three failures named in the
// Phase 2 acceptance criteria happen at the database boundary.
func TestPhase2AcceptanceConstraints(t *testing.T) {
	t.Parallel()
	runConstraintCases(t, []constraintCase{
		{
			name:           "duplicate tenant code",
			stmt:           `INSERT INTO tenants (code, name) VALUES ('acme', 'Another Acme')`,
			wantCode:       uniqueViolation,
			wantConstraint: "tenants_code_key",
		},
		{
			name: "duplicate role permission grant",
			stmt: `INSERT INTO role_permissions (tenant_id, role_id, permission_id)
			       SELECT '` + tenantAcme + `', '` + roleAcmeViewer + `', id FROM permissions WHERE key = 'tenant:read'`,
			wantCode:       uniqueViolation,
			wantConstraint: "role_permissions_pkey",
		},
		{
			name: "duplicate member role assignment",
			stmt: `INSERT INTO user_roles (tenant_id, tenant_user_id, role_id)
			       VALUES ('` + tenantAcme + `', '` + memberBobAcme + `', '` + roleAcmeViewer + `')`,
			wantCode:       uniqueViolation,
			wantConstraint: "user_roles_pkey",
		},
		{
			name: "cross-tenant role assignment: acme member, globex role",
			stmt: `INSERT INTO user_roles (tenant_id, tenant_user_id, role_id)
			       VALUES ('` + tenantAcme + `', '` + memberBobAcme + `', '` + roleGlobexAuditor + `')`,
			wantCode:       foreignKeyViolation,
			wantConstraint: "user_roles_role_fkey",
		},
		{
			name: "cross-tenant role assignment: globex role, acme member",
			stmt: `INSERT INTO user_roles (tenant_id, tenant_user_id, role_id)
			       VALUES ('` + tenantGlobex + `', '` + memberBobAcme + `', '` + roleGlobexAuditor + `')`,
			wantCode:       foreignKeyViolation,
			wantConstraint: "user_roles_membership_fkey",
		},
		{
			name: "same-tenant role assignment succeeds",
			stmt: `INSERT INTO user_roles (tenant_id, tenant_user_id, role_id)
			       VALUES ('` + tenantAcme + `', '` + memberBobAcme + `', '` + roleAcmeAdmin + `')`,
		},
	})
}

func TestIdentityAndMembershipConstraints(t *testing.T) {
	t.Parallel()
	runConstraintCases(t, []constraintCase{
		{name: "tenant code format", stmt: `INSERT INTO tenants (code, name) VALUES ('Bad Code', 'x')`, wantCode: checkViolation, wantConstraint: "tenants_code_format"},
		{name: "tenant code trailing hyphen", stmt: `INSERT INTO tenants (code, name) VALUES ('acme-', 'x')`, wantCode: checkViolation, wantConstraint: "tenants_code_format"},
		{name: "tenant status", stmt: `INSERT INTO tenants (code, name, status) VALUES ('initech', 'Initech', 'deleted')`, wantCode: checkViolation, wantConstraint: "tenants_status_check"},
		{name: "tenant blank name", stmt: `INSERT INTO tenants (code, name) VALUES ('initech', '  ')`, wantCode: checkViolation, wantConstraint: "tenants_name_length"},
		{name: "tenant suspend", stmt: `UPDATE tenants SET status = 'suspended' WHERE code = 'acme'`},
		{name: "duplicate email", stmt: `INSERT INTO users (email, password_hash) VALUES ('alice@example.com', 'x')`, wantCode: uniqueViolation, wantConstraint: "users_email_key"},
		{name: "unnormalized email", stmt: `INSERT INTO users (email, password_hash) VALUES ('Dave@Example.com', 'x')`, wantCode: checkViolation, wantConstraint: "users_email_normalized"},
		{name: "padded email", stmt: `INSERT INTO users (email, password_hash) VALUES (' dave@example.com', 'x')`, wantCode: checkViolation}, // rejected by both the normalization and format checks
		{name: "empty password hash", stmt: `INSERT INTO users (email, password_hash) VALUES ('dave@example.com', '')`, wantCode: checkViolation, wantConstraint: "users_password_hash_present"},
		{
			name:           "second live membership",
			stmt:           `INSERT INTO tenant_users (tenant_id, user_id) VALUES ('` + tenantAcme + `', '` + userBob + `')`,
			wantCode:       uniqueViolation,
			wantConstraint: "tenant_users_live_membership_key",
		},
		{
			name:  "rejoin after soft delete",
			setup: []string{`UPDATE tenant_users SET deleted_at = now() WHERE id = '` + memberBobAcme + `'`},
			stmt:  `INSERT INTO tenant_users (tenant_id, user_id) VALUES ('` + tenantAcme + `', '` + userBob + `')`,
		},
		{
			name: "user joins a second tenant",
			stmt: `INSERT INTO tenant_users (tenant_id, user_id) VALUES ('` + tenantGlobex + `', '` + userBob + `')`,
		},
		{
			name:           "membership status",
			stmt:           `UPDATE tenant_users SET status = 'banned' WHERE id = '` + memberBobAcme + `'`,
			wantCode:       checkViolation,
			wantConstraint: "tenant_users_status_check",
		},
		{
			name:           "membership for missing tenant",
			stmt:           `INSERT INTO tenant_users (tenant_id, user_id) VALUES ('10000000-0000-7000-8000-0000000000ff', '` + userBob + `')`,
			wantCode:       foreignKeyViolation,
			wantConstraint: "tenant_users_tenant_id_fkey",
		},
	})
}

func TestRBACConstraints(t *testing.T) {
	t.Parallel()
	runConstraintCases(t, []constraintCase{
		{
			name:           "duplicate role name ignoring case",
			stmt:           `INSERT INTO roles (tenant_id, name) VALUES ('` + tenantAcme + `', 'Admin')`,
			wantCode:       uniqueViolation,
			wantConstraint: "roles_tenant_name_key",
		},
		{name: "same role name in another tenant", stmt: `INSERT INTO roles (tenant_id, name) VALUES ('` + tenantGlobex + `', 'admin')`},
		{
			name:  "reuse name of deleted role",
			setup: []string{`UPDATE roles SET deleted_at = now() WHERE id = '` + roleAcmeViewer + `'`},
			stmt:  `INSERT INTO roles (tenant_id, name) VALUES ('` + tenantAcme + `', 'viewer')`,
		},
		{
			name: "grant on another tenant's role",
			stmt: `INSERT INTO role_permissions (tenant_id, role_id, permission_id)
			       SELECT '` + tenantGlobex + `', '` + roleAcmeAdmin + `', id FROM permissions WHERE key = 'audit:read'`,
			wantCode:       foreignKeyViolation,
			wantConstraint: "role_permissions_role_fkey",
		},
		{
			name:           "grant of unknown permission",
			stmt:           `INSERT INTO role_permissions (tenant_id, role_id, permission_id) VALUES ('` + tenantAcme + `', '` + roleAcmeAdmin + `', '00000000-0000-7000-8000-000000000000')`,
			wantCode:       foreignKeyViolation,
			wantConstraint: "role_permissions_permission_id_fkey",
		},
		{name: "duplicate permission key", stmt: `INSERT INTO permissions (key) VALUES ('user:read')`, wantCode: uniqueViolation, wantConstraint: "permissions_key_key"},
		{name: "permission key format", stmt: `INSERT INTO permissions (key) VALUES ('User.Read')`, wantCode: checkViolation, wantConstraint: "permissions_key_format"},
	})
}

func TestSessionConstraints(t *testing.T) {
	t.Parallel()
	const session = "50000000-0000-7000-8000-000000000001"
	createSession := `INSERT INTO sessions (id, tenant_id, user_id, tenant_user_id, expires_at)
	                  VALUES ('` + session + `', '` + tenantAcme + `', '` + userAlice + `', '` + memberAliceAcme + `', now() + interval '7 days')`
	token := func(b byte) string {
		return `INSERT INTO refresh_tokens (tenant_id, session_id, token_hash, expires_at)
		        VALUES ('` + tenantAcme + `', '` + session + `', decode(repeat('` + string(rune('a'+b)) + `', 64), 'hex'), now() + interval '7 days')`
	}

	runConstraintCases(t, []constraintCase{
		{name: "valid session", stmt: createSession},
		{
			name: "session user does not own membership",
			stmt: `INSERT INTO sessions (tenant_id, user_id, tenant_user_id, expires_at)
			       VALUES ('` + tenantAcme + `', '` + userCarol + `', '` + memberAliceAcme + `', now() + interval '1 day')`,
			wantCode:       foreignKeyViolation,
			wantConstraint: "sessions_membership_fkey",
		},
		{
			name: "session tenant differs from membership tenant",
			stmt: `INSERT INTO sessions (tenant_id, user_id, tenant_user_id, expires_at)
			       VALUES ('` + tenantGlobex + `', '` + userAlice + `', '` + memberAliceAcme + `', now() + interval '1 day')`,
			wantCode:       foreignKeyViolation,
			wantConstraint: "sessions_membership_fkey",
		},
		{
			name:           "revoked without reason",
			setup:          []string{createSession},
			stmt:           `UPDATE sessions SET revoked_at = now() WHERE id = '` + session + `'`,
			wantCode:       checkViolation,
			wantConstraint: "sessions_revoked_reason_check",
		},
		{
			name:  "revoked with reason",
			setup: []string{createSession},
			stmt:  `UPDATE sessions SET revoked_at = now(), revoked_reason = 'logout' WHERE id = '` + session + `'`,
		},
		{
			name:  "refresh token on another tenant's session",
			setup: []string{createSession},
			stmt: `INSERT INTO refresh_tokens (tenant_id, session_id, token_hash, expires_at)
			       VALUES ('` + tenantGlobex + `', '` + session + `', decode(repeat('ab', 32), 'hex'), now() + interval '1 day')`,
			wantCode:       foreignKeyViolation,
			wantConstraint: "refresh_tokens_session_fkey",
		},
		{
			name:           "two current refresh tokens",
			setup:          []string{createSession, token(1)},
			stmt:           token(2),
			wantCode:       uniqueViolation,
			wantConstraint: "refresh_tokens_one_current_per_session",
		},
		{
			name: "rotation then new token",
			setup: []string{createSession, token(1),
				`UPDATE refresh_tokens SET rotated_at = now() WHERE session_id = '` + session + `'`},
			stmt: token(2),
		},
		{
			name:  "token digest must be 32 bytes",
			setup: []string{createSession},
			stmt: `INSERT INTO refresh_tokens (tenant_id, session_id, token_hash, expires_at)
			       VALUES ('` + tenantAcme + `', '` + session + `', '\x00'::bytea, now() + interval '1 day')`,
			wantCode:       checkViolation,
			wantConstraint: "refresh_tokens_token_hash_length",
		},
	})
}

func TestAuditLogConstraints(t *testing.T) {
	t.Parallel()
	insert := `INSERT INTO audit_logs (tenant_id, event, actor_user_id, actor_tenant_user_id, target_type, target_id, outcome)
	           VALUES ('` + tenantAcme + `', 'role.created', '` + userAlice + `', '` + memberAliceAcme + `', 'role', '` + roleAcmeViewer + `', 'success')`

	runConstraintCases(t, []constraintCase{
		{name: "append", stmt: insert},
		{name: "platform event without tenant", stmt: `INSERT INTO audit_logs (event, outcome) VALUES ('tenant.created', 'success')`},
		{name: "update rejected", setup: []string{insert}, stmt: `UPDATE audit_logs SET outcome = 'failure'`, wantCode: insufficientPriv},
		{name: "delete rejected", setup: []string{insert}, stmt: `DELETE FROM audit_logs`, wantCode: insufficientPriv},
		{name: "truncate rejected", setup: []string{insert}, stmt: `TRUNCATE audit_logs`, wantCode: insufficientPriv},
		{
			name: "actor membership from another tenant",
			stmt: `INSERT INTO audit_logs (tenant_id, event, actor_tenant_user_id, outcome)
			       VALUES ('` + tenantGlobex + `', 'role.created', '` + memberBobAcme + `', 'success')`,
			wantCode:       foreignKeyViolation,
			wantConstraint: "audit_logs_actor_membership_fkey",
		},
		{name: "event name format", stmt: `INSERT INTO audit_logs (event, outcome) VALUES ('RoleCreated', 'success')`, wantCode: checkViolation, wantConstraint: "audit_logs_event_format"},
		{name: "outcome values", stmt: `INSERT INTO audit_logs (event, outcome) VALUES ('role.created', 'maybe')`, wantCode: checkViolation, wantConstraint: "audit_logs_outcome_check"},
		{name: "metadata must be an object", stmt: `INSERT INTO audit_logs (event, outcome, metadata) VALUES ('role.created', 'success', '[]')`, wantCode: checkViolation, wantConstraint: "audit_logs_metadata_object"},
		{name: "target type without id", stmt: `INSERT INTO audit_logs (event, outcome, target_type) VALUES ('role.created', 'success', 'role')`, wantCode: checkViolation, wantConstraint: "audit_logs_target_pair"},
	})
}
