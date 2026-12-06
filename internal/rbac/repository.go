package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/pagination"
	"github.com/sakibcoolz/USI/internal/platform/database"
)

// Repository runs role, grant and assignment SQL. Every tenant-owned
// statement takes tenantID explicitly and filters by it; composite foreign
// keys keep grants and assignments inside one tenant.
type Repository struct{}

const roleSelect = `SELECT r.id, r.name, r.description, r.is_system, r.created_at, r.updated_at FROM roles r`

func scanRole(row interface{ Scan(...any) error }) (Role, error) {
	var r Role
	err := row.Scan(&r.ID, &r.Name, &r.Description, &r.IsSystem, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

func scanRoles(rows *sql.Rows, op string) ([]Role, error) {
	defer rows.Close()
	var out []Role
	for rows.Next() {
		r, err := scanRole(rows)
		if err != nil {
			return nil, fmt.Errorf("rbac: %s: scan: %w", op, err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rbac: %s: %w", op, err)
	}
	return out, nil
}

// CreateRole inserts a custom role.
func (Repository) CreateRole(ctx context.Context, ex database.Executor, tenantID string, in CreateRoleInput) (Role, error) {
	r, err := scanRole(ex.QueryRowContext(ctx, `
		INSERT INTO roles (tenant_id, name, description) VALUES ($1, $2, $3)
		RETURNING id, name, description, is_system, created_at, updated_at`,
		tenantID, in.Name, in.Description))
	if database.IsUniqueViolation(err, "roles_tenant_name_key") {
		return Role{}, apperr.ErrConflict
	}
	if err != nil {
		return Role{}, fmt.Errorf("rbac: create role: %w", err)
	}
	return r, nil
}

// CreateSystemRole inserts the tenant's system role and grants it every
// catalog permission.
func (Repository) CreateSystemRole(ctx context.Context, ex database.Executor, tenantID string) (Role, error) {
	r, err := scanRole(ex.QueryRowContext(ctx, `
		WITH r AS (
			INSERT INTO roles (tenant_id, name, description, is_system)
			VALUES ($1, $2, 'Built-in role holding every tenant permission', true)
			RETURNING id, tenant_id, name, description, is_system, created_at, updated_at
		), g AS (
			INSERT INTO role_permissions (tenant_id, role_id, permission_id)
			SELECT r.tenant_id, r.id, p.id FROM r CROSS JOIN permissions p
		)
		SELECT id, name, description, is_system, created_at, updated_at FROM r`,
		tenantID, SystemRoleName))
	if err != nil {
		return Role{}, fmt.Errorf("rbac: create system role: %w", err)
	}
	return r, nil
}

// GetRole returns a live role.
func (Repository) GetRole(ctx context.Context, ex database.Executor, tenantID, id string) (Role, error) {
	r, err := scanRole(ex.QueryRowContext(ctx, roleSelect+`
		WHERE r.tenant_id = $1 AND r.id = $2 AND r.deleted_at IS NULL`, tenantID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Role{}, apperr.ErrNotFound
	}
	if err != nil {
		return Role{}, fmt.Errorf("rbac: get role: %w", err)
	}
	return r, nil
}

// ListRoles returns up to page.Limit+1 live roles in (created_at, id) order.
func (Repository) ListRoles(ctx context.Context, ex database.Executor, tenantID string, page pagination.Params) ([]Role, error) {
	var afterAt, afterID any
	if page.After != nil {
		afterAt, afterID = page.After.CreatedAt, page.After.ID
	}
	rows, err := ex.QueryContext(ctx, roleSelect+`
		WHERE r.tenant_id = $1 AND r.deleted_at IS NULL
		  AND ($2::timestamptz IS NULL OR (r.created_at, r.id) > ($2, $3::uuid))
		ORDER BY r.created_at, r.id
		LIMIT $4`, tenantID, afterAt, afterID, page.Limit+1)
	if err != nil {
		return nil, fmt.Errorf("rbac: list roles: %w", err)
	}
	return scanRoles(rows, "list roles")
}

// UpdateRole changes a live custom role. A system role is reported as
// apperr.ErrConflict.
func (Repository) UpdateRole(ctx context.Context, ex database.Executor, tenantID, id string, in UpdateRoleInput) (Role, error) {
	r, err := scanRole(ex.QueryRowContext(ctx, `
		UPDATE roles SET name = coalesce($3, name), description = coalesce($4, description)
		WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND NOT is_system
		RETURNING id, name, description, is_system, created_at, updated_at`,
		tenantID, id, in.Name, in.Description))
	switch {
	case database.IsUniqueViolation(err, "roles_tenant_name_key"):
		return Role{}, apperr.ErrConflict
	case errors.Is(err, sql.ErrNoRows):
		return Role{}, notFoundOrSystem(ctx, ex, tenantID, id)
	case err != nil:
		return Role{}, fmt.Errorf("rbac: update role: %w", err)
	}
	return r, nil
}

// DeleteRole soft-deletes a live custom role and removes its assignments.
func (Repository) DeleteRole(ctx context.Context, ex database.Executor, tenantID, id string) error {
	var deleted bool
	err := ex.QueryRowContext(ctx, `
		WITH d AS (
			UPDATE roles SET deleted_at = now()
			WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND NOT is_system
			RETURNING tenant_id, id
		), a AS (
			DELETE FROM user_roles ur USING d
			WHERE ur.tenant_id = d.tenant_id AND ur.role_id = d.id
		)
		SELECT EXISTS (SELECT 1 FROM d)`, tenantID, id).Scan(&deleted)
	if err != nil {
		return fmt.Errorf("rbac: delete role: %w", err)
	}
	if !deleted {
		return notFoundOrSystem(ctx, ex, tenantID, id)
	}
	return nil
}

func notFoundOrSystem(ctx context.Context, ex database.Executor, tenantID, id string) error {
	var system bool
	err := ex.QueryRowContext(ctx, `SELECT is_system FROM roles WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, tenantID, id).Scan(&system)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return apperr.ErrNotFound
	case err != nil:
		return fmt.Errorf("rbac: role lookup: %w", err)
	case system:
		return apperr.ErrConflict
	}
	return apperr.ErrNotFound
}

// Catalog returns every permission, ordered by key.
func (Repository) Catalog(ctx context.Context, ex database.Executor) ([]Permission, error) {
	rows, err := ex.QueryContext(ctx, `SELECT id, key, description FROM permissions ORDER BY key`)
	return scanPermissions("catalog", rows, err)
}

// FindPermission returns the catalog entry for key.
func (Repository) FindPermission(ctx context.Context, ex database.Executor, key string) (Permission, error) {
	var p Permission
	err := ex.QueryRowContext(ctx, `SELECT id, key, description FROM permissions WHERE key = $1`, key).Scan(&p.ID, &p.Key, &p.Description)
	if errors.Is(err, sql.ErrNoRows) {
		return Permission{}, apperr.ErrNotFound
	}
	if err != nil {
		return Permission{}, fmt.Errorf("rbac: find permission: %w", err)
	}
	return p, nil
}

// RoleGrants returns the permissions a role grants, ordered by key. The
// role must be live in the tenant.
func (Repository) RoleGrants(ctx context.Context, ex database.Executor, tenantID, roleID string) ([]Permission, error) {
	rows, err := ex.QueryContext(ctx, `
		SELECT p.id, p.key, p.description
		FROM role_permissions rp
		JOIN permissions p ON p.id = rp.permission_id
		WHERE rp.tenant_id = $1 AND rp.role_id = $2
		ORDER BY p.key`, tenantID, roleID)
	return scanPermissions("role grants", rows, err)
}

// scanPermissions reads permission rows. Callers run the query themselves
// so the SQL stays statically checkable (tests/static).
func scanPermissions(op string, rows *sql.Rows, err error) ([]Permission, error) {
	if err != nil {
		return nil, fmt.Errorf("rbac: %s: %w", op, err)
	}
	defer rows.Close()
	out := []Permission{}
	for rows.Next() {
		var p Permission
		if err := rows.Scan(&p.ID, &p.Key, &p.Description); err != nil {
			return nil, fmt.Errorf("rbac: %s: scan: %w", op, err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rbac: %s: %w", op, err)
	}
	return out, nil
}

// Grant adds a permission to a role. A repeated grant is apperr.ErrConflict.
func (Repository) Grant(ctx context.Context, ex database.Executor, tenantID, roleID, permissionID string) error {
	_, err := ex.ExecContext(ctx, `
		INSERT INTO role_permissions (tenant_id, role_id, permission_id) VALUES ($1, $2, $3)`,
		tenantID, roleID, permissionID)
	if database.IsUniqueViolation(err, "role_permissions_pkey") {
		return apperr.ErrConflict
	}
	if err != nil {
		return fmt.Errorf("rbac: grant: %w", err)
	}
	return nil
}

// Revoke removes a permission from a role. A permission the role does not
// grant is apperr.ErrNotFound.
func (Repository) Revoke(ctx context.Context, ex database.Executor, tenantID, roleID, permissionID string) error {
	res, err := ex.ExecContext(ctx, `
		DELETE FROM role_permissions WHERE tenant_id = $1 AND role_id = $2 AND permission_id = $3`,
		tenantID, roleID, permissionID)
	if err != nil {
		return fmt.Errorf("rbac: revoke: %w", err)
	}
	return requireRow(res)
}

// LiveMember reports whether membershipID is a live membership of tenantID.
func (Repository) LiveMember(ctx context.Context, ex database.Executor, tenantID, membershipID string) error {
	var one int
	err := ex.QueryRowContext(ctx, `
		SELECT 1 FROM tenant_users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
		tenantID, membershipID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return apperr.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("rbac: member lookup: %w", err)
	}
	return nil
}

// MemberRoles returns the live roles assigned to a membership, by name.
func (Repository) MemberRoles(ctx context.Context, ex database.Executor, tenantID, membershipID string) ([]Role, error) {
	rows, err := ex.QueryContext(ctx, roleSelect+`
		JOIN user_roles ur ON ur.tenant_id = r.tenant_id AND ur.role_id = r.id
		WHERE ur.tenant_id = $1 AND ur.tenant_user_id = $2 AND r.deleted_at IS NULL
		ORDER BY lower(r.name), r.id`, tenantID, membershipID)
	if err != nil {
		return nil, fmt.Errorf("rbac: member roles: %w", err)
	}
	roles, err := scanRoles(rows, "member roles")
	if roles == nil && err == nil {
		roles = []Role{}
	}
	return roles, err
}

// Assign gives a role to a membership. A repeated assignment is
// apperr.ErrConflict. The caller has checked that both are live.
func (Repository) Assign(ctx context.Context, ex database.Executor, tenantID, membershipID, roleID string) error {
	_, err := ex.ExecContext(ctx, `
		INSERT INTO user_roles (tenant_id, tenant_user_id, role_id) VALUES ($1, $2, $3)`,
		tenantID, membershipID, roleID)
	if database.IsUniqueViolation(err, "user_roles_pkey") {
		return apperr.ErrConflict
	}
	if err != nil {
		return fmt.Errorf("rbac: assign: %w", err)
	}
	return nil
}

// Unassign removes a role from a membership. An assignment that does not
// exist is apperr.ErrNotFound.
func (Repository) Unassign(ctx context.Context, ex database.Executor, tenantID, membershipID, roleID string) error {
	res, err := ex.ExecContext(ctx, `
		DELETE FROM user_roles WHERE tenant_id = $1 AND tenant_user_id = $2 AND role_id = $3`,
		tenantID, membershipID, roleID)
	if err != nil {
		return fmt.Errorf("rbac: unassign: %w", err)
	}
	return requireRow(res)
}

// EffectivePermissions returns the sorted union of the grants of a
// membership's live roles. It is the single definition used both by the
// API and by per-request authentication.
func (Repository) EffectivePermissions(ctx context.Context, ex database.Executor, tenantID, membershipID string) ([]string, error) {
	var joined sql.NullString
	err := ex.QueryRowContext(ctx, `
		SELECT string_agg(DISTINCT p.key, ',')
		FROM user_roles ur
		JOIN roles r             ON r.tenant_id = ur.tenant_id AND r.id = ur.role_id AND r.deleted_at IS NULL
		JOIN role_permissions rp ON rp.tenant_id = r.tenant_id AND rp.role_id = r.id
		JOIN permissions p       ON p.id = rp.permission_id
		WHERE ur.tenant_id = $1 AND ur.tenant_user_id = $2`, tenantID, membershipID).Scan(&joined)
	if err != nil {
		return nil, fmt.Errorf("rbac: effective permissions: %w", err)
	}
	if !joined.Valid || joined.String == "" {
		return []string{}, nil
	}
	// Keys never contain commas (permissions_key_format).
	keys := strings.Split(joined.String, ",")
	sort.Strings(keys)
	return keys, nil
}

// LockSystemRole locks the tenant's system role row and returns its ID.
// Every change that could remove the last administrator takes this lock
// first, so two such changes in one tenant serialize.
func (Repository) LockSystemRole(ctx context.Context, ex database.Executor, tenantID string) (string, error) {
	var id string
	err := ex.QueryRowContext(ctx, `
		SELECT id FROM roles WHERE tenant_id = $1 AND is_system FOR UPDATE`, tenantID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil // a tenant without a system role has no administrator to protect
	}
	if err != nil {
		return "", fmt.Errorf("rbac: lock system role: %w", err)
	}
	return id, nil
}

// ActiveHolders counts live, active memberships holding roleID, other than
// except.
func (Repository) ActiveHolders(ctx context.Context, ex database.Executor, tenantID, roleID, except string) (int, error) {
	var n int
	err := ex.QueryRowContext(ctx, `
		SELECT count(*)
		FROM user_roles ur
		JOIN tenant_users tu ON tu.tenant_id = ur.tenant_id AND tu.id = ur.tenant_user_id
		WHERE ur.tenant_id = $1 AND ur.role_id = $2 AND ur.tenant_user_id <> $3
		  AND tu.deleted_at IS NULL AND tu.status = 'active'`, tenantID, roleID, except).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("rbac: count holders: %w", err)
	}
	return n, nil
}

// HoldsRole reports whether a membership is assigned roleID.
func (Repository) HoldsRole(ctx context.Context, ex database.Executor, tenantID, membershipID, roleID string) (bool, error) {
	var held bool
	err := ex.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM user_roles WHERE tenant_id = $1 AND tenant_user_id = $2 AND role_id = $3)`,
		tenantID, membershipID, roleID).Scan(&held)
	if err != nil {
		return false, fmt.Errorf("rbac: holds role: %w", err)
	}
	return held, nil
}

// BumpAuthzVersion increments the tenant's authorization version. Every
// grant or assignment change calls it in the same transaction, so a cache
// keyed on the version can never serve stale permissions (ADR 0005).
func (Repository) BumpAuthzVersion(ctx context.Context, ex database.Executor, tenantID string) error {
	res, err := ex.ExecContext(ctx, `UPDATE tenants SET authz_version = authz_version + 1 WHERE id = $1`, tenantID)
	if err != nil {
		return fmt.Errorf("rbac: bump authz version: %w", err)
	}
	return requireRow(res)
}

func requireRow(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("rbac: rows affected: %w", err)
	}
	if n == 0 {
		return apperr.ErrNotFound
	}
	return nil
}
