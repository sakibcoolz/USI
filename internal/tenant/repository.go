package tenant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/pagination"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/rbac"
	"github.com/sakibcoolz/USI/internal/user"
)

// Repository runs tenant SQL. It is stateless; every method receives the
// executor (pool or transaction) chosen by the service.
type Repository struct{}

const tenantColumns = `id, code, name, status, created_at, updated_at`

func scanTenant(row interface{ Scan(...any) error }) (Tenant, error) {
	var t Tenant
	err := row.Scan(&t.ID, &t.Code, &t.Name, &t.Status, &t.CreatedAt, &t.UpdatedAt)
	return t, err
}

func notFoundOr(err error, op string) error {
	if errors.Is(err, sql.ErrNoRows) {
		return apperr.ErrNotFound
	}
	return fmt.Errorf("tenant: %s: %w", op, err)
}

// Create inserts an active tenant. A taken code returns apperr.ErrConflict.
func (Repository) Create(ctx context.Context, ex database.Executor, in CreateInput) (Tenant, error) {
	t, err := scanTenant(ex.QueryRowContext(ctx,
		`INSERT INTO tenants (code, name) VALUES ($1, $2) RETURNING `+tenantColumns,
		in.Code, in.Name,
	))
	if database.IsUniqueViolation(err, "tenants_code_key") {
		return Tenant{}, fmt.Errorf("tenant code taken: %w", apperr.ErrConflict)
	}
	if err != nil {
		return Tenant{}, fmt.Errorf("tenant: create: %w", err)
	}
	return t, nil
}

// Get returns one tenant by ID.
func (Repository) Get(ctx context.Context, ex database.Executor, id string) (Tenant, error) {
	t, err := scanTenant(ex.QueryRowContext(ctx, `SELECT `+tenantColumns+` FROM tenants WHERE id = $1`, id))
	if err != nil {
		return Tenant{}, notFoundOr(err, "get")
	}
	return t, nil
}

// List returns up to page.Limit+1 tenants in (created_at, id) order after
// the cursor, so the caller can detect a next page.
func (Repository) List(ctx context.Context, ex database.Executor, f ListFilter, page pagination.Params) ([]Tenant, error) {
	var afterAt, afterID any
	if page.After != nil {
		afterAt, afterID = page.After.CreatedAt, page.After.ID
	}
	var status any
	if f.Status != "" {
		status = f.Status
	}

	rows, err := ex.QueryContext(ctx, `
		SELECT `+tenantColumns+`
		FROM tenants
		WHERE ($1::text IS NULL OR status = $1)
		  AND ($2::timestamptz IS NULL OR (created_at, id) > ($2, $3::uuid))
		ORDER BY created_at, id
		LIMIT $4`,
		status, afterAt, afterID, page.Limit+1,
	)
	if err != nil {
		return nil, fmt.Errorf("tenant: list: %w", err)
	}
	defer rows.Close()

	out := make([]Tenant, 0, page.Limit+1)
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, fmt.Errorf("tenant: list: scan: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tenant: list: %w", err)
	}
	return out, nil
}

// Rename sets the tenant name.
func (Repository) Rename(ctx context.Context, ex database.Executor, id, name string) (Tenant, error) {
	t, err := scanTenant(ex.QueryRowContext(ctx,
		`UPDATE tenants SET name = $2 WHERE id = $1 RETURNING `+tenantColumns, id, name))
	if err != nil {
		return Tenant{}, notFoundOr(err, "rename")
	}
	return t, nil
}

// Transition moves a tenant from status `from` to `to`. It returns
// apperr.ErrNotFound for an unknown tenant and apperr.ErrConflict when the
// tenant is not currently in `from`.
func (r Repository) Transition(ctx context.Context, ex database.Executor, id, from, to string) (Tenant, error) {
	t, err := scanTenant(ex.QueryRowContext(ctx,
		`UPDATE tenants SET status = $3 WHERE id = $1 AND status = $2 RETURNING `+tenantColumns, id, from, to))
	if err == nil {
		return t, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Tenant{}, fmt.Errorf("tenant: transition: %w", err)
	}
	if _, getErr := r.Get(ctx, ex, id); getErr != nil {
		return Tenant{}, getErr
	}
	return Tenant{}, fmt.Errorf("tenant is not %s: %w", from, apperr.ErrConflict)
}

// RevokeSessions revokes every live session in the tenant.
func (Repository) RevokeSessions(ctx context.Context, ex database.Executor, tenantID, reason string) error {
	if _, err := ex.ExecContext(ctx,
		`UPDATE sessions SET revoked_at = now(), revoked_reason = $2 WHERE tenant_id = $1 AND revoked_at IS NULL`,
		tenantID, reason,
	); err != nil {
		return fmt.Errorf("tenant: revoke sessions: %w", err)
	}
	return nil
}

// CreateMembership adds an active membership for a bootstrap administrator.
func (Repository) CreateMembership(ctx context.Context, ex database.Executor, tenantID, userID string) (string, error) {
	m, err := user.Repository{}.CreateMembership(ctx, ex, tenantID, userID, user.StatusActive)
	return m.ID, err
}

// FindIdentity delegates to user.Repository.
func (Repository) FindIdentity(ctx context.Context, ex database.Executor, email string) (string, bool, error) {
	return user.Repository{}.FindIdentity(ctx, ex, email)
}

// CreateIdentity delegates to user.Repository.
func (Repository) CreateIdentity(ctx context.Context, ex database.Executor, email, passwordHash string) (string, bool, error) {
	return user.Repository{}.CreateIdentity(ctx, ex, email, passwordHash)
}

// CreateSystemRole creates the tenant's system role with every permission.
func (Repository) CreateSystemRole(ctx context.Context, ex database.Executor, tenantID string) (string, error) {
	r, err := rbac.Repository{}.CreateSystemRole(ctx, ex, tenantID)
	return r.ID, err
}

// AssignRole assigns a role to a membership.
func (Repository) AssignRole(ctx context.Context, ex database.Executor, tenantID, membershipID, roleID string) error {
	return rbac.Repository{}.Assign(ctx, ex, tenantID, membershipID, roleID)
}
