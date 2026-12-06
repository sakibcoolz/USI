package user

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/pagination"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/rbac"
)

// Repository runs identity and membership SQL. Every membership method
// takes tenantID explicitly and scopes every predicate by it.
type Repository struct{}

// memberSelect returns live memberships joined to their identity. Callers
// append predicates that always include tm.tenant_id.
const memberSelect = `
	SELECT tm.id, tm.user_id, u.email, tm.status, tm.created_at, tm.updated_at
	FROM tenant_users tm
	JOIN users u ON u.id = tm.user_id`

func scanMember(row interface{ Scan(...any) error }) (Member, error) {
	var m Member
	err := row.Scan(&m.ID, &m.UserID, &m.Email, &m.Status, &m.CreatedAt, &m.UpdatedAt)
	return m, err
}

// FindIdentity returns the global identity ID for a normalized email.
// Identities are global, so this lookup is intentionally not tenant scoped;
// its result is never returned to callers directly.
func (Repository) FindIdentity(ctx context.Context, ex database.Executor, email string) (string, bool, error) {
	var id string
	err := ex.QueryRowContext(ctx, `SELECT id FROM users WHERE email = $1`, email).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("user: find identity: %w", err)
	}
	return id, true, nil
}

// CreateIdentity inserts a global identity. When another transaction
// created the same email first, it returns created=false and the caller
// must look the identity up again.
func (Repository) CreateIdentity(ctx context.Context, ex database.Executor, email, passwordHash string) (string, bool, error) {
	var id string
	err := ex.QueryRowContext(ctx,
		`INSERT INTO users (email, password_hash) VALUES ($1, $2) ON CONFLICT (email) DO NOTHING RETURNING id`,
		email, passwordHash,
	).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("user: create identity: %w", err)
	}
	return id, true, nil
}

// CreateMembership links an identity to a tenant. An existing live
// membership returns apperr.ErrConflict.
func (Repository) CreateMembership(ctx context.Context, ex database.Executor, tenantID, userID, status string) (Member, error) {
	m, err := scanMember(ex.QueryRowContext(ctx, `
		WITH tm AS (
			INSERT INTO tenant_users (tenant_id, user_id, status) VALUES ($1, $2, $3)
			RETURNING id, user_id, status, created_at, updated_at
		)
		SELECT tm.id, tm.user_id, u.email, tm.status, tm.created_at, tm.updated_at
		FROM tm JOIN users u ON u.id = tm.user_id`,
		tenantID, userID, status,
	))
	switch {
	case database.IsUniqueViolation(err, "tenant_users_live_membership_key"):
		return Member{}, fmt.Errorf("already a member: %w", apperr.ErrConflict)
	case database.IsForeignKeyViolation(err, "tenant_users_tenant_id_fkey"):
		return Member{}, apperr.ErrNotFound
	case err != nil:
		return Member{}, fmt.Errorf("user: create membership: %w", err)
	}
	return m, nil
}

// Get returns a live membership in tenantID.
func (Repository) Get(ctx context.Context, ex database.Executor, tenantID, id string) (Member, error) {
	m, err := scanMember(ex.QueryRowContext(ctx,
		memberSelect+` WHERE tm.tenant_id = $1 AND tm.id = $2 AND tm.deleted_at IS NULL`, tenantID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Member{}, apperr.ErrNotFound
	}
	if err != nil {
		return Member{}, fmt.Errorf("user: get member: %w", err)
	}
	return m, nil
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// List returns up to page.Limit+1 live memberships of tenantID in
// (created_at, id) order after the cursor.
func (Repository) List(ctx context.Context, ex database.Executor, tenantID string, f ListFilter, page pagination.Params) ([]Member, error) {
	var status, emailLike, afterAt, afterID any
	if f.Status != "" {
		status = f.Status
	}
	if f.EmailPrefix != "" {
		emailLike = likeEscaper.Replace(f.EmailPrefix) + "%"
	}
	if page.After != nil {
		afterAt, afterID = page.After.CreatedAt, page.After.ID
	}

	rows, err := ex.QueryContext(ctx, memberSelect+`
		WHERE tm.tenant_id = $1
		  AND tm.deleted_at IS NULL
		  AND ($2::text IS NULL OR tm.status = $2)
		  AND ($3::text IS NULL OR u.email LIKE $3)
		  AND ($4::timestamptz IS NULL OR (tm.created_at, tm.id) > ($4, $5::uuid))
		ORDER BY tm.created_at, tm.id
		LIMIT $6`,
		tenantID, status, emailLike, afterAt, afterID, page.Limit+1,
	)
	if err != nil {
		return nil, fmt.Errorf("user: list members: %w", err)
	}
	defer rows.Close()

	out := make([]Member, 0, page.Limit+1)
	for rows.Next() {
		m, err := scanMember(rows)
		if err != nil {
			return nil, fmt.Errorf("user: list members: scan: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("user: list members: %w", err)
	}
	return out, nil
}

// UpdateStatus sets a live membership's status in tenantID.
func (r Repository) UpdateStatus(ctx context.Context, ex database.Executor, tenantID, id, status string) (Member, error) {
	res, err := ex.ExecContext(ctx,
		`UPDATE tenant_users SET status = $3 WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
		tenantID, id, status)
	if err != nil {
		return Member{}, fmt.Errorf("user: update member: %w", err)
	}
	if err := requireOneRow(res); err != nil {
		return Member{}, err
	}
	return r.Get(ctx, ex, tenantID, id)
}

// SoftDelete marks a live membership in tenantID as deleted.
func (Repository) SoftDelete(ctx context.Context, ex database.Executor, tenantID, id string) error {
	res, err := ex.ExecContext(ctx,
		`UPDATE tenant_users SET deleted_at = now() WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
		tenantID, id)
	if err != nil {
		return fmt.Errorf("user: delete member: %w", err)
	}
	return requireOneRow(res)
}

// RevokeSessions revokes every live session of one membership in tenantID.
func (Repository) RevokeSessions(ctx context.Context, ex database.Executor, tenantID, membershipID, reason string) error {
	if _, err := ex.ExecContext(ctx,
		`UPDATE sessions SET revoked_at = now(), revoked_reason = $3
		 WHERE tenant_id = $1 AND tenant_user_id = $2 AND revoked_at IS NULL`,
		tenantID, membershipID, reason,
	); err != nil {
		return fmt.Errorf("user: revoke sessions: %w", err)
	}
	return nil
}

func requireOneRow(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("user: rows affected: %w", err)
	}
	if n == 0 {
		return apperr.ErrNotFound
	}
	return nil
}

// GuardLastAdmin delegates to the rbac rule, so membership changes and role
// changes share one definition of "last administrator".
func (Repository) GuardLastAdmin(ctx context.Context, ex database.Executor, tenantID, membershipID string) error {
	return rbac.GuardLastAdmin(ctx, ex, rbac.Repository{}, tenantID, membershipID)
}
