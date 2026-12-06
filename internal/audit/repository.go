package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/pagination"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/platform/requestid"
)

// Repository persists audit entries. It implements Writer.
type Repository struct{}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Record validates e and inserts it with the context's request ID.
func (Repository) Record(ctx context.Context, ex database.Executor, e Entry) error {
	if err := e.Validate(); err != nil {
		return err
	}
	md := e.Metadata
	if md == nil {
		md = Metadata{}
	}
	raw, err := json.Marshal(md)
	if err != nil {
		return fmt.Errorf("audit: encode metadata: %w", err)
	}
	_, err = ex.ExecContext(ctx, `
		INSERT INTO audit_logs (tenant_id, event, schema_version, actor_user_id, actor_tenant_user_id,
		                        target_type, target_id, request_id, outcome, metadata)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		nullable(e.TenantID), e.Event, SchemaVersion, nullable(e.ActorUserID), nullable(e.ActorMembershipID),
		nullable(e.TargetType), nullable(e.TargetID), nullable(requestid.From(ctx)), e.Outcome, raw)
	if err != nil {
		return fmt.Errorf("audit: record %s: %w", e.Event, err)
	}
	return nil
}

const logSelect = `SELECT id, event, schema_version, actor_user_id, actor_tenant_user_id,
	target_type, target_id, request_id, outcome, metadata, created_at FROM audit_logs`

func scanLog(row interface{ Scan(...any) error }) (Log, error) {
	var l Log
	var raw []byte
	if err := row.Scan(&l.ID, &l.Event, &l.SchemaVersion, &l.ActorUserID, &l.ActorMembershipID,
		&l.TargetType, &l.TargetID, &l.RequestID, &l.Outcome, &raw, &l.CreatedAt); err != nil {
		return Log{}, err
	}
	if err := json.Unmarshal(raw, &l.Metadata); err != nil {
		return Log{}, fmt.Errorf("decode metadata: %w", err)
	}
	return l, nil
}

// Get returns one entry of tenantID's history.
func (Repository) Get(ctx context.Context, ex database.Executor, tenantID, id string) (Log, error) {
	l, err := scanLog(ex.QueryRowContext(ctx, logSelect+` WHERE tenant_id = $1 AND id = $2`, tenantID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Log{}, apperr.ErrNotFound
	}
	if err != nil {
		return Log{}, fmt.Errorf("audit: get: %w", err)
	}
	return l, nil
}

// List returns up to page.Limit+1 entries of tenantID's history, newest
// first, strictly before page.After.
func (Repository) List(ctx context.Context, ex database.Executor, tenantID string, f Filter, page pagination.Params) ([]Log, error) {
	var beforeAt, beforeID any
	if page.After != nil {
		beforeAt, beforeID = page.After.CreatedAt, page.After.ID
	}
	var since, until any
	if f.Since != nil {
		since = *f.Since
	}
	if f.Until != nil {
		until = *f.Until
	}
	rows, err := ex.QueryContext(ctx, logSelect+`
		WHERE tenant_id = $1
		  AND ($2::text IS NULL OR event = $2)
		  AND ($3::uuid IS NULL OR actor_user_id = $3)
		  AND ($4::text IS NULL OR target_type = $4)
		  AND ($5::text IS NULL OR target_id = $5)
		  AND ($6::timestamptz IS NULL OR created_at >= $6)
		  AND ($7::timestamptz IS NULL OR created_at < $7)
		  AND ($8::timestamptz IS NULL OR (created_at, id) < ($8, $9::uuid))
		ORDER BY created_at DESC, id DESC
		LIMIT $10`,
		tenantID, nullable(f.Event), nullable(f.ActorUserID), nullable(f.TargetType), nullable(f.TargetID),
		since, until, beforeAt, beforeID, page.Limit+1)
	if err != nil {
		return nil, fmt.Errorf("audit: list: %w", err)
	}
	defer rows.Close()
	out := make([]Log, 0, page.Limit+1)
	for rows.Next() {
		l, err := scanLog(rows)
		if err != nil {
			return nil, fmt.Errorf("audit: list: scan: %w", err)
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: list: %w", err)
	}
	return out, nil
}
