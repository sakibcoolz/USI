// Package seeds holds repeatable development fixtures (see dev.sql for the
// fixture map). Seeds are for local and explicitly approved non-production
// environments only.
package seeds

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
)

//go:embed dev.sql
var devSQL string

// Apply loads the development fixtures in one transaction. It is idempotent.
// The schema must already be migrated.
func Apply(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("seeds: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, devSQL); err != nil {
		return fmt.Errorf("seeds: apply dev.sql: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("seeds: commit: %w", err)
	}
	return nil
}
