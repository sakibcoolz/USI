// Package platformadmin grants and revokes platform administration.
//
// Platform administrators are global users listed in platform_admins
// (ADR 0003). Authority never comes from tenant roles, and there is no HTTP
// API for grants: an operator runs `usi-migrate platform-admin`.
package platformadmin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/user"
)

// MaxNoteLen matches platform_admins_note_length.
const MaxNoteLen = 500

// ErrNoteTooLong is returned for a note over MaxNoteLen characters.
var ErrNoteTooLong = fmt.Errorf("note exceeds %d characters", MaxNoteLen)

// Grant makes the user with email a platform administrator. It reports
// false when the user already was one, leaving the original grant intact.
// An unknown email returns apperr.ErrNotFound: grants never create users.
func Grant(ctx context.Context, ex database.Executor, email, note string) (bool, error) {
	if utf8.RuneCountInString(note) > MaxNoteLen {
		return false, ErrNoteTooLong
	}
	userID, err := lookup(ctx, ex, email)
	if err != nil {
		return false, err
	}
	res, err := ex.ExecContext(ctx,
		`INSERT INTO platform_admins (user_id, note) VALUES ($1, $2) ON CONFLICT (user_id) DO NOTHING`,
		userID, note)
	if err != nil {
		return false, fmt.Errorf("grant platform admin: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("grant platform admin: %w", err)
	}
	return n == 1, nil
}

// Revoke removes platform administration from the user with email and
// revokes the user's live platform sessions. It reports false when the user
// was not a platform administrator.
func Revoke(ctx context.Context, ex database.Executor, email string) (bool, error) {
	userID, err := lookup(ctx, ex, email)
	if err != nil {
		return false, err
	}
	// One statement, so the grant and its live sessions go together.
	var revoked bool
	err = ex.QueryRowContext(ctx, `
		WITH removed AS (
			DELETE FROM platform_admins WHERE user_id = $1 RETURNING user_id
		), ended AS (
			UPDATE platform_sessions
			SET revoked_at = now(), revoked_reason = 'grant_revoked'
			WHERE user_id IN (SELECT user_id FROM removed) AND revoked_at IS NULL
		)
		SELECT EXISTS (SELECT 1 FROM removed)`, userID).Scan(&revoked)
	if err != nil {
		return false, fmt.Errorf("revoke platform admin: %w", err)
	}
	return revoked, nil
}

func lookup(ctx context.Context, ex database.Executor, email string) (string, error) {
	var id string
	err := ex.QueryRowContext(ctx, `SELECT id FROM users WHERE email = $1`, user.NormalizeEmail(email)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", apperr.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("find user: %w", err)
	}
	return id, nil
}
