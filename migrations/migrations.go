// Package migrations embeds the ordered PostgreSQL schema migrations.
//
// Files are named NNNN_description.sql, applied in version order by
// internal/platform/migrate, and immutable once released: the runner stores a
// checksum per version and refuses to run if an applied file changed.
package migrations

import "embed"

// FS holds every migration file.
//
//go:embed *.sql
var FS embed.FS
