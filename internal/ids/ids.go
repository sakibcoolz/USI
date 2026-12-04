// Package ids validates opaque resource identifiers before they reach SQL.
//
// Services treat a malformed ID exactly like an unknown one (not found), so
// callers cannot tell "invalid", "missing" and "another tenant's" apart.
package ids

import "regexp"

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// IsUUID reports whether s is a canonical, hyphenated UUID.
func IsUUID(s string) bool { return uuidPattern.MatchString(s) }
