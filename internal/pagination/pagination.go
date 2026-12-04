// Package pagination implements bounded keyset (cursor) pagination.
//
// Collections are ordered by (created_at, id), with id as the unique
// tie-breaker so ordering is deterministic. Cursors are opaque to clients:
// base64url-encoded JSON of the last returned key. Repositories fetch
// Limit+1 rows and call Trim to decide whether a next page exists.
package pagination

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/validate"
)

const (
	// DefaultPageSize applies when the client does not send page_size.
	DefaultPageSize = 20
	// MaxPageSize is the largest page a client may request.
	MaxPageSize = 100
	// maxCursorLen bounds decoding work for hostile input.
	maxCursorLen = 512
)

// Public query parameter names.
const (
	ParamPageSize = "page_size"
	ParamCursor   = "cursor"
)

// Key is the position of a row in (created_at, id) order.
type Key struct {
	CreatedAt time.Time `json:"t"`
	ID        string    `json:"i"`
}

// Params are validated pagination inputs for a repository query.
type Params struct {
	// Limit is the page size, between 1 and MaxPageSize.
	Limit int
	// After is the key of the last row of the previous page, or nil for the
	// first page. Rows strictly after this key are returned.
	After *Key
}

// Parse validates raw page_size and cursor query values. Empty values select
// the defaults. Failures are returned as *apperr.ValidationError.
func Parse(rawPageSize, rawCursor string) (Params, error) {
	var v validate.Validator
	p := Params{Limit: DefaultPageSize}

	if rawPageSize != "" {
		n, err := strconv.Atoi(rawPageSize)
		switch {
		case err != nil:
			v.Add(ParamPageSize, validate.ReasonInvalidFormat)
		case n < 1 || n > MaxPageSize:
			v.Add(ParamPageSize, validate.ReasonOutOfRange)
		default:
			p.Limit = n
		}
	}

	if rawCursor != "" {
		k, err := DecodeCursor(rawCursor)
		if err != nil {
			v.Add(ParamCursor, validate.ReasonInvalidFormat)
		} else {
			p.After = &k
		}
	}

	if err := v.Err(); err != nil {
		return Params{}, err
	}
	return p, nil
}

// EncodeCursor returns the opaque cursor for k.
func EncodeCursor(k Key) string {
	b, err := json.Marshal(Key{CreatedAt: k.CreatedAt.UTC(), ID: k.ID})
	if err != nil {
		// Key contains only a time and a string; marshaling cannot fail.
		panic(fmt.Sprintf("pagination: marshal cursor: %v", err))
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeCursor parses an opaque cursor produced by EncodeCursor.
func DecodeCursor(s string) (Key, error) {
	if len(s) > maxCursorLen {
		return Key{}, apperr.Invalid(apperr.FieldError{Field: ParamCursor, Reason: validate.ReasonInvalidFormat})
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return Key{}, fmt.Errorf("decode cursor: %w", err)
	}
	var k Key
	if err := json.Unmarshal(b, &k); err != nil {
		return Key{}, fmt.Errorf("decode cursor: %w", err)
	}
	if k.ID == "" || k.CreatedAt.IsZero() {
		return Key{}, apperr.Invalid(apperr.FieldError{Field: ParamCursor, Reason: validate.ReasonInvalidFormat})
	}
	return k, nil
}

// Trim takes up to limit+1 rows fetched in (created_at, id) order. It returns
// at most limit rows and, when more rows exist, the cursor for the next page.
func Trim[T any](rows []T, limit int, key func(T) Key) ([]T, *string) {
	if len(rows) <= limit {
		return rows, nil
	}
	page := rows[:limit]
	next := EncodeCursor(key(page[len(page)-1]))
	return page, &next
}
