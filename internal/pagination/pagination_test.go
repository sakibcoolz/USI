package pagination_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/pagination"
)

func TestParse(t *testing.T) {
	validCursor := pagination.EncodeCursor(pagination.Key{
		CreatedAt: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC),
		ID:        "0193a4b0-0000-7000-8000-000000000001",
	})

	tests := []struct {
		name      string
		pageSize  string
		cursor    string
		wantLimit int
		wantAfter bool
		wantField string // non-empty means a validation error on this field
	}{
		{name: "defaults", wantLimit: pagination.DefaultPageSize},
		{name: "explicit size", pageSize: "50", wantLimit: 50},
		{name: "maximum size", pageSize: "100", wantLimit: 100},
		{name: "above maximum", pageSize: "101", wantField: "page_size"},
		{name: "zero", pageSize: "0", wantField: "page_size"},
		{name: "negative", pageSize: "-1", wantField: "page_size"},
		{name: "not a number", pageSize: "ten", wantField: "page_size"},
		{name: "valid cursor", cursor: validCursor, wantLimit: pagination.DefaultPageSize, wantAfter: true},
		{name: "garbage cursor", cursor: "!!!", wantField: "cursor"},
		{name: "cursor with empty key", cursor: pagination.EncodeCursor(pagination.Key{}), wantField: "cursor"},
		{name: "oversized cursor", cursor: strings.Repeat("a", 600), wantField: "cursor"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := pagination.Parse(tt.pageSize, tt.cursor)
			if tt.wantField != "" {
				var verr *apperr.ValidationError
				if !errors.As(err, &verr) {
					t.Fatalf("Parse() error = %v, want validation error", err)
				}
				if verr.Fields[0].Field != tt.wantField {
					t.Fatalf("field = %q, want %q", verr.Fields[0].Field, tt.wantField)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if got.Limit != tt.wantLimit {
				t.Fatalf("Limit = %d, want %d", got.Limit, tt.wantLimit)
			}
			if (got.After != nil) != tt.wantAfter {
				t.Fatalf("After set = %v, want %v", got.After != nil, tt.wantAfter)
			}
		})
	}
}

func TestCursorRoundTripNormalizesToUTC(t *testing.T) {
	loc := time.FixedZone("UTC+5", 5*60*60)
	in := pagination.Key{CreatedAt: time.Date(2026, 12, 4, 15, 0, 0, 123, loc), ID: "abc"}

	out, err := pagination.DecodeCursor(pagination.EncodeCursor(in))
	if err != nil {
		t.Fatalf("DecodeCursor() error = %v", err)
	}
	if !out.CreatedAt.Equal(in.CreatedAt) || out.CreatedAt.Location() != time.UTC || out.ID != in.ID {
		t.Fatalf("round trip = %+v, want %+v in UTC", out, in)
	}
}

func TestTrim(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rows := []pagination.Key{
		{CreatedAt: base, ID: "a"},
		{CreatedAt: base, ID: "b"},
		{CreatedAt: base.Add(time.Second), ID: "c"},
	}
	identity := func(k pagination.Key) pagination.Key { return k }

	t.Run("more rows than limit", func(t *testing.T) {
		page, next := pagination.Trim(rows, 2, identity)
		if len(page) != 2 || next == nil {
			t.Fatalf("len(page) = %d, next = %v; want 2 rows and a cursor", len(page), next)
		}
		k, err := pagination.DecodeCursor(*next)
		if err != nil || k.ID != "b" {
			t.Fatalf("next cursor key = %+v, err = %v; want last returned row b", k, err)
		}
	})

	t.Run("final page", func(t *testing.T) {
		page, next := pagination.Trim(rows, 3, identity)
		if len(page) != 3 || next != nil {
			t.Fatalf("len(page) = %d, next = %v; want 3 rows and no cursor", len(page), next)
		}
	})
}
