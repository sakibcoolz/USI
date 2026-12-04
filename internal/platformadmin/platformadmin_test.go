package platformadmin

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A long note is rejected before any statement runs, so a nil executor is
// never touched.
func TestGrantRejectsLongNote(t *testing.T) {
	_, err := Grant(context.Background(), nil, "ops@example.com", strings.Repeat("é", MaxNoteLen+1))
	if !errors.Is(err, ErrNoteTooLong) {
		t.Fatalf("Grant() error = %v, want ErrNoteTooLong", err)
	}
}
