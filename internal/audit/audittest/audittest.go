// Package audittest provides an in-memory audit.Writer for unit tests.
package audittest

import (
	"context"
	"sync"

	"github.com/sakibcoolz/USI/internal/audit"
	"github.com/sakibcoolz/USI/internal/platform/database"
)

// Recorder is an audit.Writer that keeps valid entries in memory. It
// rejects invalid entries the way audit.Repository does, and returns Err,
// when set, without recording.
type Recorder struct {
	mu      sync.Mutex
	Err     error
	entries []audit.Entry
}

// Record implements audit.Writer.
func (r *Recorder) Record(_ context.Context, _ database.Executor, e audit.Entry) error {
	if err := e.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Err != nil {
		return r.Err
	}
	r.entries = append(r.entries, e)
	return nil
}

// Entries returns a copy of the recorded entries.
func (r *Recorder) Entries() []audit.Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]audit.Entry(nil), r.entries...)
}

// Events returns the recorded event names in order.
func (r *Recorder) Events() []string {
	var out []string
	for _, e := range r.Entries() {
		out = append(out, e.Event)
	}
	return out
}
