// Package health serves the liveness and readiness endpoints.
//
// Liveness reports only that the process is serving HTTP. Readiness checks
// every registered dependency, currently the PostgreSQL connection, so load
// balancers stop routing to a replica that cannot reach the database.
// Migration-state checks join readiness when migrations exist (Phase 2).
package health

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
)

// DefaultCheckTimeout bounds each readiness check.
const DefaultCheckTimeout = 2 * time.Second

// Checker reports whether one dependency is ready. *sql.DB satisfies it
// through PingContext.
type Checker interface {
	PingContext(ctx context.Context) error
}

// Check is a named readiness dependency.
type Check struct {
	Name    string
	Checker Checker
}

// Handler serves /health/live and /health/ready.
type Handler struct {
	checks  []Check
	timeout time.Duration
}

// NewHandler returns a Handler. timeout <= 0 selects DefaultCheckTimeout.
func NewHandler(timeout time.Duration, checks ...Check) (*Handler, error) {
	for _, c := range checks {
		if c.Name == "" || c.Checker == nil {
			return nil, fmt.Errorf("health: check requires a name and a checker")
		}
	}
	if timeout <= 0 {
		timeout = DefaultCheckTimeout
	}
	return &Handler{checks: checks, timeout: timeout}, nil
}

// Status is the health response body.
type Status struct {
	Status string `json:"status"`
}

// Live always reports the process as alive.
func (h *Handler) Live(w http.ResponseWriter, r *http.Request) {
	httpx.WriteData(w, r, http.StatusOK, Status{Status: "ok"})
}

// Ready reports 200 when every check passes and 503 service_unavailable
// otherwise. The failing dependency name and cause are logged, not returned.
func (h *Handler) Ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()

	for _, c := range h.checks {
		if err := c.Checker.PingContext(ctx); err != nil {
			httpx.Logger(r.Context()).WarnContext(r.Context(), "readiness check failed",
				slog.String("check", c.Name),
				slog.String("error", err.Error()),
			)
			httpx.WriteError(w, r, fmt.Errorf("%w: %s", apperr.ErrUnavailable, c.Name))
			return
		}
	}
	httpx.WriteData(w, r, http.StatusOK, Status{Status: "ready"})
}
