package audit

import (
	"context"
	"net/http"
	"time"

	"github.com/sakibcoolz/USI/internal/pagination"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
	"github.com/sakibcoolz/USI/internal/principal"
)

// Operations is the service surface the handlers call.
type Operations interface {
	List(ctx context.Context, p principal.Principal, f Filter, page pagination.Params) ([]Log, *string, error)
	Get(ctx context.Context, p principal.Principal, id string) (Log, error)
}

// Handler adapts HTTP to Operations. It holds no policy.
type Handler struct{ ops Operations }

// NewHandler returns a Handler.
func NewHandler(ops Operations) *Handler { return &Handler{ops: ops} }

// Routes registers the audit routes.
func (h *Handler) Routes(rt *httpx.Router) {
	rt.Handle(httpx.Route{Method: http.MethodGet, Path: "/api/v1/audit-logs", Access: httpx.AccessTenantMember, Permission: "audit:list", Handler: http.HandlerFunc(h.list)})
	rt.Handle(httpx.Route{Method: http.MethodGet, Path: "/api/v1/audit-logs/{audit_log_id}", Access: httpx.AccessTenantMember, Permission: "audit:read", Handler: http.HandlerFunc(h.get)})
}

type logResponse struct {
	ID                string         `json:"id"`
	Event             string         `json:"event"`
	SchemaVersion     int            `json:"schema_version"`
	ActorUserID       *string        `json:"actor_user_id"`
	ActorMembershipID *string        `json:"actor_membership_id"`
	TargetType        *string        `json:"target_type"`
	TargetID          *string        `json:"target_id"`
	RequestID         *string        `json:"request_id"`
	Outcome           string         `json:"outcome"`
	Metadata          map[string]any `json:"metadata"`
	CreatedAt         time.Time      `json:"created_at"`
}

func toLog(l Log) logResponse {
	md := l.Metadata
	if md == nil {
		md = map[string]any{}
	}
	return logResponse{ID: l.ID, Event: l.Event, SchemaVersion: l.SchemaVersion, ActorUserID: l.ActorUserID,
		ActorMembershipID: l.ActorMembershipID, TargetType: l.TargetType, TargetID: l.TargetID,
		RequestID: l.RequestID, Outcome: l.Outcome, Metadata: md, CreatedAt: l.CreatedAt.UTC()}
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, err := pagination.Parse(q.Get(pagination.ParamPageSize), q.Get(pagination.ParamCursor))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	f, err := ParseFilter(q.Get)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	logs, next, err := h.ops.List(r.Context(), principal.FromContext(r.Context()), f, page)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	out := make([]logResponse, 0, len(logs))
	for _, l := range logs {
		out = append(out, toLog(l))
	}
	httpx.WritePage(w, r, out, page.Limit, next)
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	l, err := h.ops.Get(r.Context(), principal.FromContext(r.Context()), r.PathValue("audit_log_id"))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteData(w, r, http.StatusOK, toLog(l))
}
