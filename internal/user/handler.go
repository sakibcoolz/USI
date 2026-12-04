package user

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
	Create(ctx context.Context, p principal.Principal, in CreateInput) (Member, error)
	Get(ctx context.Context, p principal.Principal, id string) (Member, error)
	List(ctx context.Context, p principal.Principal, f ListFilter, page pagination.Params) ([]Member, *string, error)
	UpdateStatus(ctx context.Context, p principal.Principal, id, status string) (Member, error)
	Remove(ctx context.Context, p principal.Principal, id string) error
}

// Handler adapts HTTP to Operations. It holds no policy.
type Handler struct {
	ops Operations
}

// NewHandler returns a Handler.
func NewHandler(ops Operations) *Handler { return &Handler{ops: ops} }

// Routes registers every member route with its required permission.
func (h *Handler) Routes(rt *httpx.Router) {
	member := func(method, path, permission string, fn http.HandlerFunc) {
		rt.Handle(httpx.Route{Method: method, Path: path, Access: httpx.AccessTenantMember, Permission: permission, Handler: fn})
	}
	member(http.MethodPost, "/api/v1/users", "user:create", h.create)
	member(http.MethodGet, "/api/v1/users", "user:list", h.list)
	member(http.MethodGet, "/api/v1/users/{member_id}", "user:read", h.get)
	member(http.MethodPatch, "/api/v1/users/{member_id}", "user:update", h.update)
	member(http.MethodDelete, "/api/v1/users/{member_id}", "user:delete", h.remove)
}

type memberResponse struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Email     string    `json:"email"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func toResponse(m Member) memberResponse {
	return memberResponse{ID: m.ID, UserID: m.UserID, Email: m.Email, Status: m.Status, CreatedAt: m.CreatedAt.UTC(), UpdatedAt: m.UpdatedAt.UTC()}
}

type createRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Status   string `json:"status"`
}

type updateRequest struct {
	Status string `json:"status"`
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	var req createRequest
	if err := httpx.DecodeJSON(w, r, &req, 0); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	m, err := h.ops.Create(r.Context(), principal.FromContext(r.Context()),
		CreateInput(req))
	h.write(w, r, http.StatusCreated, m, err)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, err := pagination.Parse(q.Get(pagination.ParamPageSize), q.Get(pagination.ParamCursor))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	items, next, err := h.ops.List(r.Context(), principal.FromContext(r.Context()),
		ListFilter{Status: q.Get("status"), EmailPrefix: q.Get("email")}, page)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	out := make([]memberResponse, 0, len(items))
	for _, m := range items {
		out = append(out, toResponse(m))
	}
	httpx.WritePage(w, r, out, page.Limit, next)
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	m, err := h.ops.Get(r.Context(), principal.FromContext(r.Context()), r.PathValue("member_id"))
	h.write(w, r, http.StatusOK, m, err)
}

func (h *Handler) update(w http.ResponseWriter, r *http.Request) {
	var req updateRequest
	if err := httpx.DecodeJSON(w, r, &req, 0); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	m, err := h.ops.UpdateStatus(r.Context(), principal.FromContext(r.Context()), r.PathValue("member_id"), req.Status)
	h.write(w, r, http.StatusOK, m, err)
}

func (h *Handler) remove(w http.ResponseWriter, r *http.Request) {
	if err := h.ops.Remove(r.Context(), principal.FromContext(r.Context()), r.PathValue("member_id")); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) write(w http.ResponseWriter, r *http.Request, status int, m Member, err error) {
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteData(w, r, status, toResponse(m))
}
