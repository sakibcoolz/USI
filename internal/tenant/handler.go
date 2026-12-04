package tenant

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
	Create(ctx context.Context, p principal.Principal, in CreateInput) (Tenant, error)
	Get(ctx context.Context, p principal.Principal, id string) (Tenant, error)
	List(ctx context.Context, p principal.Principal, f ListFilter, page pagination.Params) ([]Tenant, *string, error)
	Rename(ctx context.Context, p principal.Principal, id, name string) (Tenant, error)
	Suspend(ctx context.Context, p principal.Principal, id string) (Tenant, error)
	Reactivate(ctx context.Context, p principal.Principal, id string) (Tenant, error)
	GetCurrent(ctx context.Context, p principal.Principal) (Tenant, error)
	RenameCurrent(ctx context.Context, p principal.Principal, name string) (Tenant, error)
}

// Handler adapts HTTP to Operations. It holds no policy.
type Handler struct {
	ops Operations
}

// NewHandler returns a Handler.
func NewHandler(ops Operations) *Handler { return &Handler{ops: ops} }

// Routes registers every tenant route with its access class and permission.
func (h *Handler) Routes(rt *httpx.Router) {
	platform := func(method, path string, fn http.HandlerFunc) {
		rt.Handle(httpx.Route{Method: method, Path: path, Access: httpx.AccessPlatformAdmin, Handler: fn})
	}
	platform(http.MethodPost, "/api/v1/platform/tenants", h.create)
	platform(http.MethodGet, "/api/v1/platform/tenants", h.list)
	platform(http.MethodGet, "/api/v1/platform/tenants/{tenant_id}", h.get)
	platform(http.MethodPatch, "/api/v1/platform/tenants/{tenant_id}", h.rename)
	platform(http.MethodPost, "/api/v1/platform/tenants/{tenant_id}/suspend", h.suspend)
	platform(http.MethodPost, "/api/v1/platform/tenants/{tenant_id}/reactivate", h.reactivate)

	rt.Handle(httpx.Route{Method: http.MethodGet, Path: "/api/v1/tenant", Access: httpx.AccessTenantMember, Permission: "tenant:read", Handler: http.HandlerFunc(h.getCurrent)})
	rt.Handle(httpx.Route{Method: http.MethodPatch, Path: "/api/v1/tenant", Access: httpx.AccessTenantMember, Permission: "tenant:update", Handler: http.HandlerFunc(h.renameCurrent)})
}

type tenantResponse struct {
	ID        string    `json:"id"`
	Code      string    `json:"code"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func toResponse(t Tenant) tenantResponse {
	return tenantResponse{ID: t.ID, Code: t.Code, Name: t.Name, Status: t.Status, CreatedAt: t.CreatedAt.UTC(), UpdatedAt: t.UpdatedAt.UTC()}
}

type createRequest struct {
	Code  string `json:"code"`
	Name  string `json:"name"`
	Admin struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	} `json:"admin"`
}

type renameRequest struct {
	Name string `json:"name"`
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	var req createRequest
	if err := httpx.DecodeJSON(w, r, &req, 0); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	t, err := h.ops.Create(r.Context(), principal.FromContext(r.Context()), CreateInput{
		Code: req.Code, Name: req.Name,
		Admin: AdminInput{Email: req.Admin.Email, Password: req.Admin.Password},
	})
	h.write(w, r, http.StatusCreated, t, err)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, err := pagination.Parse(q.Get(pagination.ParamPageSize), q.Get(pagination.ParamCursor))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	items, next, err := h.ops.List(r.Context(), principal.FromContext(r.Context()), ListFilter{Status: q.Get("status")}, page)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	out := make([]tenantResponse, 0, len(items))
	for _, t := range items {
		out = append(out, toResponse(t))
	}
	httpx.WritePage(w, r, out, page.Limit, next)
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	t, err := h.ops.Get(r.Context(), principal.FromContext(r.Context()), r.PathValue("tenant_id"))
	h.write(w, r, http.StatusOK, t, err)
}

func (h *Handler) rename(w http.ResponseWriter, r *http.Request) {
	var req renameRequest
	if err := httpx.DecodeJSON(w, r, &req, 0); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	t, err := h.ops.Rename(r.Context(), principal.FromContext(r.Context()), r.PathValue("tenant_id"), req.Name)
	h.write(w, r, http.StatusOK, t, err)
}

func (h *Handler) suspend(w http.ResponseWriter, r *http.Request) {
	t, err := h.ops.Suspend(r.Context(), principal.FromContext(r.Context()), r.PathValue("tenant_id"))
	h.write(w, r, http.StatusOK, t, err)
}

func (h *Handler) reactivate(w http.ResponseWriter, r *http.Request) {
	t, err := h.ops.Reactivate(r.Context(), principal.FromContext(r.Context()), r.PathValue("tenant_id"))
	h.write(w, r, http.StatusOK, t, err)
}

func (h *Handler) getCurrent(w http.ResponseWriter, r *http.Request) {
	t, err := h.ops.GetCurrent(r.Context(), principal.FromContext(r.Context()))
	h.write(w, r, http.StatusOK, t, err)
}

func (h *Handler) renameCurrent(w http.ResponseWriter, r *http.Request) {
	var req renameRequest
	if err := httpx.DecodeJSON(w, r, &req, 0); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	t, err := h.ops.RenameCurrent(r.Context(), principal.FromContext(r.Context()), req.Name)
	h.write(w, r, http.StatusOK, t, err)
}

func (h *Handler) write(w http.ResponseWriter, r *http.Request, status int, t Tenant, err error) {
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteData(w, r, status, toResponse(t))
}
