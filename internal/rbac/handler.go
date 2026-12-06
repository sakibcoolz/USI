package rbac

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
	CreateRole(ctx context.Context, p principal.Principal, in CreateRoleInput) (Role, error)
	GetRole(ctx context.Context, p principal.Principal, id string) (Role, error)
	ListRoles(ctx context.Context, p principal.Principal, page pagination.Params) ([]Role, *string, error)
	UpdateRole(ctx context.Context, p principal.Principal, id string, in UpdateRoleInput) (Role, error)
	DeleteRole(ctx context.Context, p principal.Principal, id string) error
	Catalog(ctx context.Context, p principal.Principal) ([]Permission, error)
	RoleGrants(ctx context.Context, p principal.Principal, roleID string) ([]Permission, error)
	Grant(ctx context.Context, p principal.Principal, roleID, key string) (Permission, error)
	Revoke(ctx context.Context, p principal.Principal, roleID, key string) error
	MemberRoles(ctx context.Context, p principal.Principal, memberID string) ([]Role, error)
	MemberPermissions(ctx context.Context, p principal.Principal, memberID string) ([]string, error)
	Assign(ctx context.Context, p principal.Principal, memberID, roleID string) (Role, error)
	Unassign(ctx context.Context, p principal.Principal, memberID, roleID string) error
}

// Handler adapts HTTP to Operations. It holds no policy.
type Handler struct {
	ops Operations
}

// NewHandler returns a Handler.
func NewHandler(ops Operations) *Handler { return &Handler{ops: ops} }

// Routes registers every role, grant and member-role route with its
// required permission.
func (h *Handler) Routes(rt *httpx.Router) {
	member := func(method, path, permission string, fn http.HandlerFunc) {
		rt.Handle(httpx.Route{Method: method, Path: path, Access: httpx.AccessTenantMember, Permission: permission, Handler: fn})
	}
	member(http.MethodGet, "/api/v1/permissions", "role_permission:read", h.catalog)
	member(http.MethodPost, "/api/v1/roles", "role:create", h.createRole)
	member(http.MethodGet, "/api/v1/roles", "role:list", h.listRoles)
	member(http.MethodGet, "/api/v1/roles/{role_id}", "role:read", h.getRole)
	member(http.MethodPatch, "/api/v1/roles/{role_id}", "role:update", h.updateRole)
	member(http.MethodDelete, "/api/v1/roles/{role_id}", "role:delete", h.deleteRole)
	member(http.MethodGet, "/api/v1/roles/{role_id}/permissions", "role_permission:read", h.roleGrants)
	member(http.MethodPost, "/api/v1/roles/{role_id}/permissions", "role_permission:grant", h.grant)
	member(http.MethodDelete, "/api/v1/roles/{role_id}/permissions/{permission_key}", "role_permission:revoke", h.revoke)
	member(http.MethodGet, "/api/v1/users/{member_id}/roles", "user_role:read", h.memberRoles)
	member(http.MethodPost, "/api/v1/users/{member_id}/roles", "user_role:assign", h.assign)
	member(http.MethodDelete, "/api/v1/users/{member_id}/roles/{role_id}", "user_role:revoke", h.unassign)
	member(http.MethodGet, "/api/v1/users/{member_id}/permissions", "user_role:read", h.memberPermissions)
}

type roleResponse struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	IsSystem    bool      `json:"is_system"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func toRole(r Role) roleResponse {
	return roleResponse{ID: r.ID, Name: r.Name, Description: r.Description, IsSystem: r.IsSystem,
		CreatedAt: r.CreatedAt.UTC(), UpdatedAt: r.UpdatedAt.UTC()}
}

func toRoles(rs []Role) []roleResponse {
	out := make([]roleResponse, 0, len(rs))
	for _, r := range rs {
		out = append(out, toRole(r))
	}
	return out
}

type permissionResponse struct {
	Key         string `json:"key"`
	Description string `json:"description"`
}

func toPermissions(ps []Permission) []permissionResponse {
	out := make([]permissionResponse, 0, len(ps))
	for _, p := range ps {
		out = append(out, permissionResponse{Key: p.Key, Description: p.Description})
	}
	return out
}

type createRoleRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// updateRoleRequest uses pointers to tell an omitted field from an empty
// one; an explicit null counts as omitted.
type updateRoleRequest struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
}

type grantRequest struct {
	Permission string `json:"permission"`
}

type assignRequest struct {
	RoleID string `json:"role_id"`
}

type effectiveResponse struct {
	MemberID    string   `json:"member_id"`
	Permissions []string `json:"permissions"`
}

func pr(r *http.Request) principal.Principal { return principal.FromContext(r.Context()) }

func (h *Handler) catalog(w http.ResponseWriter, r *http.Request) {
	ps, err := h.ops.Catalog(r.Context(), pr(r))
	write(w, r, http.StatusOK, func() any { return toPermissions(ps) }, err)
}

func (h *Handler) createRole(w http.ResponseWriter, r *http.Request) {
	var req createRoleRequest
	if err := httpx.DecodeJSON(w, r, &req, 0); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	role, err := h.ops.CreateRole(r.Context(), pr(r), CreateRoleInput(req))
	write(w, r, http.StatusCreated, func() any { return toRole(role) }, err)
}

func (h *Handler) listRoles(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, err := pagination.Parse(q.Get(pagination.ParamPageSize), q.Get(pagination.ParamCursor))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	roles, next, err := h.ops.ListRoles(r.Context(), pr(r), page)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WritePage(w, r, toRoles(roles), page.Limit, next)
}

func (h *Handler) getRole(w http.ResponseWriter, r *http.Request) {
	role, err := h.ops.GetRole(r.Context(), pr(r), r.PathValue("role_id"))
	write(w, r, http.StatusOK, func() any { return toRole(role) }, err)
}

func (h *Handler) updateRole(w http.ResponseWriter, r *http.Request) {
	var req updateRoleRequest
	if err := httpx.DecodeJSON(w, r, &req, 0); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	role, err := h.ops.UpdateRole(r.Context(), pr(r), r.PathValue("role_id"), UpdateRoleInput(req))
	write(w, r, http.StatusOK, func() any { return toRole(role) }, err)
}

func (h *Handler) deleteRole(w http.ResponseWriter, r *http.Request) {
	noContent(w, r, h.ops.DeleteRole(r.Context(), pr(r), r.PathValue("role_id")))
}

func (h *Handler) roleGrants(w http.ResponseWriter, r *http.Request) {
	ps, err := h.ops.RoleGrants(r.Context(), pr(r), r.PathValue("role_id"))
	write(w, r, http.StatusOK, func() any { return toPermissions(ps) }, err)
}

func (h *Handler) grant(w http.ResponseWriter, r *http.Request) {
	var req grantRequest
	if err := httpx.DecodeJSON(w, r, &req, 0); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	p, err := h.ops.Grant(r.Context(), pr(r), r.PathValue("role_id"), req.Permission)
	write(w, r, http.StatusCreated, func() any { return permissionResponse{Key: p.Key, Description: p.Description} }, err)
}

func (h *Handler) revoke(w http.ResponseWriter, r *http.Request) {
	noContent(w, r, h.ops.Revoke(r.Context(), pr(r), r.PathValue("role_id"), r.PathValue("permission_key")))
}

func (h *Handler) memberRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := h.ops.MemberRoles(r.Context(), pr(r), r.PathValue("member_id"))
	write(w, r, http.StatusOK, func() any { return toRoles(roles) }, err)
}

func (h *Handler) assign(w http.ResponseWriter, r *http.Request) {
	var req assignRequest
	if err := httpx.DecodeJSON(w, r, &req, 0); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	role, err := h.ops.Assign(r.Context(), pr(r), r.PathValue("member_id"), req.RoleID)
	write(w, r, http.StatusCreated, func() any { return toRole(role) }, err)
}

func (h *Handler) unassign(w http.ResponseWriter, r *http.Request) {
	noContent(w, r, h.ops.Unassign(r.Context(), pr(r), r.PathValue("member_id"), r.PathValue("role_id")))
}

func (h *Handler) memberPermissions(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("member_id")
	keys, err := h.ops.MemberPermissions(r.Context(), pr(r), id)
	write(w, r, http.StatusOK, func() any { return effectiveResponse{MemberID: id, Permissions: keys} }, err)
}

func write(w http.ResponseWriter, r *http.Request, status int, body func() any, err error) {
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteData(w, r, status, body())
}

func noContent(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
