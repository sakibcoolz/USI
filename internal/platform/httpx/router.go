package httpx

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/principal"
)

// Access classifies who may call a route. Every route declares one.
// See docs/permissions.md, "Operation classes".
type Access int

const (
	// AccessPublic routes need no authentication (health, login, refresh).
	AccessPublic Access = iota + 1
	// AccessPlatformAdmin routes are platform administration, outside any
	// tenant, for users listed in platform_admins (ADR 0003, ADR 0004).
	AccessPlatformAdmin
	// AccessTenantMember routes need an authenticated, active membership in
	// the token's tenant and the route's declared permission.
	AccessTenantMember
	// AccessTenantSession routes need an authenticated, active membership
	// in the token's tenant but no catalog permission (logout).
	AccessTenantSession
)

func (a Access) String() string {
	switch a {
	case AccessPublic:
		return "public"
	case AccessPlatformAdmin:
		return "platform_admin"
	case AccessTenantMember:
		return "tenant_member"
	case AccessTenantSession:
		return "tenant_session"
	default:
		return fmt.Sprintf("Access(%d)", int(a))
	}
}

// Route describes one registered operation.
type Route struct {
	Method string
	// Path uses net/http pattern syntax, e.g. /api/v1/users/{id}. It matches
	// the OpenAPI path template.
	Path   string
	Access Access
	// Permission is the required resource:action key for AccessTenantMember
	// routes, and empty otherwise.
	Permission string
	Handler    http.Handler
}

// Authenticator resolves the verified caller of a request. It returns an
// unauthenticated Principal (or an error) when the request carries no valid
// credentials.
type Authenticator func(r *http.Request) (principal.Principal, error)

// Router is a route table on top of http.ServeMux. It answers unknown paths
// with 404 resource_not_found and known paths with an unsupported method
// with 405 method_not_allowed, both in the standard error envelope.
type Router struct {
	// Authenticate is consulted for every non-public route. When nil, every
	// non-public route answers 401. After authentication the router
	// enforces the route's access class and permission before the handler
	// runs (ADR 0006). Services repeat the check as defense in depth.
	Authenticate Authenticator

	routes []Route
}

// Handle registers a route. It panics on an invalid declaration, because
// route tables are fixed at startup and errors are programming mistakes.
func (rt *Router) Handle(route Route) {
	if err := route.validate(); err != nil {
		panic(fmt.Sprintf("httpx: invalid route %s %s: %v", route.Method, route.Path, err))
	}
	for _, existing := range rt.routes {
		if existing.Method == route.Method && existing.Path == route.Path {
			panic(fmt.Sprintf("httpx: duplicate route %s %s", route.Method, route.Path))
		}
	}
	rt.routes = append(rt.routes, route)
}

func (r Route) validate() error {
	switch {
	case !slices.Contains([]string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete}, r.Method):
		return fmt.Errorf("unsupported method")
	case !strings.HasPrefix(r.Path, "/"):
		return fmt.Errorf("path must start with /")
	case r.Handler == nil:
		return fmt.Errorf("nil handler")
	case r.Access == AccessTenantMember && r.Permission == "":
		return fmt.Errorf("tenant member route must declare a permission")
	case r.Access != AccessTenantMember && r.Permission != "":
		return fmt.Errorf("only tenant member routes declare a permission")
	case r.Access < AccessPublic || r.Access > AccessTenantSession:
		return fmt.Errorf("access class is required")
	}
	return nil
}

// Routes returns a copy of the registered routes, in registration order.
func (rt *Router) Routes() []Route { return slices.Clone(rt.routes) }

// Handler builds the ServeMux. Non-public routes require Authenticate to
// yield an authenticated principal that satisfies the route's access
// class; handlers read it from the request context. Without an
// authenticator they are refused. This keeps the router deny-by-default.
func (rt *Router) Handler() http.Handler {
	mux := http.NewServeMux()

	byPath := map[string]map[string]Route{}
	var order []string
	for _, route := range rt.routes {
		if byPath[route.Path] == nil {
			byPath[route.Path] = map[string]Route{}
			order = append(order, route.Path)
		}
		byPath[route.Path][route.Method] = route
	}

	for _, path := range order {
		methods := byPath[path]
		for method, route := range methods {
			// A GET pattern also serves HEAD.
			mux.Handle(method+" "+path, rt.guard(route))
		}
		mux.Handle(path, methodNotAllowed(methods))
	}

	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, r, apperr.ErrNotFound)
	}))
	return mux
}

func (rt *Router) guard(route Route) http.Handler {
	if route.Access == AccessPublic {
		return route.Handler
	}
	authenticate := rt.Authenticate
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if authenticate == nil {
			WriteError(w, r, apperr.ErrUnauthenticated)
			return
		}
		p, err := authenticate(r)
		if err != nil {
			WriteError(w, r, err)
			return
		}
		if !p.Authenticated() {
			WriteError(w, r, apperr.ErrUnauthenticated)
			return
		}
		if err := authorize(route, p); err != nil {
			WriteError(w, r, err)
			return
		}
		route.Handler.ServeHTTP(w, r.WithContext(principal.WithContext(r.Context(), p)))
	})
}

// authorize enforces the route's access class for an authenticated
// principal. It runs before the handler reads the request, so a caller
// without access learns nothing about the body or the identifiers in the
// path. Unknown classes are denied.
func authorize(route Route, p principal.Principal) error {
	switch route.Access {
	case AccessPlatformAdmin:
		return p.RequirePlatformAdmin()
	case AccessTenantMember:
		return p.RequireTenant(route.Permission)
	case AccessTenantSession:
		return p.RequireTenantSession()
	default:
		return apperr.ErrPermissionDenied
	}
}

func methodNotAllowed(methods map[string]Route) http.Handler {
	allowed := make([]string, 0, len(methods)+1)
	for m := range methods {
		allowed = append(allowed, m)
		if m == http.MethodGet {
			allowed = append(allowed, http.MethodHead)
		}
	}
	slices.Sort(allowed)
	allow := strings.Join(allowed, ", ")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", allow)
		WriteError(w, r, errMethodNotAllowed)
	})
}
