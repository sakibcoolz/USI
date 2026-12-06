package httpx_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
	"github.com/sakibcoolz/USI/internal/principal"
)

func ok(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

func TestRouterDispatch(t *testing.T) {
	rt := &httpx.Router{}
	rt.Handle(httpx.Route{Method: http.MethodGet, Path: "/things", Access: httpx.AccessPublic, Handler: http.HandlerFunc(ok)})
	rt.Handle(httpx.Route{Method: http.MethodPost, Path: "/things", Access: httpx.AccessPublic, Handler: http.HandlerFunc(ok)})
	rt.Handle(httpx.Route{Method: http.MethodGet, Path: "/members", Access: httpx.AccessTenantMember, Permission: "user:list", Handler: http.HandlerFunc(ok)})
	rt.Handle(httpx.Route{Method: http.MethodPost, Path: "/tenants", Access: httpx.AccessPlatformAdmin, Handler: http.HandlerFunc(ok)})
	h := rt.Handler()

	tests := []struct {
		name       string
		method     string
		path       string
		wantStatus int
		wantCode   string
		wantAllow  string
	}{
		{name: "get", method: http.MethodGet, path: "/things", wantStatus: 200},
		{name: "head served by get", method: http.MethodHead, path: "/things", wantStatus: 200},
		{name: "post", method: http.MethodPost, path: "/things", wantStatus: 200},
		{name: "unsupported method", method: http.MethodDelete, path: "/things", wantStatus: 405, wantCode: "method_not_allowed", wantAllow: "GET, HEAD, POST"},
		{name: "unknown path", method: http.MethodGet, path: "/nope", wantStatus: 404, wantCode: "resource_not_found"},
		{name: "tenant route denied by default", method: http.MethodGet, path: "/members", wantStatus: 401, wantCode: "authentication_required"},
		{name: "platform route denied by default", method: http.MethodPost, path: "/tenants", wantStatus: 401, wantCode: "authentication_required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := serve(h, httptest.NewRequest(tt.method, tt.path, nil))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if tt.wantCode != "" {
				if code := decodeError(t, rec.Body).Error.Code; code != tt.wantCode {
					t.Fatalf("code = %q, want %q", code, tt.wantCode)
				}
			}
			if tt.wantAllow != "" && rec.Header().Get("Allow") != tt.wantAllow {
				t.Fatalf("Allow = %q, want %q", rec.Header().Get("Allow"), tt.wantAllow)
			}
		})
	}
}

func TestRouterAuthenticator(t *testing.T) {
	var seen principal.Principal
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = principal.FromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})
	build := func(auth httpx.Authenticator) http.Handler {
		rt := &httpx.Router{Authenticate: auth}
		rt.Handle(httpx.Route{Method: http.MethodGet, Path: "/members", Access: httpx.AccessTenantMember, Permission: "user:list", Handler: h})
		rt.Handle(httpx.Route{Method: http.MethodGet, Path: "/open", Access: httpx.AccessPublic, Handler: h})
		return rt.Handler()
	}

	tests := []struct {
		name       string
		auth       httpx.Authenticator
		path       string
		wantStatus int
	}{
		{name: "anonymous principal", auth: func(*http.Request) (principal.Principal, error) { return principal.Principal{}, nil }, path: "/members", wantStatus: 401},
		{name: "authenticator error", auth: func(*http.Request) (principal.Principal, error) {
			return principal.Principal{}, apperr.ErrUnauthenticated
		}, path: "/members", wantStatus: 401},
		{name: "authenticated", auth: func(*http.Request) (principal.Principal, error) {
			return principal.ForTenant("u", "t", "m", "user:list"), nil
		}, path: "/members", wantStatus: 200},
		{name: "public route skips authenticator", auth: func(*http.Request) (principal.Principal, error) { panic("must not be called") }, path: "/open", wantStatus: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seen = principal.Principal{}
			rec := serve(build(tt.auth), httptest.NewRequest(http.MethodGet, tt.path, nil))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if tt.name == "authenticated" && seen.TenantID != "t" {
				t.Fatalf("handler saw principal %+v", seen)
			}
		})
	}
}

func TestRouterRejectsInvalidRoutes(t *testing.T) {
	h := http.HandlerFunc(ok)
	tests := []struct {
		name  string
		route httpx.Route
	}{
		{"missing access", httpx.Route{Method: http.MethodGet, Path: "/x", Handler: h}},
		{"tenant route without permission", httpx.Route{Method: http.MethodGet, Path: "/x", Access: httpx.AccessTenantMember, Handler: h}},
		{"public route with permission", httpx.Route{Method: http.MethodGet, Path: "/x", Access: httpx.AccessPublic, Permission: "user:read", Handler: h}},
		{"nil handler", httpx.Route{Method: http.MethodGet, Path: "/x", Access: httpx.AccessPublic}},
		{"relative path", httpx.Route{Method: http.MethodGet, Path: "x", Access: httpx.AccessPublic, Handler: h}},
		{"unsupported method", httpx.Route{Method: "TRACE", Path: "/x", Access: httpx.AccessPublic, Handler: h}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("Handle() did not panic")
				}
			}()
			(&httpx.Router{}).Handle(tt.route)
		})
	}
}

func TestRouterRejectsDuplicates(t *testing.T) {
	rt := &httpx.Router{}
	route := httpx.Route{Method: http.MethodGet, Path: "/x", Access: httpx.AccessPublic, Handler: http.HandlerFunc(ok)}
	rt.Handle(route)
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate Handle() did not panic")
		}
	}()
	rt.Handle(route)
}

// TestRouterAuthorizesAccessClass checks every access class against every
// kind of caller. A denied request never reaches the handler.
func TestRouterAuthorizesAccessClass(t *testing.T) {
	session := func(p principal.Principal) principal.Principal { p.SessionID = "s"; return p }
	callers := map[string]principal.Principal{
		"platform admin":         principal.ForPlatformAdmin("ops"),
		"member with permission": session(principal.ForTenant("u", "t", "m", "user:list")),
		"member without it":      session(principal.ForTenant("u", "t", "m", "user:read", "role:list")),
		"member with no session": principal.ForTenant("u", "t", "m", "user:list"),
	}
	routes := []httpx.Route{
		{Method: http.MethodGet, Path: "/platform", Access: httpx.AccessPlatformAdmin},
		{Method: http.MethodGet, Path: "/members", Access: httpx.AccessTenantMember, Permission: "user:list"},
		{Method: http.MethodPost, Path: "/logout", Access: httpx.AccessTenantSession},
	}
	want := map[string]map[string]int{
		"/platform": {"platform admin": 200, "member with permission": 403, "member without it": 403, "member with no session": 403},
		"/members":  {"platform admin": 403, "member with permission": 200, "member without it": 403, "member with no session": 200},
		"/logout":   {"platform admin": 403, "member with permission": 200, "member without it": 200, "member with no session": 403},
	}
	for name, caller := range callers {
		reached := map[string]bool{}
		rt := &httpx.Router{Authenticate: func(*http.Request) (principal.Principal, error) { return caller, nil }}
		for _, r := range routes {
			path := r.Path
			r.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				reached[path] = true
				if got := principal.FromContext(req.Context()); got.UserID != caller.UserID {
					t.Errorf("handler saw %+v", got)
				}
				w.WriteHeader(http.StatusOK)
			})
			rt.Handle(r)
		}
		h := rt.Handler()
		for _, r := range routes {
			rec := serve(h, httptest.NewRequest(r.Method, r.Path, nil))
			if rec.Code != want[r.Path][name] {
				t.Errorf("%s %s as %s = %d, want %d", r.Method, r.Path, name, rec.Code, want[r.Path][name])
			}
			if rec.Code == http.StatusForbidden {
				if code := decodeError(t, rec.Body).Error.Code; code != "permission_denied" {
					t.Errorf("%s as %s: code = %q", r.Path, name, code)
				}
				if reached[r.Path] {
					t.Errorf("%s as %s: denied request reached the handler", r.Path, name)
				}
			}
		}
	}
}

// TestRouterDeniesBeforeReadingBody: a caller without access gets 403 for
// a malformed body too, so the response reveals nothing about the input.
func TestRouterDeniesBeforeReadingBody(t *testing.T) {
	rt := &httpx.Router{Authenticate: func(*http.Request) (principal.Principal, error) {
		return principal.ForTenant("u", "t", "m"), nil
	}}
	rt.Handle(httpx.Route{Method: http.MethodPost, Path: "/roles", Access: httpx.AccessTenantMember, Permission: "role:create",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var v struct{}
			if err := httpx.DecodeJSON(w, r, &v, 0); err != nil {
				httpx.WriteError(w, r, err)
				return
			}
			w.WriteHeader(http.StatusCreated)
		})})
	req := httptest.NewRequest(http.MethodPost, "/roles", strings.NewReader("{not json"))
	req.Header.Set("Content-Type", "application/json")
	rec := serve(rt.Handler(), req)
	if rec.Code != http.StatusForbidden || decodeError(t, rec.Body).Error.Code != "permission_denied" {
		t.Fatalf("status = %d, want 403 permission_denied", rec.Code)
	}
}
