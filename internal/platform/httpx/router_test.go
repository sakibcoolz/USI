package httpx_test

import (
	"net/http"
	"net/http/httptest"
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
		{name: "authenticated", auth: func(*http.Request) (principal.Principal, error) { return principal.ForTenant("u", "t", "m"), nil }, path: "/members", wantStatus: 200},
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
