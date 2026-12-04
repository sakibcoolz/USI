package httpx_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sakibcoolz/USI/internal/platform/httpx"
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
