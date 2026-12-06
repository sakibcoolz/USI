package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/sakibcoolz/USI/api"
	"github.com/sakibcoolz/USI/internal/apidocs"
	"github.com/sakibcoolz/USI/internal/audit"
	"github.com/sakibcoolz/USI/internal/platform/health"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
	"github.com/sakibcoolz/USI/internal/principal"
	"github.com/sakibcoolz/USI/internal/rbac"
	"github.com/sakibcoolz/USI/internal/session"
	"github.com/sakibcoolz/USI/internal/tenant"
	"github.com/sakibcoolz/USI/internal/user"
)

type openAPIOperation struct {
	OperationID string         `yaml:"operationId"`
	Access      string         `yaml:"x-usi-access"`
	Permission  string         `yaml:"x-usi-permission"`
	Security    *[]any         `yaml:"security"`
	Responses   map[string]any `yaml:"responses"`
}

type rawDoc struct {
	OpenAPI string                          `yaml:"openapi"`
	Paths   map[string]map[string]yaml.Node `yaml:"paths"`
}

// openAPIDoc holds operations by path and lower-case method. Path-level keys
// such as `parameters` are skipped.
type openAPIDoc struct {
	OpenAPI string
	Paths   map[string]map[string]openAPIOperation
}

var httpMethods = []string{"get", "post", "put", "patch", "delete"}

func loadSpec(t *testing.T) openAPIDoc {
	t.Helper()
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatalf("read spec: %v", err)
	}
	var rd rawDoc
	if err := yaml.Unmarshal(raw, &rd); err != nil {
		t.Fatalf("parse spec: %v", err)
	}
	doc := openAPIDoc{OpenAPI: rd.OpenAPI, Paths: map[string]map[string]openAPIOperation{}}
	for path, item := range rd.Paths {
		doc.Paths[path] = map[string]openAPIOperation{}
		for key, node := range item {
			if !slices.Contains(httpMethods, key) {
				continue
			}
			var op openAPIOperation
			if err := node.Decode(&op); err != nil {
				t.Fatalf("parse %s %s: %v", key, path, err)
			}
			doc.Paths[path][key] = op
		}
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.1") {
		t.Fatalf("openapi = %q, want 3.1.x", doc.OpenAPI)
	}
	return doc
}

func registeredRoutes(t *testing.T) []httpx.Route {
	t.Helper()
	h, err := health.NewHandler(0)
	if err != nil {
		t.Fatal(err)
	}
	rt := &httpx.Router{}
	docs, err := apidocs.NewHandler(api.Spec)
	if err != nil {
		t.Fatal(err)
	}
	registerRoutes(rt, handlers{docs: docs, health: h, sessions: session.NewHandler(nil), tenants: tenant.NewHandler(nil),
		users: user.NewHandler(nil), roles: rbac.NewHandler(nil), audits: audit.NewHandler(nil)})
	return rt.Routes()
}

// TestRoutesMatchOpenAPI enforces that every implemented route is documented
// with the same access class and permission, and that the specification
// documents no route that is not implemented.
func TestRoutesMatchOpenAPI(t *testing.T) {
	doc := loadSpec(t)
	routes := registeredRoutes(t)

	implemented := map[string]bool{}
	for _, r := range routes {
		key := strings.ToLower(r.Method) + " " + r.Path
		implemented[key] = true

		op, ok := doc.Paths[r.Path][strings.ToLower(r.Method)]
		if !ok {
			t.Errorf("%s %s is implemented but missing from api/openapi.yaml", r.Method, r.Path)
			continue
		}
		if op.OperationID == "" {
			t.Errorf("%s %s has no operationId", r.Method, r.Path)
		}
		if op.Access != r.Access.String() {
			t.Errorf("%s %s: x-usi-access = %q, route declares %q", r.Method, r.Path, op.Access, r.Access)
		}
		if op.Permission != r.Permission {
			t.Errorf("%s %s: x-usi-permission = %q, route declares %q", r.Method, r.Path, op.Permission, r.Permission)
		}
		if r.Access == httpx.AccessPublic && (op.Security == nil || len(*op.Security) != 0) {
			t.Errorf("%s %s is public but does not declare `security: []`", r.Method, r.Path)
		}
		if r.Access == httpx.AccessTenantMember || r.Access == httpx.AccessTenantSession || r.Access == httpx.AccessPlatformAdmin {
			for _, status := range []string{"401", "403"} {
				if _, ok := op.Responses[status]; !ok {
					t.Errorf("%s %s is a protected route but does not document %s", r.Method, r.Path, status)
				}
			}
		}
		if r.Access == httpx.AccessTenantMember {
			for _, status := range []string{"401", "403", "404"} {
				if _, ok := op.Responses[status]; !ok {
					t.Errorf("%s %s is a tenant route but does not document %s", r.Method, r.Path, status)
				}
			}
		}
	}

	for path, item := range doc.Paths {
		for method := range item {
			if !implemented[method+" "+path] {
				t.Errorf("%s %s is documented but not implemented", strings.ToUpper(method), path)
			}
		}
	}
}

func TestHealthRoutesArePublic(t *testing.T) {
	for _, r := range registeredRoutes(t) {
		if strings.HasPrefix(r.Path, "/health/") && (r.Access != httpx.AccessPublic || r.Method != http.MethodGet) {
			t.Errorf("%s %s must be a public GET", r.Method, r.Path)
		}
	}
}

// allPermissions is every permission any route declares.
func allPermissions(routes []httpx.Route) []string {
	var out []string
	for _, r := range routes {
		if r.Permission != "" && !slices.Contains(out, r.Permission) {
			out = append(out, r.Permission)
		}
	}
	return out
}

// TestEveryProtectedRouteIsDeniedByDefault drives the real route table
// with a stub authenticator. The services behind it are nil, so a request
// that got past the router would panic: every case below must be refused
// by the router itself (ADR 0006).
func TestEveryProtectedRouteIsDeniedByDefault(t *testing.T) {
	routes := registeredRoutes(t)
	perms := allPermissions(routes)
	withSession := func(p principal.Principal) principal.Principal { p.SessionID = "s"; return p }

	for _, r := range routes {
		if r.Access == httpx.AccessPublic {
			continue
		}
		var others []string
		for _, p := range perms {
			if p != r.Permission {
				others = append(others, p)
			}
		}
		callers := map[string]struct {
			p    principal.Principal
			want int
		}{
			"anonymous": {principal.Principal{}, http.StatusUnauthorized},
		}
		switch r.Access {
		case httpx.AccessPlatformAdmin:
			callers["tenant member with every permission"] = struct {
				p    principal.Principal
				want int
			}{withSession(principal.ForTenant("u", "t", "m", perms...)), http.StatusForbidden}
		case httpx.AccessTenantMember:
			callers["platform admin"] = struct {
				p    principal.Principal
				want int
			}{principal.ForPlatformAdmin("ops"), http.StatusForbidden}
			callers["member lacking only "+r.Permission] = struct {
				p    principal.Principal
				want int
			}{withSession(principal.ForTenant("u", "t", "m", others...)), http.StatusForbidden}
		case httpx.AccessTenantSession:
			callers["platform admin"] = struct {
				p    principal.Principal
				want int
			}{principal.ForPlatformAdmin("ops"), http.StatusForbidden}
		}

		for name, c := range callers {
			rt := &httpx.Router{Authenticate: func(*http.Request) (principal.Principal, error) { return c.p, nil }}
			for _, route := range routes {
				rt.Handle(route)
			}
			path := strings.NewReplacer("{member_id}", "m1", "{role_id}", "r1", "{tenant_id}", "t1", "{permission_key}", "user:read").Replace(r.Path)
			req := httptest.NewRequest(r.Method, path, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			func() {
				defer func() {
					if v := recover(); v != nil {
						t.Errorf("%s %s as %s reached the handler (%v)", r.Method, r.Path, name, v)
					}
				}()
				rt.Handler().ServeHTTP(rec, req)
			}()
			if rec.Code != c.want {
				t.Errorf("%s %s as %s = %d, want %d", r.Method, r.Path, name, rec.Code, c.want)
			}
		}
	}
}
