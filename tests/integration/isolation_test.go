//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sakibcoolz/USI/internal/platform/httpx"
	"github.com/sakibcoolz/USI/internal/session"
)

// Phase 6 (ADR 0006): the HTTP tenant-isolation matrix. Every case runs
// the production route table with real access tokens over the two-tenant
// fixtures, and checks the status, the exact error body and the absence of
// side effects.

const unknownID = "0f000000-0000-7000-8000-0000000000ff"

// snapshotTables are every table a request could change.
var snapshotTables = []string{
	"tenants", "users", "tenant_users", "roles", "role_permissions", "user_roles",
	"sessions", "refresh_tokens", "platform_admins", "platform_sessions", "platform_refresh_tokens", "audit_logs",
}

// snapshot returns a digest of every row of every table.
func (a *authAPI) snapshot() map[string]string {
	a.t.Helper()
	out := map[string]string{}
	for _, table := range snapshotTables {
		var digest string
		// Table names come from the fixed list above.
		q := fmt.Sprintf(`SELECT md5(coalesce(string_agg(t::text, '|' ORDER BY t::text), '')) FROM %s t`, table)
		if err := a.db.QueryRowContext(context.Background(), q).Scan(&digest); err != nil {
			a.t.Fatal(err)
		}
		out[table] = digest
	}
	return out
}

func (a *authAPI) assertUnchanged(before map[string]string, what string) {
	a.t.Helper()
	after := a.snapshot()
	for _, table := range snapshotTables {
		if before[table] != after[table] {
			a.t.Errorf("%s changed %s", what, table)
		}
	}
}

// errorBody checks the exact error envelope and returns it with the
// request ID removed, so bodies of different requests can be compared.
func (a *authAPI) errorBody(res authResponse, status int, code, what string) string {
	a.t.Helper()
	if res.Status != status {
		a.t.Errorf("%s = %d %s, want %d %s", what, res.Status, res.Error.Code, status, code)
		return ""
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(res.Body, &env); err != nil {
		a.t.Errorf("%s: body %q: %v", what, res.Body, err)
		return ""
	}
	var e struct {
		Code    string            `json:"code"`
		Message string            `json:"message"`
		Details []json.RawMessage `json:"details"`
	}
	var meta struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(env["error"], &e)
	_ = json.Unmarshal(env["meta"], &meta)
	switch {
	case len(env) != 2 || env["error"] == nil || env["meta"] == nil:
		a.t.Errorf("%s: envelope keys = %v, want exactly error and meta", what, keys(env))
	case e.Code != code || e.Message == "":
		a.t.Errorf("%s: error = %+v, want code %q with a message", what, e, code)
	case code != "validation_failed" && len(e.Details) != 0:
		a.t.Errorf("%s: unexpected details %s", what, env["error"])
	case meta.RequestID == "" || meta.RequestID != res.Header.Get("X-Request-ID"):
		a.t.Errorf("%s: meta.request_id %q does not match X-Request-ID %q", what, meta.RequestID, res.Header.Get("X-Request-ID"))
	}
	if status == http.StatusUnauthorized && res.Header.Get("WWW-Authenticate") != `Bearer realm="usi"` {
		a.t.Errorf("%s: WWW-Authenticate = %q", what, res.Header.Get("WWW-Authenticate"))
	}
	return string(env["error"])
}

func keys(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// fill substitutes path parameters.
func fill(path string, ids map[string]string) string {
	for k, v := range ids {
		path = strings.ReplaceAll(path, "{"+k+"}", v)
	}
	if strings.Contains(path, "{") {
		panic("isolation matrix: no fixture identifier for " + path)
	}
	return path
}

// validBody is a well-formed body for each route that takes one, so the
// matrix reaches authorization and lookup rather than validation.
func validBody(method, path string) any {
	switch method + " " + path {
	case "POST /api/v1/users":
		return map[string]any{"email": "matrix@example.com", "password": "matrix-password-1"}
	case "PATCH /api/v1/users/{member_id}":
		return map[string]any{"status": "inactive"}
	case "PATCH /api/v1/tenant", "PATCH /api/v1/platform/tenants/{tenant_id}":
		return map[string]any{"name": "Renamed"}
	case "POST /api/v1/platform/tenants":
		return newTenantBody("matrix", "Matrix")
	case "POST /api/v1/roles":
		return map[string]any{"name": "matrix"}
	case "PATCH /api/v1/roles/{role_id}":
		return map[string]any{"name": "Renamed"}
	case "POST /api/v1/roles/{role_id}/permissions":
		return map[string]any{"permission": "user:read"}
	case "POST /api/v1/users/{member_id}/roles":
		return map[string]any{"role_id": roleAcmeViewer}
	}
	return nil
}

func (a *authAPI) protectedRoutes(access ...httpx.Access) []httpx.Route {
	var out []httpx.Route
	for _, r := range a.routes {
		if slices.Contains(access, r.Access) {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		a.t.Fatal("no routes matched")
	}
	return out
}

var acmeIDs = map[string]string{"member_id": memberBobAcme, "role_id": roleAcmeViewer, "permission_key": "role:read", "tenant_id": tenantAcme, "audit_log_id": auditAcme}
var globexIDs = map[string]string{"member_id": memberCarolGlobex, "role_id": roleGlobexAuditor, "permission_key": "audit:read", "tenant_id": tenantGlobex, "audit_log_id": auditGlobex}

func TestMissingOrInvalidAuthenticationIs401(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	other, err := session.NewAccessTokens(authConfig(9), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	foreignKey, err := other.Issue(session.TypeTenantAccess, userAlice, tenantAcme, "50000000-0000-7000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	before := a.snapshot()

	for _, r := range a.protectedRoutes(httpx.AccessTenantMember, httpx.AccessTenantSession, httpx.AccessPlatformAdmin) {
		path := fill(r.Path, acmeIDs)
		what := r.Method + " " + r.Path
		a.errorBody(a.do(r.Method, path, "", validBody(r.Method, r.Path)), http.StatusUnauthorized, "authentication_required", what+" without a token")
		a.errorBody(a.do(r.Method, path, "not-a-jwt", validBody(r.Method, r.Path)), http.StatusUnauthorized, "invalid_credentials", what+" with garbage")
		a.errorBody(a.do(r.Method, path, foreignKey, validBody(r.Method, r.Path)), http.StatusUnauthorized, "invalid_credentials", what+" signed by another key")
	}
	a.assertUnchanged(before, "unauthenticated requests")
}

func TestCallerWithoutRoutePermissionIs403(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	bob := a.login("acme", "bob@example.com").AccessToken
	alice := a.login("acme", "alice@example.com").AccessToken
	ops := a.platformLogin("ops@example.com").AccessToken

	var held []string
	rows, err := a.db.QueryContext(context.Background(), `
		SELECT DISTINCT p.key FROM user_roles ur
		JOIN role_permissions rp ON rp.tenant_id = ur.tenant_id AND rp.role_id = ur.role_id
		JOIN permissions p ON p.id = rp.permission_id
		WHERE ur.tenant_id = $1 AND ur.tenant_user_id = $2`, tenantAcme, memberBobAcme)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		held = append(held, k)
	}
	rows.Close()
	before := a.snapshot()

	denied := 0
	for _, r := range a.protectedRoutes(httpx.AccessTenantMember) {
		if slices.Contains(held, r.Permission) {
			continue
		}
		denied++
		what := "bob " + r.Method + " " + r.Path
		// Own-tenant and foreign identifiers get the same 403: the caller
		// learns nothing about either.
		own := a.errorBody(a.do(r.Method, fill(r.Path, acmeIDs), bob, validBody(r.Method, r.Path)), http.StatusForbidden, "permission_denied", what+" (acme IDs)")
		foreign := a.errorBody(a.do(r.Method, fill(r.Path, globexIDs), bob, validBody(r.Method, r.Path)), http.StatusForbidden, "permission_denied", what+" (globex IDs)")
		malformed := a.errorBody(a.do(r.Method, fill(r.Path, acmeIDs), bob, []byte("{not json")), http.StatusForbidden, "permission_denied", what+" (malformed body)")
		if own != foreign || own != malformed {
			t.Errorf("%s: 403 bodies differ: %s / %s / %s", what, own, foreign, malformed)
		}
	}
	if denied < 10 {
		t.Fatalf("only %d routes were denied to bob; the fixture no longer exercises the matrix", denied)
	}

	// Token types are not interchangeable.
	for _, r := range a.protectedRoutes(httpx.AccessTenantMember, httpx.AccessTenantSession) {
		a.errorBody(a.do(r.Method, fill(r.Path, acmeIDs), ops, validBody(r.Method, r.Path)), http.StatusForbidden, "permission_denied", "platform token on "+r.Method+" "+r.Path)
	}
	for _, r := range a.protectedRoutes(httpx.AccessPlatformAdmin) {
		a.errorBody(a.do(r.Method, fill(r.Path, acmeIDs), alice, validBody(r.Method, r.Path)), http.StatusForbidden, "permission_denied", "tenant admin token on "+r.Method+" "+r.Path)
	}
	a.assertUnchanged(before, "forbidden requests")
}

// TestForeignIdentifiersAreNotFound: for a caller holding every
// permission, an identifier owned by another tenant answers exactly like
// an unknown or malformed one, and changes nothing.
func TestForeignIdentifiersAreNotFound(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	alice := a.login("acme", "alice@example.com").AccessToken
	ops := a.platformLogin("ops@example.com").AccessToken
	before := a.snapshot()

	unknown := map[string]string{"member_id": unknownID, "role_id": unknownID, "permission_key": "audit:read", "tenant_id": unknownID, "audit_log_id": unknownID}
	malformed := map[string]string{"member_id": "not-a-uuid", "role_id": "not-a-uuid", "permission_key": "audit:read", "tenant_id": "not-a-uuid", "audit_log_id": "not-a-uuid"}

	covered := 0
	for _, r := range a.protectedRoutes(httpx.AccessTenantMember) {
		if !strings.Contains(r.Path, "{") {
			continue
		}
		covered++
		what := r.Method + " " + r.Path
		body := validBody(r.Method, r.Path)
		foreign := a.errorBody(a.do(r.Method, fill(r.Path, globexIDs), alice, body), http.StatusNotFound, "resource_not_found", what+" (globex IDs)")
		missing := a.errorBody(a.do(r.Method, fill(r.Path, unknown), alice, body), http.StatusNotFound, "resource_not_found", what+" (unknown IDs)")
		bad := a.errorBody(a.do(r.Method, fill(r.Path, malformed), alice, body), http.StatusNotFound, "resource_not_found", what+" (malformed IDs)")
		if foreign != missing || foreign != bad {
			t.Errorf("%s: 404 bodies differ: %s / %s / %s", what, foreign, missing, bad)
		}
	}
	if covered < 10 {
		t.Fatalf("covered %d identifier routes; want every tenant route with a path parameter", covered)
	}

	// Mixed assignments: an own member with a foreign role, and a foreign
	// membership of the same shared user.
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/users/" + memberBobAcme + "/roles"},
		{http.MethodDelete, "/api/v1/users/" + memberBobAcme + "/roles/" + roleGlobexAuditor},
		{http.MethodDelete, "/api/v1/users/" + memberAliceGlobex + "/roles/" + roleGlobexAuditor},
		{http.MethodGet, "/api/v1/users/" + memberAliceGlobex + "/permissions"},
		{http.MethodPatch, "/api/v1/users/" + memberAliceGlobex},
		{http.MethodDelete, "/api/v1/users/" + memberAliceGlobex},
	} {
		var body any
		switch c.method {
		case http.MethodPost:
			body = map[string]any{"role_id": roleGlobexAuditor}
		case http.MethodPatch:
			body = map[string]any{"status": "inactive"}
		}
		a.errorBody(a.do(c.method, c.path, alice, body), http.StatusNotFound, "resource_not_found", c.method+" "+c.path)
	}

	// Platform administration is scoped to platform tokens and reports
	// unknown tenants the same way.
	for _, r := range a.protectedRoutes(httpx.AccessPlatformAdmin) {
		if !strings.Contains(r.Path, "{tenant_id}") {
			continue
		}
		missing := a.errorBody(a.do(r.Method, fill(r.Path, unknown), ops, validBody(r.Method, r.Path)), http.StatusNotFound, "resource_not_found", "ops "+r.Method+" "+r.Path)
		bad := a.errorBody(a.do(r.Method, fill(r.Path, malformed), ops, validBody(r.Method, r.Path)), http.StatusNotFound, "resource_not_found", "ops "+r.Method+" "+r.Path+" (malformed)")
		if missing != bad {
			t.Errorf("ops %s %s: 404 bodies differ", r.Method, r.Path)
		}
	}
	a.assertUnchanged(before, "requests with foreign or unknown identifiers")
}

type listPage struct {
	Data []struct {
		ID string `json:"id"`
	} `json:"data"`
	Meta struct {
		PageSize   int     `json:"page_size"`
		NextCursor *string `json:"next_cursor"`
	} `json:"meta"`
}

func (a *authAPI) list(path, bearer string) listPage {
	a.t.Helper()
	res := a.must(http.StatusOK, http.MethodGet, path, bearer, nil)
	var p listPage
	if err := json.Unmarshal(res.Body, &p); err != nil {
		a.t.Fatal(err)
	}
	if !bytes.Contains(res.Body, []byte(`"data":[`)) {
		a.t.Fatalf("GET %s: data is not an array: %s", path, res.Body)
	}
	return p
}

func ids(p listPage) []string {
	out := make([]string, 0, len(p.Data))
	for _, d := range p.Data {
		out = append(out, d.ID)
	}
	return out
}

func TestListsAndFiltersStayInTenant(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	alice := a.login("acme", "alice@example.com").AccessToken
	carol := a.login("globex", "carol@example.com").AccessToken

	globexMembers := []string{memberAliceGlobex, memberCarolGlobex}
	globexRoles := []string{roleGlobexAuditor, "40000000-0000-7000-8000-000000000004", roleGlobexSystem}

	members := ids(a.list("/api/v1/users?page_size=100", alice))
	slices.Sort(members)
	if !slices.Equal(members, []string{memberAliceAcme, memberBobAcme}) {
		t.Fatalf("acme members = %v", members)
	}
	for _, id := range ids(a.list("/api/v1/roles?page_size=100", alice)) {
		if slices.Contains(globexRoles, id) {
			t.Fatalf("acme role list includes globex role %s", id)
		}
	}

	// Filters that match only the other tenant's data return an empty page.
	for _, path := range []string{
		"/api/v1/users?email=carol",
		"/api/v1/users?email=carol%40example.com",
		"/api/v1/users?status=inactive",
	} {
		p := a.list(path, alice)
		if len(p.Data) != 0 || p.Meta.NextCursor != nil || p.Meta.PageSize != 20 {
			t.Errorf("GET %s = %+v, want an empty first page", path, p)
		}
	}
	// The shared user's email matches only her acme membership.
	if got := ids(a.list("/api/v1/users?email=alice", alice)); !slices.Equal(got, []string{memberAliceAcme}) {
		t.Errorf("acme email filter for alice = %v", got)
	}

	// Walking acme one row at a time never reaches globex, and a cursor
	// taken from a globex listing does not either.
	var walked []string
	path := "/api/v1/users?page_size=1"
	for range 10 {
		p := a.list(path, alice)
		walked = append(walked, ids(p)...)
		if p.Meta.NextCursor == nil {
			break
		}
		path = "/api/v1/users?page_size=1&cursor=" + *p.Meta.NextCursor
	}
	slices.Sort(walked)
	if !slices.Equal(walked, []string{memberAliceAcme, memberBobAcme}) {
		t.Fatalf("paged acme members = %v", walked)
	}
	globexPage := a.list("/api/v1/users?page_size=1", carol)
	if globexPage.Meta.NextCursor == nil {
		t.Fatal("globex listing has no second page")
	}
	for _, id := range ids(a.list("/api/v1/users?page_size=100&cursor="+*globexPage.Meta.NextCursor, alice)) {
		if slices.Contains(globexMembers, id) {
			t.Fatalf("a globex cursor returned globex member %s to acme", id)
		}
	}

	// Empty sub-collections are empty arrays.
	member := decode[memberDTO](t, a.must(http.StatusCreated, http.MethodPost, "/api/v1/users", alice,
		map[string]any{"email": "dave@example.com", "password": "dave-password-1"}).Data)
	role := a.createRole(alice, "empty")
	for _, path := range []string{
		"/api/v1/users/" + member.ID + "/roles",
		"/api/v1/roles/" + role + "/permissions",
	} {
		res := a.must(http.StatusOK, http.MethodGet, path, alice, nil)
		if string(res.Data) != "[]" {
			t.Errorf("GET %s data = %s, want []", path, res.Data)
		}
	}
	if got := a.effective(alice, member.ID); got == nil || len(got) != 0 {
		t.Errorf("new member's permissions = %#v, want []", got)
	}
}

func TestForgedTenantSelectorsAreIgnored(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	login := a.login("acme", "alice@example.com")
	alice := login.AccessToken

	// Headers and query parameters naming another tenant are ignored.
	forged := func(method, path string, body any) *http.Request {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+alice)
		for _, h := range []string{"X-Tenant-ID", "X-USI-Tenant", "X-Tenant-Code", "Tenant"} {
			req.Header.Set(h, tenantGlobex)
		}
		return req
	}
	serve := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		a.handler.ServeHTTP(rec, req)
		return rec
	}
	rec := serve(forged(http.MethodGet, "/api/v1/tenant?tenant_id="+tenantGlobex+"&tenant=globex", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tenantAcme) || strings.Contains(rec.Body.String(), tenantGlobex) {
		t.Fatalf("forged GET /api/v1/tenant = %d %s", rec.Code, rec.Body)
	}
	rec = serve(forged(http.MethodGet, "/api/v1/users?tenant_id="+tenantGlobex, nil))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), memberCarolGlobex) || !strings.Contains(rec.Body.String(), memberBobAcme) {
		t.Fatalf("forged GET /api/v1/users = %d %s", rec.Code, rec.Body)
	}

	// Writes with a forged header land in the token's tenant.
	rec = serve(forged(http.MethodPost, "/api/v1/roles", map[string]any{"name": "header-forged"}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("forged POST /api/v1/roles = %d %s", rec.Code, rec.Body)
	}
	var tenantOfRole string
	if err := a.db.QueryRowContext(context.Background(), `SELECT tenant_id FROM roles WHERE name = 'header-forged'`).Scan(&tenantOfRole); err != nil || tenantOfRole != tenantAcme {
		t.Fatalf("role created in %q, %v; want acme", tenantOfRole, err)
	}

	// A tenant field in the body is an unknown field, refused before any
	// write.
	before := a.snapshot()
	for _, c := range []struct {
		method, path string
		body         map[string]any
	}{
		{http.MethodPost, "/api/v1/users", map[string]any{"email": "eve@example.com", "password": "eve-password-1", "tenant_id": tenantGlobex}},
		{http.MethodPost, "/api/v1/roles", map[string]any{"name": "forged", "tenant_id": tenantGlobex}},
		{http.MethodPatch, "/api/v1/tenant", map[string]any{"name": "Forged", "id": tenantGlobex}},
		{http.MethodPost, "/api/v1/users/" + memberBobAcme + "/roles", map[string]any{"role_id": roleAcmeViewer, "tenant_id": tenantGlobex}},
	} {
		a.errorBody(a.do(c.method, c.path, alice, c.body), http.StatusBadRequest, "invalid_json", c.method+" "+c.path+" with a tenant field")
	}

	// A correctly signed token whose tenant claim does not match its
	// session is refused: the session, not the claim, decides.
	for name, tok := range map[string][3]string{
		"globex claim on an acme session":  {userAlice, tenantGlobex, login.SessionID},
		"bob's subject on alice's session": {userBob, tenantAcme, login.SessionID},
	} {
		forgedToken, err := a.tokens.Issue(session.TypeTenantAccess, tok[0], tok[1], tok[2])
		if err != nil {
			t.Fatal(err)
		}
		a.errorBody(a.do(http.MethodGet, "/api/v1/tenant", forgedToken, nil), http.StatusUnauthorized, "session_revoked", name)
		a.errorBody(a.do(http.MethodGet, "/api/v1/users/"+memberCarolGlobex, forgedToken, nil), http.StatusUnauthorized, "session_revoked", name+" on a globex member")
	}
	a.assertUnchanged(before, "forged requests")
}
