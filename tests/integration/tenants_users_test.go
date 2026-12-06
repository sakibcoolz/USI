//go:build integration

package integration

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/audit"
	"github.com/sakibcoolz/USI/internal/auth"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
	"github.com/sakibcoolz/USI/internal/platformadmin"
	"github.com/sakibcoolz/USI/internal/principal"
	"github.com/sakibcoolz/USI/internal/tenant"
	"github.com/sakibcoolz/USI/internal/user"
)

const userOps = "20000000-0000-7000-8000-000000000004"

// testPrincipalHeader selects a fixture principal. These Phase 3 service
// tests use a stub authenticator with declared permissions, so they can
// test service policy independently of role fixtures. The production
// authenticator and real tokens are exercised in auth_test.go, rbac_test.go
// and isolation_test.go.
const testPrincipalHeader = "X-Test-Principal"

var memberPermissions = []string{"user:create", "user:read", "user:list", "user:update", "user:delete"}

// principals are built from seed fixtures. Permissions are declared here,
// not resolved from roles; the router still enforces them (ADR 0006).
var principals = map[string]principal.Principal{
	"alice@acme":   principal.ForTenant(userAlice, tenantAcme, memberAliceAcme, append([]string{"tenant:read", "tenant:update"}, memberPermissions...)...),
	"alice@globex": principal.ForTenant(userAlice, tenantGlobex, memberAliceGlobex, memberPermissions...),
	"bob@acme":     principal.ForTenant(userBob, tenantAcme, memberBobAcme, "tenant:read", "user:read"),
	"ops":          principal.ForPlatformAdmin(userOps),
}

type api struct {
	t       *testing.T
	db      *sql.DB
	handler http.Handler
}

// newAPI wires the real services, repositories and router over db.
func newAPI(t *testing.T, db *sql.DB) *api {
	t.Helper()
	pool := database.SQLPool{DB: db}
	hasher, err := auth.NewBcryptHasher(4) // bcrypt.MinCost keeps tests fast.
	if err != nil {
		t.Fatal(err)
	}
	tenants, err := tenant.NewService(pool, tenant.Repository{}, hasher, audit.Repository{})
	if err != nil {
		t.Fatal(err)
	}
	users, err := user.NewService(pool, user.Repository{}, hasher, audit.Repository{})
	if err != nil {
		t.Fatal(err)
	}
	rt := &httpx.Router{Authenticate: func(r *http.Request) (principal.Principal, error) {
		return principals[r.Header.Get(testPrincipalHeader)], nil
	}}
	tenant.NewHandler(tenants).Routes(rt)
	user.NewHandler(users).Routes(rt)
	return &api{t: t, db: db, handler: rt.Handler()}
}

type response struct {
	Status int
	Data   json.RawMessage `json:"data"`
	Meta   struct {
		PageSize   int     `json:"page_size"`
		NextCursor *string `json:"next_cursor"`
	} `json:"meta"`
	Error struct {
		Code string `json:"code"`
	} `json:"error"`
}

type memberDTO struct {
	ID     string `json:"id"`
	UserID string `json:"user_id"`
	Email  string `json:"email"`
	Status string `json:"status"`
}

type tenantDTO struct {
	ID     string `json:"id"`
	Code   string `json:"code"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

func (a *api) call(who, method, path string, body any, headers ...string) response {
	a.t.Helper()
	var reader *bytes.Reader
	switch b := body.(type) {
	case nil:
		reader = bytes.NewReader(nil)
	case string:
		reader = bytes.NewReader([]byte(b))
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			a.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if who != "" {
		req.Header.Set(testPrincipalHeader, who)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	a.handler.ServeHTTP(rec, req)

	var res response
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			a.t.Fatalf("%s %s: decode %q: %v", method, path, rec.Body.String(), err)
		}
	}
	res.Status = rec.Code
	return res
}

func (a *api) mustCall(want int, who, method, path string, body any) response {
	a.t.Helper()
	res := a.call(who, method, path, body)
	if res.Status != want {
		a.t.Fatalf("%s %s as %q = %d %s, want %d", method, path, who, res.Status, res.Error.Code, want)
	}
	return res
}

func decode[T any](t *testing.T, raw json.RawMessage) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return v
}

func (a *api) memberEmails(who string) []string {
	a.t.Helper()
	res := a.mustCall(http.StatusOK, who, http.MethodGet, "/api/v1/users?page_size=100", nil)
	var emails []string
	for _, m := range decode[[]memberDTO](a.t, res.Data) {
		emails = append(emails, m.Email)
	}
	slices.Sort(emails)
	return emails
}

func (a *api) scalar(query string, args ...any) any {
	a.t.Helper()
	var v any
	if err := a.db.QueryRowContext(context.Background(), query, args...).Scan(&v); err != nil {
		a.t.Fatalf("%s: %v", query, err)
	}
	return v
}

func (a *api) createSession(tenantID, userID, membershipID string) string {
	a.t.Helper()
	var id string
	err := a.db.QueryRowContext(context.Background(),
		`INSERT INTO sessions (tenant_id, user_id, tenant_user_id, expires_at)
		 VALUES ($1, $2, $3, now() + interval '1 hour') RETURNING id`,
		tenantID, userID, membershipID).Scan(&id)
	if err != nil {
		a.t.Fatal(err)
	}
	return id
}

func (a *api) revokedReason(sessionID string) string {
	a.t.Helper()
	var reason sql.NullString
	if err := a.db.QueryRowContext(context.Background(),
		`SELECT revoked_reason FROM sessions WHERE id = $1`, sessionID).Scan(&reason); err != nil {
		a.t.Fatal(err)
	}
	return reason.String
}

// TestMembershipAcrossTwoOrganizations is the Phase 3 acceptance scenario:
// one identity in two tenants; removing the first membership hides it from
// that tenant while the second is preserved.
func TestMembershipAcrossTwoOrganizations(t *testing.T) {
	a := newAPI(t, seededDB(t))

	first := decode[memberDTO](t, a.mustCall(http.StatusCreated, "alice@acme", http.MethodPost, "/api/v1/users",
		map[string]any{"email": "Dave@Example.com", "password": "dave-first-password"}).Data)
	if first.Email != "dave@example.com" || first.Status != "active" {
		t.Fatalf("created member = %+v", first)
	}
	hashBefore := a.scalar(`SELECT password_hash FROM users WHERE id = $1`, first.UserID)

	// The second tenant attaches the existing identity. Its password is
	// ignored: the identity keeps the credentials it already had.
	second := decode[memberDTO](t, a.mustCall(http.StatusCreated, "alice@globex", http.MethodPost, "/api/v1/users",
		map[string]any{"email": "dave@example.com", "password": "an-attacker-chosen-pw"}).Data)
	if second.UserID != first.UserID || second.ID == first.ID {
		t.Fatalf("second membership = %+v, want same identity %s and a new membership", second, first.UserID)
	}
	if got := a.scalar(`SELECT password_hash FROM users WHERE id = $1`, first.UserID); got != hashBefore {
		t.Fatal("attaching an existing identity changed its password hash")
	}
	if n := a.scalar(`SELECT count(*) FROM users WHERE email = 'dave@example.com'`); n != int64(1) {
		t.Fatalf("users with dave's email = %v, want 1", n)
	}

	acmeSession := a.createSession(tenantAcme, first.UserID, first.ID)
	globexSession := a.createSession(tenantGlobex, first.UserID, second.ID)

	a.mustCall(http.StatusNoContent, "alice@acme", http.MethodDelete, "/api/v1/users/"+first.ID, nil)

	if emails := a.memberEmails("alice@acme"); slices.Contains(emails, "dave@example.com") {
		t.Fatalf("acme list after removal = %v, still contains dave", emails)
	}
	a.mustCall(http.StatusNotFound, "alice@acme", http.MethodGet, "/api/v1/users/"+first.ID, nil)
	a.mustCall(http.StatusNotFound, "alice@acme", http.MethodDelete, "/api/v1/users/"+first.ID, nil)

	if emails := a.memberEmails("alice@globex"); !slices.Contains(emails, "dave@example.com") {
		t.Fatalf("globex list after acme removal = %v, want dave preserved", emails)
	}
	got := decode[memberDTO](t, a.mustCall(http.StatusOK, "alice@globex", http.MethodGet, "/api/v1/users/"+second.ID, nil).Data)
	if got.Status != "active" {
		t.Fatalf("globex membership = %+v, want active", got)
	}

	if r := a.revokedReason(acmeSession); r != "membership_ended" {
		t.Fatalf("acme session revoked_reason = %q, want membership_ended", r)
	}
	if r := a.revokedReason(globexSession); r != "" {
		t.Fatalf("globex session revoked_reason = %q, want still active", r)
	}

	// The soft-deleted row stays for audit, and the identity can rejoin.
	if n := a.scalar(`SELECT count(*) FROM tenant_users WHERE id = $1 AND deleted_at IS NOT NULL`, first.ID); n != int64(1) {
		t.Fatalf("removed membership rows = %v, want 1 soft-deleted", n)
	}
	rejoined := decode[memberDTO](t, a.mustCall(http.StatusCreated, "alice@acme", http.MethodPost, "/api/v1/users",
		map[string]any{"email": "dave@example.com", "password": "ignored-password"}).Data)
	if rejoined.ID == first.ID || rejoined.UserID != first.UserID {
		t.Fatalf("rejoined membership = %+v", rejoined)
	}
}

func TestDuplicateRequests(t *testing.T) {
	a := newAPI(t, seededDB(t))
	body := map[string]any{"email": "erin@example.com", "password": "erin-password-1"}
	a.mustCall(http.StatusCreated, "alice@acme", http.MethodPost, "/api/v1/users", body)

	for _, email := range []string{"erin@example.com", "  ERIN@example.com "} {
		res := a.mustCall(http.StatusConflict, "alice@acme", http.MethodPost, "/api/v1/users",
			map[string]any{"email": email, "password": "erin-password-1"})
		if res.Error.Code != "conflict" {
			t.Fatalf("duplicate %q code = %q, want conflict", email, res.Error.Code)
		}
	}
	if n := a.scalar(`SELECT count(*) FROM tenant_users tu JOIN users u ON u.id = tu.user_id
		WHERE u.email = 'erin@example.com' AND tu.deleted_at IS NULL`); n != int64(1) {
		t.Fatalf("live memberships for erin = %v, want 1", n)
	}
	// Seeded members are duplicates too.
	a.mustCall(http.StatusConflict, "alice@acme", http.MethodPost, "/api/v1/users",
		map[string]any{"email": "bob@example.com", "password": "whatever-password"})

	tenantBody := newTenantBody("initech", "Initech")
	a.mustCall(http.StatusCreated, "ops", http.MethodPost, "/api/v1/platform/tenants", tenantBody)
	a.mustCall(http.StatusConflict, "ops", http.MethodPost, "/api/v1/platform/tenants", tenantBody)
	a.mustCall(http.StatusConflict, "ops", http.MethodPost, "/api/v1/platform/tenants", newTenantBody("acme", "Other"))
}

// newTenantBody is a platform tenant-creation body with a first
// administrator (ADR 0005).
func newTenantBody(code, name string) map[string]any {
	return map[string]any{"code": code, "name": name,
		"admin": map[string]any{"email": "root@" + code + ".example", "password": "bootstrap-password"}}
}

func TestInvalidStatus(t *testing.T) {
	a := newAPI(t, seededDB(t))
	tests := []struct {
		name, who, method, path string
		body                    any
	}{
		{"create member", "alice@acme", http.MethodPost, "/api/v1/users", map[string]any{"email": "f@example.com", "password": "frank-password-1", "status": "banned"}},
		{"update member", "alice@acme", http.MethodPatch, "/api/v1/users/" + memberBobAcme, map[string]any{"status": "deleted"}},
		{"empty update", "alice@acme", http.MethodPatch, "/api/v1/users/" + memberBobAcme, map[string]any{}},
		{"list members", "alice@acme", http.MethodGet, "/api/v1/users?status=removed", nil},
		{"list tenants", "ops", http.MethodGet, "/api/v1/platform/tenants?status=deleted", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := a.mustCall(http.StatusUnprocessableEntity, tt.who, tt.method, tt.path, tt.body)
			if res.Error.Code != "validation_failed" {
				t.Fatalf("code = %q, want validation_failed", res.Error.Code)
			}
		})
	}
	if n := a.scalar(`SELECT count(*) FROM users WHERE email = 'f@example.com'`); n != int64(0) {
		t.Fatal("rejected create left an identity behind")
	}
	if s := a.scalar(`SELECT status FROM tenant_users WHERE id = $1`, memberBobAcme); s != "active" {
		t.Fatalf("bob status = %v after rejected update", s)
	}

	// Valid transitions round-trip.
	got := decode[memberDTO](t, a.mustCall(http.StatusOK, "alice@acme", http.MethodPatch, "/api/v1/users/"+memberBobAcme,
		map[string]any{"status": "inactive"}).Data)
	if got.Status != "inactive" {
		t.Fatalf("status = %q, want inactive", got.Status)
	}
	inactive := a.mustCall(http.StatusOK, "alice@acme", http.MethodGet, "/api/v1/users?status=inactive", nil)
	if ms := decode[[]memberDTO](t, inactive.Data); len(ms) != 1 || ms[0].ID != memberBobAcme {
		t.Fatalf("inactive members = %+v, want only bob", ms)
	}
}

func TestPaginationBoundaries(t *testing.T) {
	a := newAPI(t, seededDB(t))
	// acme has alice and bob; five more makes seven.
	for i := range 5 {
		a.mustCall(http.StatusCreated, "alice@acme", http.MethodPost, "/api/v1/users",
			map[string]any{"email": fmt.Sprintf("page%d@example.com", i), "password": "paging-password"})
	}

	for _, q := range []string{"page_size=0", "page_size=101", "page_size=-1", "page_size=ten", "cursor=not-a-cursor"} {
		res := a.mustCall(http.StatusUnprocessableEntity, "alice@acme", http.MethodGet, "/api/v1/users?"+q, nil)
		if res.Error.Code != "validation_failed" {
			t.Errorf("%s code = %q", q, res.Error.Code)
		}
	}

	for _, tt := range []struct {
		size      int
		wantPages []int
	}{
		{size: 1, wantPages: []int{1, 1, 1, 1, 1, 1, 1}},
		{size: 3, wantPages: []int{3, 3, 1}},
		{size: 6, wantPages: []int{6, 1}},
		{size: 7, wantPages: []int{7}}, // exact last page: no next cursor
		{size: 100, wantPages: []int{7}},
	} {
		t.Run(fmt.Sprintf("page_size=%d", tt.size), func(t *testing.T) {
			var pages []int
			seen := map[string]bool{}
			cursor := ""
			for {
				path := fmt.Sprintf("/api/v1/users?page_size=%d", tt.size)
				if cursor != "" {
					path += "&cursor=" + cursor
				}
				res := a.mustCall(http.StatusOK, "alice@acme", http.MethodGet, path, nil)
				if res.Meta.PageSize != tt.size {
					t.Fatalf("meta.page_size = %d, want %d", res.Meta.PageSize, tt.size)
				}
				items := decode[[]memberDTO](t, res.Data)
				pages = append(pages, len(items))
				for _, m := range items {
					if seen[m.ID] {
						t.Fatalf("member %s returned twice", m.ID)
					}
					seen[m.ID] = true
				}
				if res.Meta.NextCursor == nil {
					break
				}
				cursor = *res.Meta.NextCursor
				if len(pages) > 10 {
					t.Fatal("pagination does not terminate")
				}
			}
			if !slices.Equal(pages, tt.wantPages) {
				t.Fatalf("page sizes = %v, want %v", pages, tt.wantPages)
			}
		})
	}

	// The default page size applies when none is given.
	if res := a.mustCall(http.StatusOK, "alice@acme", http.MethodGet, "/api/v1/users", nil); res.Meta.PageSize != 20 {
		t.Fatalf("default page_size = %d, want 20", res.Meta.PageSize)
	}
	// The email prefix filter treats LIKE wildcards literally.
	if ms := decode[[]memberDTO](t, a.mustCall(http.StatusOK, "alice@acme", http.MethodGet, "/api/v1/users?email=page", nil).Data); len(ms) != 5 {
		t.Fatalf("email=page matched %d members, want 5", len(ms))
	}
	if ms := decode[[]memberDTO](t, a.mustCall(http.StatusOK, "alice@acme", http.MethodGet, "/api/v1/users?email=%25", nil).Data); len(ms) != 0 {
		t.Fatalf("email=%% matched %d members, want 0", len(ms))
	}
}

// TestCrossTenantIsolation uses acme's administrator against globex's
// identifiers. Every attempt answers 404 and changes nothing.
func TestCrossTenantIsolation(t *testing.T) {
	a := newAPI(t, seededDB(t))
	target := "/api/v1/users/" + memberCarolGlobex
	snapshot := func() string {
		var s string
		if err := a.db.QueryRowContext(context.Background(),
			`SELECT status || '|' || coalesce(deleted_at::text, '') || '|' || updated_at::text FROM tenant_users WHERE id = $1`,
			memberCarolGlobex).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := snapshot()
	session := a.createSession(tenantGlobex, userCarol, memberCarolGlobex)

	for _, tt := range []struct {
		method string
		body   any
	}{
		{http.MethodGet, nil},
		{http.MethodPatch, map[string]any{"status": "inactive"}},
		{http.MethodDelete, nil},
	} {
		res := a.mustCall(http.StatusNotFound, "alice@acme", tt.method, target, tt.body)
		if res.Error.Code != "resource_not_found" {
			t.Errorf("%s code = %q, want resource_not_found", tt.method, res.Error.Code)
		}
	}
	// A membership of the same user in another tenant is still another
	// tenant's resource.
	a.mustCall(http.StatusNotFound, "alice@acme", http.MethodGet, "/api/v1/users/"+memberAliceGlobex, nil)
	// Unknown and malformed identifiers look the same.
	a.mustCall(http.StatusNotFound, "alice@acme", http.MethodGet, "/api/v1/users/30000000-0000-7000-8000-0000000000ff", nil)
	a.mustCall(http.StatusNotFound, "alice@acme", http.MethodGet, "/api/v1/users/not-a-uuid", nil)

	if after := snapshot(); after != before {
		t.Fatalf("carol's membership changed: %s -> %s", before, after)
	}
	if r := a.revokedReason(session); r != "" {
		t.Fatalf("carol's session revoked (%q) by a cross-tenant request", r)
	}

	// Forged tenant values never select a tenant.
	want := []string{"alice@example.com", "bob@example.com"}
	if got := a.memberEmails("alice@acme"); !slices.Equal(got, want) {
		t.Fatalf("acme members = %v, want %v", got, want)
	}
	res := a.call("alice@acme", http.MethodGet, "/api/v1/users?tenant_id="+tenantGlobex+"&page_size=100", nil,
		"X-Tenant-ID", tenantGlobex)
	if res.Status != http.StatusOK {
		t.Fatalf("forged query and header = %d", res.Status)
	}
	var emails []string
	for _, m := range decode[[]memberDTO](t, res.Data) {
		emails = append(emails, m.Email)
	}
	slices.Sort(emails)
	if !slices.Equal(emails, want) {
		t.Fatalf("forged query/header listed %v, want acme's %v", emails, want)
	}
	cur := decode[tenantDTO](t, a.call("alice@acme", http.MethodGet, "/api/v1/tenant", nil, "X-Tenant-ID", tenantGlobex).Data)
	if cur.ID != tenantAcme {
		t.Fatalf("current tenant with forged header = %s, want acme", cur.ID)
	}

	// A body naming a tenant is rejected as an unknown field.
	res = a.mustCall(http.StatusBadRequest, "alice@acme", http.MethodPost, "/api/v1/users",
		map[string]any{"email": "mallory@example.com", "password": "mallory-password", "tenant_id": tenantGlobex})
	if n := a.scalar(`SELECT count(*) FROM users WHERE email = 'mallory@example.com'`); n != int64(0) {
		t.Fatal("rejected forged body created an identity")
	}
	a.mustCall(http.StatusBadRequest, "alice@acme", http.MethodPatch, "/api/v1/tenant",
		map[string]any{"name": "Hijacked", "id": tenantGlobex})
	if name := a.scalar(`SELECT name FROM tenants WHERE id = $1`, tenantGlobex); name != "Globex Inc." {
		t.Fatalf("globex name = %v", name)
	}
}

// TestCreateIsAtomic forces the membership insert to fail after the
// identity insert, then checks the identity was rolled back.
func TestCreateIsAtomic(t *testing.T) {
	a := newAPI(t, seededDB(t))
	const ghostTenant = "10000000-0000-7000-8000-0000000000ff"
	principals["ghost"] = principal.ForTenant(userAlice, ghostTenant, memberAliceAcme, memberPermissions...)
	t.Cleanup(func() { delete(principals, "ghost") })

	a.mustCall(http.StatusNotFound, "ghost", http.MethodPost, "/api/v1/users",
		map[string]any{"email": "grace@example.com", "password": "grace-password-1"})
	if n := a.scalar(`SELECT count(*) FROM users WHERE email = 'grace@example.com'`); n != int64(0) {
		t.Fatalf("identity rows after failed membership = %v, want 0 (rolled back)", n)
	}
}

func TestAccessControl(t *testing.T) {
	a := newAPI(t, seededDB(t))
	for _, tt := range []struct {
		who, method, path string
		body              any
		want              int
	}{
		{"", http.MethodGet, "/api/v1/users", nil, http.StatusUnauthorized},
		{"", http.MethodGet, "/api/v1/platform/tenants", nil, http.StatusUnauthorized},
		{"unknown", http.MethodGet, "/api/v1/tenant", nil, http.StatusUnauthorized},
		{"bob@acme", http.MethodGet, "/api/v1/users", nil, http.StatusForbidden},
		{"bob@acme", http.MethodPost, "/api/v1/users", map[string]any{"email": "x@example.com", "password": "xxxxxxxxxxxx"}, http.StatusForbidden},
		{"bob@acme", http.MethodPatch, "/api/v1/tenant", map[string]any{"name": "Bob Corp"}, http.StatusForbidden},
		{"alice@acme", http.MethodGet, "/api/v1/platform/tenants", nil, http.StatusForbidden},
		{"alice@acme", http.MethodPost, "/api/v1/platform/tenants/" + tenantGlobex + "/suspend", nil, http.StatusForbidden},
		{"ops", http.MethodGet, "/api/v1/users", nil, http.StatusForbidden},
		{"ops", http.MethodGet, "/api/v1/tenant", nil, http.StatusForbidden},
		{"bob@acme", http.MethodGet, "/api/v1/users/" + memberAliceAcme, nil, http.StatusOK},
	} {
		if res := a.call(tt.who, tt.method, tt.path, tt.body); res.Status != tt.want {
			t.Errorf("%s %s as %q = %d, want %d", tt.method, tt.path, tt.who, res.Status, tt.want)
		}
	}
	if name := a.scalar(`SELECT name FROM tenants WHERE id = $1`, tenantAcme); name != "Acme Corporation" {
		t.Fatalf("acme renamed by a denied request: %v", name)
	}
	if s := a.scalar(`SELECT status FROM tenants WHERE id = $1`, tenantGlobex); s != "active" {
		t.Fatalf("globex suspended by a tenant administrator: %v", s)
	}
}

func TestCurrentTenant(t *testing.T) {
	a := newAPI(t, seededDB(t))
	got := decode[tenantDTO](t, a.mustCall(http.StatusOK, "bob@acme", http.MethodGet, "/api/v1/tenant", nil).Data)
	if got.ID != tenantAcme || got.Code != "acme" {
		t.Fatalf("current tenant = %+v", got)
	}
	got = decode[tenantDTO](t, a.mustCall(http.StatusOK, "alice@acme", http.MethodPatch, "/api/v1/tenant",
		map[string]any{"name": "  Acme EMEA  "}).Data)
	if got.Name != "Acme EMEA" {
		t.Fatalf("renamed tenant = %+v", got)
	}
	a.mustCall(http.StatusUnprocessableEntity, "alice@acme", http.MethodPatch, "/api/v1/tenant", map[string]any{"name": "   "})
	if name := a.scalar(`SELECT name FROM tenants WHERE id = $1`, tenantGlobex); name != "Globex Inc." {
		t.Fatalf("renaming acme changed globex: %v", name)
	}
}

func TestPlatformTenantLifecycle(t *testing.T) {
	a := newAPI(t, seededDB(t))
	created := decode[tenantDTO](t, a.mustCall(http.StatusCreated, "ops", http.MethodPost, "/api/v1/platform/tenants",
		newTenantBody("initech", "Initech")).Data)
	if created.Status != "active" {
		t.Fatalf("created tenant = %+v", created)
	}
	a.mustCall(http.StatusUnprocessableEntity, "ops", http.MethodPost, "/api/v1/platform/tenants",
		newTenantBody("Bad Code", "Bad"))

	base := "/api/v1/platform/tenants/" + tenantAcme
	renamed := decode[tenantDTO](t, a.mustCall(http.StatusOK, "ops", http.MethodPatch, base, map[string]any{"name": "Acme Holdings"}).Data)
	if renamed.Name != "Acme Holdings" || renamed.Code != "acme" {
		t.Fatalf("renamed = %+v", renamed)
	}

	aliceSession := a.createSession(tenantAcme, userAlice, memberAliceAcme)
	globexSession := a.createSession(tenantGlobex, userAlice, memberAliceGlobex)

	suspended := decode[tenantDTO](t, a.mustCall(http.StatusOK, "ops", http.MethodPost, base+"/suspend", nil).Data)
	if suspended.Status != "suspended" {
		t.Fatalf("suspended = %+v", suspended)
	}
	if r := a.revokedReason(aliceSession); r != "tenant_suspended" {
		t.Fatalf("acme session revoked_reason = %q, want tenant_suspended", r)
	}
	if r := a.revokedReason(globexSession); r != "" {
		t.Fatalf("globex session revoked (%q) by suspending acme", r)
	}
	a.mustCall(http.StatusConflict, "ops", http.MethodPost, base+"/suspend", nil)

	list := a.mustCall(http.StatusOK, "ops", http.MethodGet, "/api/v1/platform/tenants?status=suspended", nil)
	if ts := decode[[]tenantDTO](t, list.Data); len(ts) != 1 || ts[0].ID != tenantAcme {
		t.Fatalf("suspended tenants = %+v", ts)
	}
	all := decode[[]tenantDTO](t, a.mustCall(http.StatusOK, "ops", http.MethodGet, "/api/v1/platform/tenants", nil).Data)
	if len(all) != 3 {
		t.Fatalf("tenants = %d, want 3", len(all))
	}

	reactivated := decode[tenantDTO](t, a.mustCall(http.StatusOK, "ops", http.MethodPost, base+"/reactivate", nil).Data)
	if reactivated.Status != "active" {
		t.Fatalf("reactivated = %+v", reactivated)
	}
	a.mustCall(http.StatusConflict, "ops", http.MethodPost, base+"/reactivate", nil)

	for _, id := range []string{"10000000-0000-7000-8000-0000000000ff", "acme"} {
		a.mustCall(http.StatusNotFound, "ops", http.MethodGet, "/api/v1/platform/tenants/"+id, nil)
		a.mustCall(http.StatusNotFound, "ops", http.MethodPost, "/api/v1/platform/tenants/"+id+"/suspend", nil)
	}
}

func TestPlatformAdminGrants(t *testing.T) {
	db := seededDB(t)
	ctx := context.Background()

	granted, err := platformadmin.Grant(ctx, db, " Alice@Example.com ", "on-call")
	if err != nil || !granted {
		t.Fatalf("Grant() = %v, %v", granted, err)
	}
	if granted, err := platformadmin.Grant(ctx, db, "alice@example.com", "again"); err != nil || granted {
		t.Fatalf("second Grant() = %v, %v, want unchanged", granted, err)
	}
	var note string
	if err := db.QueryRowContext(ctx, `SELECT note FROM platform_admins WHERE user_id = $1`, userAlice).Scan(&note); err != nil || note != "on-call" {
		t.Fatalf("note = %q, %v; the original grant must be kept", note, err)
	}
	if _, err := platformadmin.Grant(ctx, db, "nobody@example.com", ""); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("Grant(unknown) = %v, want not found", err)
	}
	if _, err := platformadmin.Grant(ctx, db, "bob@example.com", strings.Repeat("n", 501)); err != platformadmin.ErrNoteTooLong {
		t.Fatalf("Grant(long note) = %v", err)
	}

	if revoked, err := platformadmin.Revoke(ctx, db, "alice@example.com"); err != nil || !revoked {
		t.Fatalf("Revoke() = %v, %v", revoked, err)
	}
	if revoked, err := platformadmin.Revoke(ctx, db, "alice@example.com"); err != nil || revoked {
		t.Fatalf("second Revoke() = %v, %v", revoked, err)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM platform_admins`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("platform_admins = %d, %v, want only the seeded ops", n, err)
	}
}
