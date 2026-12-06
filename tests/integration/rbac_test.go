//go:build integration

package integration

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/audit"
	"github.com/sakibcoolz/USI/internal/auth"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/platform/migrate"
	"github.com/sakibcoolz/USI/internal/principal"
	"github.com/sakibcoolz/USI/internal/rbac"
	"github.com/sakibcoolz/USI/internal/user"
	"github.com/sakibcoolz/USI/migrations"
)

// Phase 5 (ADR 0005): roles, grants, assignments and per-request
// permission resolution, exercised with real access tokens.

const (
	roleAcmeSystem   = "40000000-0000-7000-8000-000000000005"
	roleGlobexSystem = "40000000-0000-7000-8000-000000000006"
)

type roleDTO struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	IsSystem bool   `json:"is_system"`
}

type effectiveDTO struct {
	MemberID    string   `json:"member_id"`
	Permissions []string `json:"permissions"`
}

func (a *authAPI) must(status int, method, path, bearer string, body any) authResponse {
	a.t.Helper()
	res := a.do(method, path, bearer, body)
	if res.Status != status {
		a.t.Fatalf("%s %s = %d %s, want %d", method, path, res.Status, res.Error.Code, status)
	}
	return res
}

func (a *authAPI) effective(bearer, memberID string) []string {
	a.t.Helper()
	res := a.must(http.StatusOK, http.MethodGet, "/api/v1/users/"+memberID+"/permissions", bearer, nil)
	return decode[effectiveDTO](a.t, res.Data).Permissions
}

func (a *authAPI) createRole(bearer, name string, keys ...string) string {
	a.t.Helper()
	role := decode[roleDTO](a.t, a.must(http.StatusCreated, http.MethodPost, "/api/v1/roles", bearer, map[string]any{"name": name}).Data)
	for _, k := range keys {
		a.must(http.StatusCreated, http.MethodPost, "/api/v1/roles/"+role.ID+"/permissions", bearer, map[string]any{"permission": k})
	}
	return role.ID
}

func (a *authAPI) authzVersion(tenantID string) int64 {
	a.t.Helper()
	var v int64
	if err := a.db.QueryRowContext(context.Background(), `SELECT authz_version FROM tenants WHERE id = $1`, tenantID).Scan(&v); err != nil {
		a.t.Fatal(err)
	}
	return v
}

func (a *authAPI) catalogKeys() []string {
	a.t.Helper()
	rows, err := a.db.QueryContext(context.Background(), `SELECT key FROM permissions ORDER BY key`)
	if err != nil {
		a.t.Fatal(err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			a.t.Fatal(err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		a.t.Fatal(err)
	}
	return keys
}

// TestEffectivePermissionsAcrossTenants is the Phase 5 acceptance scenario:
// alice holds two roles in globex and two in acme. Her effective
// permissions in each tenant are exactly the union of that tenant's
// roles, and revoking one role changes only that tenant, immediately,
// keeping a permission the remaining role still grants.
func TestEffectivePermissionsAcrossTenants(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	carol := a.login("globex", "carol@example.com").AccessToken
	aliceAcme := a.login("acme", "alice@example.com").AccessToken

	// globex: auditor grants audit:list and audit:read. reader overlaps on
	// audit:read and adds user:read.
	reader := a.createRole(carol, "reader", "audit:read", "user:read")
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/users/"+memberAliceGlobex+"/roles", carol, map[string]any{"role_id": reader})

	globexBefore := []string{"audit:list", "audit:read", "user:read"}
	if got := a.effective(carol, memberAliceGlobex); !slices.Equal(got, globexBefore) {
		t.Fatalf("alice@globex = %v, want %v", got, globexBefore)
	}
	all := a.catalogKeys()
	if got := a.effective(aliceAcme, memberAliceAcme); !slices.Equal(got, all) {
		t.Fatalf("alice@acme = %v, want the whole catalog %v", got, all)
	}

	// alice's own globex token resolves the same set on each request.
	aliceGlobex := a.login("globex", "alice@example.com").AccessToken
	a.must(http.StatusOK, http.MethodGet, "/api/v1/users/"+memberCarolGlobex, aliceGlobex, nil)
	a.expect(a.do(http.MethodGet, "/api/v1/users", aliceGlobex, nil), http.StatusForbidden, "permission_denied")

	acmeVersion, globexVersion := a.authzVersion(tenantAcme), a.authzVersion(tenantGlobex)
	a.must(http.StatusNoContent, http.MethodDelete, "/api/v1/users/"+memberAliceGlobex+"/roles/"+reader, carol, nil)

	globexAfter := []string{"audit:list", "audit:read"}
	if got := a.effective(carol, memberAliceGlobex); !slices.Equal(got, globexAfter) {
		t.Fatalf("alice@globex after revocation = %v, want %v", got, globexAfter)
	}
	if got := a.effective(aliceAcme, memberAliceAcme); !slices.Equal(got, all) {
		t.Fatalf("alice@acme changed after a globex revocation: %v", got)
	}
	// The already-issued token loses user:read on its next request.
	a.expect(a.do(http.MethodGet, "/api/v1/users/"+memberCarolGlobex, aliceGlobex, nil), http.StatusForbidden, "permission_denied")

	if v := a.authzVersion(tenantGlobex); v != globexVersion+1 {
		t.Fatalf("globex authz_version = %d, want %d", v, globexVersion+1)
	}
	if v := a.authzVersion(tenantAcme); v != acmeVersion {
		t.Fatalf("acme authz_version changed to %d", v)
	}
}

func TestRoleEscalationIsRefused(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	alice := a.login("acme", "alice@example.com").AccessToken

	// bob becomes a delegated role manager without member permissions.
	manager := a.createRole(alice, "role manager",
		"role:read", "role:list", "role:create", "role_permission:grant", "role_permission:revoke",
		"user_role:assign", "user_role:revoke")
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/users/"+memberBobAcme+"/roles", alice, map[string]any{"role_id": manager})
	bob := a.login("acme", "bob@example.com").AccessToken
	version := a.authzVersion(tenantAcme)

	custom := a.createRole(bob, "helpers")
	cases := []struct {
		name, method, path string
		body               any
	}{
		{"grant an unheld permission", http.MethodPost, "/api/v1/roles/" + custom + "/permissions", map[string]any{"permission": "user:delete"}},
		{"revoke an unheld permission", http.MethodDelete, "/api/v1/roles/" + roleAcmeAdmin + "/permissions/tenant:update", nil},
		{"assign the system role to self", http.MethodPost, "/api/v1/users/" + memberBobAcme + "/roles", map[string]any{"role_id": roleAcmeSystem}},
		{"assign a role granting more", http.MethodPost, "/api/v1/users/" + memberBobAcme + "/roles", map[string]any{"role_id": roleAcmeAdmin}},
		{"unassign a role granting more", http.MethodDelete, "/api/v1/users/" + memberAliceAcme + "/roles/" + roleAcmeAdmin, nil},
	}
	for _, c := range cases {
		res := a.do(c.method, c.path, bob, c.body)
		if res.Status != http.StatusForbidden || res.Error.Code != "permission_denied" {
			t.Errorf("%s = %d %s, want 403 permission_denied", c.name, res.Status, res.Error.Code)
		}
	}
	if v := a.authzVersion(tenantAcme); v != version {
		t.Fatalf("refused changes bumped authz_version to %d", v)
	}
	if got := a.effective(alice, memberBobAcme); slices.Contains(got, "user:delete") || slices.Contains(got, "tenant:update") {
		t.Fatalf("bob escalated to %v", got)
	}

	// Within his own permissions bob may delegate.
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/roles/"+custom+"/permissions", bob, map[string]any{"permission": "role:read"})
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/users/"+memberAliceAcme+"/roles", bob, map[string]any{"role_id": custom})
}

func TestRoleDuplicatesAndValidation(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	alice := a.login("acme", "alice@example.com").AccessToken

	role := a.createRole(alice, "reviewer", "user:read")
	a.expect(a.do(http.MethodPost, "/api/v1/roles", alice, map[string]any{"name": "reviewer"}), http.StatusConflict, "conflict")
	a.expect(a.do(http.MethodPost, "/api/v1/roles/"+role+"/permissions", alice, map[string]any{"permission": "user:read"}), http.StatusConflict, "conflict")
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/users/"+memberBobAcme+"/roles", alice, map[string]any{"role_id": role})
	a.expect(a.do(http.MethodPost, "/api/v1/users/"+memberBobAcme+"/roles", alice, map[string]any{"role_id": role}), http.StatusConflict, "conflict")

	a.expect(a.do(http.MethodPost, "/api/v1/roles/"+role+"/permissions", alice, map[string]any{"permission": "widget:frobnicate"}), http.StatusUnprocessableEntity, "validation_failed")
	a.expect(a.do(http.MethodDelete, "/api/v1/roles/"+role+"/permissions/widget:frobnicate", alice, nil), http.StatusNotFound, "resource_not_found")
	a.expect(a.do(http.MethodDelete, "/api/v1/roles/"+role+"/permissions/user:list", alice, nil), http.StatusNotFound, "resource_not_found")
	a.expect(a.do(http.MethodPost, "/api/v1/roles", alice, map[string]any{"name": " "}), http.StatusUnprocessableEntity, "validation_failed")
	a.expect(a.do(http.MethodPatch, "/api/v1/roles/"+role, alice, map[string]any{}), http.StatusUnprocessableEntity, "validation_failed")

	// Deleting a role removes it from every holder at once.
	a.must(http.StatusNoContent, http.MethodDelete, "/api/v1/roles/"+role, alice, nil)
	a.expect(a.do(http.MethodGet, "/api/v1/roles/"+role, alice, nil), http.StatusNotFound, "resource_not_found")
	if got := a.effective(alice, memberBobAcme); slices.Contains(got, "user:read") {
		t.Fatalf("bob kept a deleted role's permission: %v", got)
	}
	// The name is free again.
	a.createRole(alice, "reviewer")
}

func TestSystemRoleIsImmutable(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	alice := a.login("acme", "alice@example.com").AccessToken
	base := "/api/v1/roles/" + roleAcmeSystem

	role := decode[roleDTO](t, a.must(http.StatusOK, http.MethodGet, base, alice, nil).Data)
	if !role.IsSystem || role.Name != "Administrator" {
		t.Fatalf("system role = %+v", role)
	}
	version := a.authzVersion(tenantAcme)
	a.expect(a.do(http.MethodPatch, base, alice, map[string]any{"name": "Root"}), http.StatusConflict, "conflict")
	a.expect(a.do(http.MethodDelete, base, alice, nil), http.StatusConflict, "conflict")
	a.expect(a.do(http.MethodPost, base+"/permissions", alice, map[string]any{"permission": "user:read"}), http.StatusConflict, "conflict")
	a.expect(a.do(http.MethodDelete, base+"/permissions/user:read", alice, nil), http.StatusConflict, "conflict")
	if v := a.authzVersion(tenantAcme); v != version {
		t.Fatalf("authz_version changed to %d", v)
	}
	res := a.must(http.StatusOK, http.MethodGet, base+"/permissions", alice, nil)
	if n := len(decode[[]map[string]any](t, res.Data)); n != len(a.catalogKeys()) {
		t.Fatalf("system role grants %d permissions, want the whole catalog", n)
	}
}

func TestLastAdministratorCannotBeRemoved(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	alice := a.login("acme", "alice@example.com").AccessToken
	self := "/api/v1/users/" + memberAliceAcme

	a.expect(a.do(http.MethodDelete, self+"/roles/"+roleAcmeSystem, alice, nil), http.StatusConflict, "conflict")
	a.expect(a.do(http.MethodPatch, self, alice, map[string]any{"status": "inactive"}), http.StatusConflict, "conflict")
	a.expect(a.do(http.MethodDelete, self, alice, nil), http.StatusConflict, "conflict")
	// bob does not hold the system role: removing it is a missing assignment.
	a.expect(a.do(http.MethodDelete, "/api/v1/users/"+memberBobAcme+"/roles/"+roleAcmeSystem, alice, nil), http.StatusNotFound, "resource_not_found")
	a.must(http.StatusOK, http.MethodGet, "/api/v1/tenant", alice, nil)

	// An inactive second holder does not count.
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/users/"+memberBobAcme+"/roles", alice, map[string]any{"role_id": roleAcmeSystem})
	a.must(http.StatusOK, http.MethodPatch, "/api/v1/users/"+memberBobAcme, alice, map[string]any{"status": "inactive"})
	a.expect(a.do(http.MethodDelete, self+"/roles/"+roleAcmeSystem, alice, nil), http.StatusConflict, "conflict")

	// With an active second administrator, alice can step down.
	a.must(http.StatusOK, http.MethodPatch, "/api/v1/users/"+memberBobAcme, alice, map[string]any{"status": "active"})
	a.must(http.StatusNoContent, http.MethodDelete, self+"/roles/"+roleAcmeSystem, alice, nil)
	bob := a.login("acme", "bob@example.com").AccessToken
	a.expect(a.do(http.MethodDelete, "/api/v1/users/"+memberBobAcme, bob, nil), http.StatusConflict, "conflict")
}

// TestConcurrentLastAdministratorRemovals races two administrators who
// each remove the other. The services are called directly with
// full-permission principals so that both requests reach the last-admin
// guard; the system-role lock serializes them, so exactly one succeeds and
// the tenant keeps an administrator.
func TestConcurrentLastAdministratorRemovals(t *testing.T) {
	kinds := []string{"unassign/unassign", "unassign/remove", "deactivate/deactivate", "remove/remove"}
	for round := 0; round < 3*len(kinds); round++ {
		kind := kinds[round%len(kinds)]
		db := seededDB(t)
		ctx := context.Background()
		pool := database.SQLPool{DB: db}
		roles, err := rbac.NewService(pool, rbac.Repository{}, audit.Repository{})
		if err != nil {
			t.Fatal(err)
		}
		hasher, err := auth.NewBcryptHasher(4)
		if err != nil {
			t.Fatal(err)
		}
		users, err := user.NewService(pool, user.Repository{}, hasher, audit.Repository{})
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		rows, err := db.QueryContext(ctx, `SELECT key FROM permissions`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				t.Fatal(err)
			}
			keys = append(keys, k)
		}
		rows.Close()
		alice := principal.ForTenant(userAlice, tenantAcme, memberAliceAcme, keys...)
		bob := principal.ForTenant(userBob, tenantAcme, memberBobAcme, keys...)
		if _, err := roles.Assign(ctx, alice, memberBobAcme, roleAcmeSystem); err != nil {
			t.Fatal(err)
		}

		act := func(verb string, p principal.Principal, target string) error {
			switch verb {
			case "unassign":
				return roles.Unassign(ctx, p, target, roleAcmeSystem)
			case "remove":
				return users.Remove(ctx, p, target)
			default:
				_, err := users.UpdateStatus(ctx, p, target, user.StatusInactive)
				return err
			}
		}
		verbs := strings.Split(kind, "/")
		errs := make([]error, 2)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i, c := range []struct {
			p      principal.Principal
			target string
		}{{alice, memberBobAcme}, {bob, memberAliceAcme}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs[i] = act(verbs[i], c.p, c.target)
			}()
		}
		close(start)
		wg.Wait()

		var ok, conflicts int
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, apperr.ErrConflict):
				conflicts++
			default:
				t.Fatalf("%s: unexpected error %v", kind, err)
			}
		}
		if ok != 1 || conflicts != 1 {
			t.Fatalf("%s: errors = %v, want one success and one conflict", kind, errs)
		}
		var holders int
		if err := db.QueryRowContext(ctx, `
			SELECT count(*) FROM user_roles ur
			JOIN tenant_users tu ON tu.tenant_id = ur.tenant_id AND tu.id = ur.tenant_user_id
			WHERE ur.tenant_id = $1 AND ur.role_id = $2 AND tu.status = 'active' AND tu.deleted_at IS NULL`,
			tenantAcme, roleAcmeSystem).Scan(&holders); err != nil {
			t.Fatal(err)
		}
		if holders != 1 {
			t.Fatalf("%s: %d active administrators remain, want 1", kind, holders)
		}
	}
}

// TestLastAdminGuardSerializes checks the lock deterministically: while
// one transaction holds the guard and removes an administrator, a second
// guard in the same tenant waits, then sees the committed removal.
func TestLastAdminGuardSerializes(t *testing.T) {
	db := seededDB(t)
	ctx := context.Background()
	store := rbac.Repository{}
	if _, err := db.ExecContext(ctx, `INSERT INTO user_roles (tenant_id, tenant_user_id, role_id) VALUES ($1, $2, $3)`,
		tenantAcme, memberBobAcme, roleAcmeSystem); err != nil {
		t.Fatal(err)
	}

	tx1, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx1.Rollback() }()
	if err := rbac.GuardLastAdmin(ctx, tx1, store, tenantAcme, memberAliceAcme); err != nil {
		t.Fatalf("first guard = %v, want nil with two administrators", err)
	}
	if err := store.Unassign(ctx, tx1, tenantAcme, memberAliceAcme, roleAcmeSystem); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		tx2, err := db.BeginTx(ctx, nil)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = tx2.Rollback() }()
		done <- rbac.GuardLastAdmin(ctx, tx2, store, tenantAcme, memberBobAcme)
	}()
	select {
	case err := <-done:
		t.Fatalf("second guard returned %v while the first transaction held the lock", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx1.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("second guard = %v, want ErrConflict after the first removal committed", err)
	}
}

func TestRolesCrossTenantIsolation(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	alice := a.login("acme", "alice@example.com").AccessToken
	acmeVersion, globexVersion := a.authzVersion(tenantAcme), a.authzVersion(tenantGlobex)

	for _, c := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "/api/v1/roles/" + roleGlobexAuditor, nil},
		{http.MethodPatch, "/api/v1/roles/" + roleGlobexAuditor, map[string]any{"name": "x"}},
		{http.MethodDelete, "/api/v1/roles/" + roleGlobexAuditor, nil},
		{http.MethodGet, "/api/v1/roles/" + roleGlobexAuditor + "/permissions", nil},
		{http.MethodPost, "/api/v1/roles/" + roleGlobexAuditor + "/permissions", map[string]any{"permission": "user:read"}},
		{http.MethodDelete, "/api/v1/roles/" + roleGlobexAuditor + "/permissions/audit:read", nil},
		{http.MethodGet, "/api/v1/users/" + memberCarolGlobex + "/roles", nil},
		{http.MethodGet, "/api/v1/users/" + memberCarolGlobex + "/permissions", nil},
		{http.MethodPost, "/api/v1/users/" + memberCarolGlobex + "/roles", map[string]any{"role_id": roleAcmeViewer}},
		{http.MethodPost, "/api/v1/users/" + memberBobAcme + "/roles", map[string]any{"role_id": roleGlobexAuditor}},
		{http.MethodDelete, "/api/v1/users/" + memberCarolGlobex + "/roles/" + roleGlobexSystem, nil},
		{http.MethodDelete, "/api/v1/users/" + memberAliceGlobex + "/roles/" + roleGlobexAuditor, nil},
	} {
		res := a.do(c.method, c.path, alice, c.body)
		if res.Status != http.StatusNotFound || res.Error.Code != "resource_not_found" {
			t.Errorf("%s %s = %d %s, want 404 resource_not_found", c.method, c.path, res.Status, res.Error.Code)
		}
	}
	if a.authzVersion(tenantAcme) != acmeVersion || a.authzVersion(tenantGlobex) != globexVersion {
		t.Fatal("cross-tenant requests bumped authz_version")
	}
	var n int
	if err := a.db.QueryRowContext(context.Background(), `
		SELECT count(*) FROM user_roles WHERE tenant_id = $1 AND tenant_user_id = $2 AND role_id = $3`,
		tenantGlobex, memberAliceGlobex, roleGlobexAuditor).Scan(&n); err != nil || n != 1 {
		t.Fatalf("globex assignment = %d, %v; want untouched", n, err)
	}
	// Role listings show only the caller's tenant.
	res := a.must(http.StatusOK, http.MethodGet, "/api/v1/roles?page_size=100", alice, nil)
	for _, r := range decode[[]roleDTO](t, res.Data) {
		if r.ID == roleGlobexAuditor || r.ID == roleGlobexSystem {
			t.Fatalf("acme role list includes globex role %s", r.ID)
		}
	}
}

func TestTenantBootstrapCreatesAnAdministrator(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	ops := a.platformLogin("ops@example.com").AccessToken

	body := map[string]any{"code": "initech", "name": "Initech",
		"admin": map[string]any{"email": "Root@Initech.Example", "password": devPassword}}
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/platform/tenants", ops, body)

	root := a.login("initech", "root@initech.example")
	if got := a.effective(root.AccessToken, root.MembershipID); !slices.Equal(got, a.catalogKeys()) {
		t.Fatalf("bootstrap administrator permissions = %v", got)
	}
	roles := decode[[]roleDTO](t, a.must(http.StatusOK, http.MethodGet, "/api/v1/users/"+root.MembershipID+"/roles", root.AccessToken, nil).Data)
	if len(roles) != 1 || !roles[0].IsSystem {
		t.Fatalf("bootstrap administrator roles = %+v", roles)
	}

	// An existing identity becomes administrator without a password change.
	body = map[string]any{"code": "hooli", "name": "Hooli",
		"admin": map[string]any{"email": "bob@example.com", "password": "a-different-password"}}
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/platform/tenants", ops, body)
	a.login("hooli", "bob@example.com")
	a.login("acme", "bob@example.com")

	// Validation failures name the admin fields.
	res := a.do(http.MethodPost, "/api/v1/platform/tenants", ops, map[string]any{"code": "umbrella", "name": "Umbrella"})
	a.expect(res, http.StatusUnprocessableEntity, "validation_failed")
}

func TestTenantBootstrapIsAtomic(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	ops := a.platformLogin("ops@example.com").AccessToken
	// Make the last bootstrap step, the role assignment, fail.
	a.exec(`ALTER TABLE user_roles ADD CONSTRAINT test_refuse CHECK (false) NOT VALID`)

	body := map[string]any{"code": "initech", "name": "Initech",
		"admin": map[string]any{"email": "root@initech.example", "password": devPassword}}
	if res := a.do(http.MethodPost, "/api/v1/platform/tenants", ops, body); res.Status != http.StatusInternalServerError {
		t.Fatalf("bootstrap with failing assignment = %d %s, want 500", res.Status, res.Error.Code)
	}
	for query, want := range map[string]int{
		`SELECT count(*) FROM tenants WHERE code = 'initech'`:                                       0,
		`SELECT count(*) FROM users WHERE email = 'root@initech.example'`:                           0,
		`SELECT count(*) FROM roles r LEFT JOIN tenants t ON t.id = r.tenant_id WHERE t.id IS NULL`: 0,
		`SELECT count(*) FROM roles WHERE is_system`:                                                2,
	} {
		var n int
		if err := a.db.QueryRowContext(context.Background(), query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Errorf("%s = %d, want %d", query, n, want)
		}
	}
}

// TestSystemRolesHoldEveryPermission guards the migration rule that every
// new catalog key is granted to every system role.
func TestSystemRolesHoldEveryPermission(t *testing.T) {
	db := seededDB(t)
	var tenants, systemRoles, missingGrants int
	if err := db.QueryRowContext(context.Background(), `
		SELECT
			(SELECT count(*) FROM tenants),
			(SELECT count(*) FROM roles WHERE is_system AND deleted_at IS NULL),
			(SELECT count(*) FROM roles r CROSS JOIN permissions p
			 WHERE r.is_system AND NOT EXISTS (
				SELECT 1 FROM role_permissions rp
				WHERE rp.tenant_id = r.tenant_id AND rp.role_id = r.id AND rp.permission_id = p.id))`,
	).Scan(&tenants, &systemRoles, &missingGrants); err != nil {
		t.Fatal(err)
	}
	if systemRoles != tenants || missingGrants != 0 {
		t.Fatalf("%d tenants, %d system roles, %d missing system grants; want one complete system role per tenant",
			tenants, systemRoles, missingGrants)
	}
}

// TestMigrationBackfillsSystemRoles applies 0007 to a database that already
// has tenants, as an upgrade would.
func TestMigrationBackfillsSystemRoles(t *testing.T) {
	ctx := context.Background()
	db := freshDB(t)

	// Stop at 0006.
	before := fstest.MapFS{}
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sql") && e.Name() < "0007" {
			raw, err := fs.ReadFile(migrations.FS, e.Name())
			if err != nil {
				t.Fatal(err)
			}
			before[e.Name()] = &fstest.MapFile{Data: raw}
		}
	}
	old, err := migrate.New(db, before)
	if err != nil {
		t.Fatal(err)
	}
	if applied, err := old.Up(ctx); err != nil || !slices.Equal(applied, []int{1, 2, 3, 4, 5, 6}) {
		t.Fatalf("Up(to 0006) = %v, %v", applied, err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO tenants (id, code, name) VALUES ($1, 'acme', 'Acme'), ($2, 'globex', 'Globex')`,
		tenantAcme, tenantGlobex); err != nil {
		t.Fatal(err)
	}

	if applied, err := newRunner(t, db).Up(ctx); err != nil || !slices.Equal(applied, []int{7, 8}) {
		t.Fatalf("Up(0007, 0008) = %v, %v", applied, err)
	}
	var roles, missing int
	if err := db.QueryRowContext(ctx, `
		SELECT
			(SELECT count(*) FROM roles WHERE is_system AND name = 'Administrator'),
			(SELECT count(*) FROM roles r CROSS JOIN permissions p
			 WHERE r.is_system AND NOT EXISTS (
				SELECT 1 FROM role_permissions rp
				WHERE rp.tenant_id = r.tenant_id AND rp.role_id = r.id AND rp.permission_id = p.id))`,
	).Scan(&roles, &missing); err != nil {
		t.Fatal(err)
	}
	if roles != 2 || missing != 0 {
		t.Fatalf("after backfill: %d system roles, %d missing grants; want 2 and 0", roles, missing)
	}

	// A second system role in one tenant is refused.
	if _, err := db.ExecContext(ctx, `INSERT INTO roles (tenant_id, name, is_system) VALUES ($1, 'Second', true)`, tenantAcme); err == nil {
		t.Fatal("second system role accepted")
	}
	// A system role cannot be soft-deleted.
	if _, err := db.ExecContext(ctx, `UPDATE roles SET deleted_at = now() WHERE is_system AND tenant_id = $1`, tenantAcme); err == nil {
		t.Fatal("system role soft-deleted")
	}
}
