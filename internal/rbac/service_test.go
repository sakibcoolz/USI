package rbac

import (
	"context"
	"errors"
	"sort"
	"testing"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/audit/audittest"
	"github.com/sakibcoolz/USI/internal/pagination"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/principal"
)

const (
	tenantA = "10000000-0000-7000-8000-00000000000a"
	tenantB = "10000000-0000-7000-8000-00000000000b"

	systemRole = "40000000-0000-7000-8000-000000000001"
	viewerRole = "40000000-0000-7000-8000-000000000002" // user:list, user:read
	otherRole  = "40000000-0000-7000-8000-000000000003" // tenant B
	missing    = "40000000-0000-7000-8000-0000000000ff"

	alice = "20000000-0000-7000-8000-000000000001" // A, system role
	bob   = "20000000-0000-7000-8000-000000000002" // A, viewer role
	carol = "20000000-0000-7000-8000-000000000003" // B
)

type fakePool struct {
	database.Executor
	txs int
}

func (p *fakePool) InTx(_ context.Context, fn func(database.Executor) error) error {
	p.txs++
	return fn(nil)
}

// fakeStore keeps roles, grants and assignments per tenant. Every lookup
// is keyed by tenant, so a cross-tenant ID behaves as missing.
type fakeStore struct {
	roles    map[string]Role            // tenant|id
	grants   map[string]map[string]bool // tenant|role -> keys
	members  map[string]bool            // tenant|member -> active
	assigned map[string]map[string]bool // tenant|member -> role IDs
	catalog  []Permission
	bumps    int
	tenants  []string // tenant argument of every tenant-scoped call
}

func k(tenant, id string) string { return tenant + "|" + id }

func newFakeStore() *fakeStore {
	f := &fakeStore{
		roles:    map[string]Role{},
		grants:   map[string]map[string]bool{},
		members:  map[string]bool{k(tenantA, alice): true, k(tenantA, bob): true, k(tenantB, carol): true},
		assigned: map[string]map[string]bool{},
	}
	for _, key := range []string{"role:read", "user:list", "user:read", "user:create", "user_role:assign", "user_role:revoke"} {
		f.catalog = append(f.catalog, Permission{ID: "p-" + key, Key: key})
	}
	f.roles[k(tenantA, systemRole)] = Role{ID: systemRole, Name: SystemRoleName, IsSystem: true}
	f.roles[k(tenantA, viewerRole)] = Role{ID: viewerRole, Name: "Viewer"}
	f.roles[k(tenantB, otherRole)] = Role{ID: otherRole, Name: "Other"}
	all := map[string]bool{}
	for _, p := range f.catalog {
		all[p.Key] = true
	}
	f.grants[k(tenantA, systemRole)] = all
	f.grants[k(tenantA, viewerRole)] = map[string]bool{"user:list": true, "user:read": true}
	f.grants[k(tenantB, otherRole)] = map[string]bool{}
	f.assigned[k(tenantA, alice)] = map[string]bool{systemRole: true}
	f.assigned[k(tenantA, bob)] = map[string]bool{viewerRole: true}
	return f
}

func (f *fakeStore) scope(tenantID string) { f.tenants = append(f.tenants, tenantID) }

func (f *fakeStore) CreateRole(_ context.Context, _ database.Executor, tenantID string, in CreateRoleInput) (Role, error) {
	f.scope(tenantID)
	r := Role{ID: missing, Name: in.Name, Description: in.Description}
	f.roles[k(tenantID, r.ID)] = r
	f.grants[k(tenantID, r.ID)] = map[string]bool{}
	return r, nil
}

func (f *fakeStore) GetRole(_ context.Context, _ database.Executor, tenantID, id string) (Role, error) {
	f.scope(tenantID)
	r, ok := f.roles[k(tenantID, id)]
	if !ok {
		return Role{}, apperr.ErrNotFound
	}
	return r, nil
}

func (f *fakeStore) ListRoles(_ context.Context, _ database.Executor, tenantID string, _ pagination.Params) ([]Role, error) {
	f.scope(tenantID)
	return nil, nil
}

func (f *fakeStore) UpdateRole(_ context.Context, _ database.Executor, tenantID, id string, _ UpdateRoleInput) (Role, error) {
	f.scope(tenantID)
	r, ok := f.roles[k(tenantID, id)]
	switch {
	case !ok:
		return Role{}, apperr.ErrNotFound
	case r.IsSystem:
		return Role{}, apperr.ErrConflict
	}
	return r, nil
}

func (f *fakeStore) DeleteRole(_ context.Context, _ database.Executor, tenantID, id string) error {
	f.scope(tenantID)
	delete(f.roles, k(tenantID, id))
	return nil
}

func (f *fakeStore) Catalog(context.Context, database.Executor) ([]Permission, error) {
	return f.catalog, nil
}

func (f *fakeStore) FindPermission(_ context.Context, _ database.Executor, key string) (Permission, error) {
	for _, p := range f.catalog {
		if p.Key == key {
			return p, nil
		}
	}
	return Permission{}, apperr.ErrNotFound
}

func (f *fakeStore) RoleGrants(_ context.Context, _ database.Executor, tenantID, roleID string) ([]Permission, error) {
	f.scope(tenantID)
	var out []Permission
	for _, p := range f.catalog {
		if f.grants[k(tenantID, roleID)][p.Key] {
			out = append(out, p)
		}
	}
	return out, nil
}

func keyOf(permissionID string) string { return permissionID[len("p-"):] }

func (f *fakeStore) Grant(_ context.Context, _ database.Executor, tenantID, roleID, permissionID string) error {
	f.scope(tenantID)
	g := f.grants[k(tenantID, roleID)]
	if g[keyOf(permissionID)] {
		return apperr.ErrConflict
	}
	g[keyOf(permissionID)] = true
	return nil
}

func (f *fakeStore) Revoke(_ context.Context, _ database.Executor, tenantID, roleID, permissionID string) error {
	f.scope(tenantID)
	g := f.grants[k(tenantID, roleID)]
	if !g[keyOf(permissionID)] {
		return apperr.ErrNotFound
	}
	delete(g, keyOf(permissionID))
	return nil
}

func (f *fakeStore) LiveMember(_ context.Context, _ database.Executor, tenantID, membershipID string) error {
	f.scope(tenantID)
	if _, ok := f.members[k(tenantID, membershipID)]; !ok {
		return apperr.ErrNotFound
	}
	return nil
}

func (f *fakeStore) MemberRoles(_ context.Context, _ database.Executor, tenantID, membershipID string) ([]Role, error) {
	f.scope(tenantID)
	var out []Role
	for id := range f.assigned[k(tenantID, membershipID)] {
		out = append(out, f.roles[k(tenantID, id)])
	}
	return out, nil
}

func (f *fakeStore) Assign(_ context.Context, _ database.Executor, tenantID, membershipID, roleID string) error {
	f.scope(tenantID)
	a := f.assigned[k(tenantID, membershipID)]
	if a == nil {
		a = map[string]bool{}
		f.assigned[k(tenantID, membershipID)] = a
	}
	if a[roleID] {
		return apperr.ErrConflict
	}
	a[roleID] = true
	return nil
}

func (f *fakeStore) Unassign(_ context.Context, _ database.Executor, tenantID, membershipID, roleID string) error {
	f.scope(tenantID)
	a := f.assigned[k(tenantID, membershipID)]
	if !a[roleID] {
		return apperr.ErrNotFound
	}
	delete(a, roleID)
	return nil
}

func (f *fakeStore) EffectivePermissions(_ context.Context, _ database.Executor, tenantID, membershipID string) ([]string, error) {
	f.scope(tenantID)
	set := map[string]bool{}
	for id := range f.assigned[k(tenantID, membershipID)] {
		for key := range f.grants[k(tenantID, id)] {
			set[key] = true
		}
	}
	out := []string{}
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out, nil
}

func (f *fakeStore) LockSystemRole(_ context.Context, _ database.Executor, tenantID string) (string, error) {
	f.scope(tenantID)
	for key, r := range f.roles {
		if r.IsSystem && key == k(tenantID, r.ID) {
			return r.ID, nil
		}
	}
	return "", nil
}

func (f *fakeStore) ActiveHolders(_ context.Context, _ database.Executor, tenantID, roleID, except string) (int, error) {
	f.scope(tenantID)
	n := 0
	for key, roles := range f.assigned {
		if roles[roleID] && f.members[key] && key != k(tenantID, except) && key[:len(tenantID)] == tenantID {
			n++
		}
	}
	return n, nil
}

func (f *fakeStore) HoldsRole(_ context.Context, _ database.Executor, tenantID, membershipID, roleID string) (bool, error) {
	f.scope(tenantID)
	return f.assigned[k(tenantID, membershipID)][roleID], nil
}

func (f *fakeStore) BumpAuthzVersion(_ context.Context, _ database.Executor, tenantID string) error {
	f.scope(tenantID)
	f.bumps++
	return nil
}

func newTestService(t *testing.T) (*Service, *fakeStore) {
	t.Helper()
	store := newFakeStore()
	svc, err := NewService(&fakePool{}, store, &audittest.Recorder{})
	if err != nil {
		t.Fatal(err)
	}
	return svc, store
}

func adminOf(tenantID string, perms ...string) principal.Principal {
	return principal.ForTenant("u-admin", tenantID, alice, perms...)
}

// allPerms holds every route permission and every catalog key in the fake.
var allPerms = []string{
	"role:create", "role:read", "role:list", "role:update", "role:delete",
	"role_permission:read", "role_permission:grant", "role_permission:revoke",
	"user_role:read", "user_role:assign", "user_role:revoke",
	"user:list", "user:read", "user:create",
}

func TestOperationsRequireTheirPermission(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*Service, principal.Principal) error{
		"role:create": func(s *Service, p principal.Principal) error {
			_, err := s.CreateRole(ctx, p, CreateRoleInput{Name: "X"})
			return err
		},
		"role:read": func(s *Service, p principal.Principal) error { _, err := s.GetRole(ctx, p, viewerRole); return err },
		"role:list": func(s *Service, p principal.Principal) error {
			_, _, err := s.ListRoles(ctx, p, pagination.Params{Limit: 20})
			return err
		},
		"role:update": func(s *Service, p principal.Principal) error {
			name := "Y"
			_, err := s.UpdateRole(ctx, p, viewerRole, UpdateRoleInput{Name: &name})
			return err
		},
		"role:delete":          func(s *Service, p principal.Principal) error { return s.DeleteRole(ctx, p, viewerRole) },
		"role_permission:read": func(s *Service, p principal.Principal) error { _, err := s.Catalog(ctx, p); return err },
		"role_permission:grant": func(s *Service, p principal.Principal) error {
			_, err := s.Grant(ctx, p, viewerRole, "user:create")
			return err
		},
		"role_permission:revoke": func(s *Service, p principal.Principal) error { return s.Revoke(ctx, p, viewerRole, "user:list") },
		"user_role:read":         func(s *Service, p principal.Principal) error { _, err := s.MemberRoles(ctx, p, bob); return err },
		"user_role:assign": func(s *Service, p principal.Principal) error {
			_, err := s.Assign(ctx, p, bob, viewerRole)
			return err
		},
		"user_role:revoke": func(s *Service, p principal.Principal) error { return s.Unassign(ctx, p, bob, viewerRole) },
	}
	for perm, call := range calls {
		t.Run(perm, func(t *testing.T) {
			var others []string
			for _, p := range allPerms {
				if p != perm {
					others = append(others, p)
				}
			}
			for _, c := range []struct {
				who  string
				p    principal.Principal
				want error
			}{
				{"anonymous", principal.Principal{}, apperr.ErrUnauthenticated},
				{"platform admin", principal.ForPlatformAdmin("ops"), apperr.ErrPermissionDenied},
				{"member without " + perm, adminOf(tenantA, others...), apperr.ErrPermissionDenied},
			} {
				svc, store := newTestService(t)
				if err := call(svc, c.p); !errors.Is(err, c.want) {
					t.Errorf("%s: error = %v, want %v", c.who, err, c.want)
				}
				if len(store.tenants) != 0 || store.bumps != 0 {
					t.Errorf("%s: denied call reached the store: %v", c.who, store.tenants)
				}
			}
		})
	}
}

func TestMalformedIDsAreNotFoundWithoutStoreCalls(t *testing.T) {
	ctx := context.Background()
	p := adminOf(tenantA, allPerms...)
	for name, call := range map[string]func(*Service) error{
		"get": func(s *Service) error { _, err := s.GetRole(ctx, p, "nope"); return err },
		"update": func(s *Service) error {
			n := "x"
			_, err := s.UpdateRole(ctx, p, "nope", UpdateRoleInput{Name: &n})
			return err
		},
		"delete":     func(s *Service) error { return s.DeleteRole(ctx, p, "nope") },
		"grants":     func(s *Service) error { _, err := s.RoleGrants(ctx, p, "nope"); return err },
		"grant":      func(s *Service) error { _, err := s.Grant(ctx, p, "nope", "user:list"); return err },
		"revoke":     func(s *Service) error { return s.Revoke(ctx, p, "nope", "user:list") },
		"revoke key": func(s *Service) error { return s.Revoke(ctx, p, viewerRole, "Not A Key") },
		"roles":      func(s *Service) error { _, err := s.MemberRoles(ctx, p, "nope"); return err },
		"perms":      func(s *Service) error { _, err := s.MemberPermissions(ctx, p, "nope"); return err },
		"assign":     func(s *Service) error { _, err := s.Assign(ctx, p, "nope", viewerRole); return err },
		"unassign":   func(s *Service) error { return s.Unassign(ctx, p, bob, "nope") },
	} {
		t.Run(name, func(t *testing.T) {
			svc, store := newTestService(t)
			if err := call(svc); !errors.Is(err, apperr.ErrNotFound) {
				t.Fatalf("error = %v, want ErrNotFound", err)
			}
			if len(store.tenants) != 0 {
				t.Fatalf("malformed ID reached the store: %v", store.tenants)
			}
		})
	}
}

func TestCrossTenantIDsAreNotFound(t *testing.T) {
	ctx := context.Background()
	p := adminOf(tenantA, allPerms...)
	svc, store := newTestService(t)
	if _, err := svc.GetRole(ctx, p, otherRole); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("GetRole(other tenant) = %v", err)
	}
	if _, err := svc.Assign(ctx, p, carol, viewerRole); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("Assign(other tenant's member) = %v", err)
	}
	if _, err := svc.Assign(ctx, p, bob, otherRole); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("Assign(other tenant's role) = %v", err)
	}
	if _, err := svc.Grant(ctx, p, otherRole, "user:list"); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("Grant(other tenant's role) = %v", err)
	}
	if err := svc.Unassign(ctx, p, carol, otherRole); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("Unassign(other tenant) = %v", err)
	}
	if store.bumps != 0 {
		t.Fatalf("cross-tenant calls bumped authz_version %d times", store.bumps)
	}
	for _, tid := range store.tenants {
		if tid != tenantA {
			t.Fatalf("store call scoped to %q, want only the principal's tenant", tid)
		}
	}
}

func TestGrantAndRevokeRequireHoldingThePermission(t *testing.T) {
	ctx := context.Background()
	routes := []string{"role_permission:grant", "role_permission:revoke"}

	svc, store := newTestService(t)
	lacking := adminOf(tenantA, append(routes, "user:list")...)
	if _, err := svc.Grant(ctx, lacking, viewerRole, "user:create"); !errors.Is(err, apperr.ErrPermissionDenied) {
		t.Fatalf("Grant(unheld key) = %v, want ErrPermissionDenied", err)
	}
	if store.grants[k(tenantA, viewerRole)]["user:create"] || store.bumps != 0 {
		t.Fatal("refused grant changed state")
	}
	if err := svc.Revoke(ctx, lacking, viewerRole, "user:read"); !errors.Is(err, apperr.ErrPermissionDenied) {
		t.Fatalf("Revoke(unheld key) = %v, want ErrPermissionDenied", err)
	}

	holder := adminOf(tenantA, append(routes, "user:create", "user:read")...)
	got, err := svc.Grant(ctx, holder, viewerRole, "user:create")
	if err != nil || got.Key != "user:create" || !store.grants[k(tenantA, viewerRole)]["user:create"] {
		t.Fatalf("Grant() = %+v, %v", got, err)
	}
	if _, err := svc.Grant(ctx, holder, viewerRole, "user:create"); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("duplicate Grant() = %v, want ErrConflict", err)
	}
	if err := svc.Revoke(ctx, holder, viewerRole, "user:read"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(ctx, holder, viewerRole, "user:read"); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("Revoke(ungranted) = %v, want ErrNotFound", err)
	}
	if store.bumps != 2 {
		t.Fatalf("bumps = %d, want one per successful change", store.bumps)
	}
}

func TestGrantKeyValidation(t *testing.T) {
	ctx := context.Background()
	p := adminOf(tenantA, allPerms...)
	for _, c := range []struct {
		key, reason string
	}{
		{"", "required"},
		{"Not A Key", "invalid_format"},
		{"widget:frobnicate", "invalid_value"}, // well formed, not in the catalog
	} {
		svc, store := newTestService(t)
		_, err := svc.Grant(ctx, p, viewerRole, c.key)
		var verr *apperr.ValidationError
		if !errors.As(err, &verr) || verr.Fields[0].Field != "permission" || verr.Fields[0].Reason != c.reason {
			t.Errorf("Grant(%q) = %v, want %s on permission", c.key, err, c.reason)
		}
		if store.bumps != 0 {
			t.Errorf("Grant(%q) bumped authz_version", c.key)
		}
	}
	// Revoking an unknown key is a missing sub-resource, not bad input.
	svc, _ := newTestService(t)
	if err := svc.Revoke(ctx, p, viewerRole, "widget:frobnicate"); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("Revoke(unknown key) = %v, want ErrNotFound", err)
	}
}

func TestSystemRoleIsReadOnly(t *testing.T) {
	ctx := context.Background()
	p := adminOf(tenantA, allPerms...)
	svc, store := newTestService(t)
	if _, err := svc.Grant(ctx, p, systemRole, "user:list"); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("Grant(system) = %v, want ErrConflict", err)
	}
	if err := svc.Revoke(ctx, p, systemRole, "user:list"); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("Revoke(system) = %v, want ErrConflict", err)
	}
	if err := svc.DeleteRole(ctx, p, systemRole); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("DeleteRole(system) = %v, want ErrConflict", err)
	}
	name := "Root"
	if _, err := svc.UpdateRole(ctx, p, systemRole, UpdateRoleInput{Name: &name}); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("UpdateRole(system) = %v, want ErrConflict", err)
	}
	if store.bumps != 0 || !store.grants[k(tenantA, systemRole)]["user:list"] {
		t.Fatal("system role changed")
	}
}

func TestAssignAndDeleteRequireHoldingEveryGrant(t *testing.T) {
	ctx := context.Background()
	routes := []string{"user_role:assign", "user_role:revoke", "role:delete"}

	svc, store := newTestService(t)
	partial := adminOf(tenantA, append(routes, "user:list")...) // viewer also grants user:read
	if _, err := svc.Assign(ctx, partial, alice, viewerRole); !errors.Is(err, apperr.ErrPermissionDenied) {
		t.Fatalf("Assign() = %v, want ErrPermissionDenied", err)
	}
	if err := svc.Unassign(ctx, partial, bob, viewerRole); !errors.Is(err, apperr.ErrPermissionDenied) {
		t.Fatalf("Unassign() = %v, want ErrPermissionDenied", err)
	}
	if err := svc.DeleteRole(ctx, partial, viewerRole); !errors.Is(err, apperr.ErrPermissionDenied) {
		t.Fatalf("DeleteRole() = %v, want ErrPermissionDenied", err)
	}
	// Only the system role can grant the admin role; a viewer cannot make
	// themselves an administrator.
	viewer := principal.ForTenant("u-bob", tenantA, bob, "user_role:assign", "user:list", "user:read")
	if _, err := svc.Assign(ctx, viewer, bob, systemRole); !errors.Is(err, apperr.ErrPermissionDenied) {
		t.Fatalf("self-escalation Assign() = %v, want ErrPermissionDenied", err)
	}
	if store.bumps != 0 || store.assigned[k(tenantA, bob)][systemRole] {
		t.Fatal("refused change altered state")
	}

	full := adminOf(tenantA, append(routes, "user:list", "user:read")...)
	if _, err := svc.Assign(ctx, full, alice, viewerRole); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Assign(ctx, full, alice, viewerRole); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("duplicate Assign() = %v, want ErrConflict", err)
	}
	if err := svc.DeleteRole(ctx, full, viewerRole); err != nil {
		t.Fatal(err)
	}
	if store.bumps != 2 {
		t.Fatalf("bumps = %d, want 2", store.bumps)
	}
}

func TestLastAdministratorKeepsTheSystemRole(t *testing.T) {
	ctx := context.Background()
	p := adminOf(tenantA, allPerms...)

	svc, store := newTestService(t)
	if err := svc.Unassign(ctx, p, alice, systemRole); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("Unassign(last admin) = %v, want ErrConflict", err)
	}
	if !store.assigned[k(tenantA, alice)][systemRole] || store.bumps != 0 {
		t.Fatal("last administrator lost the system role")
	}
	// A member who does not hold the role is a missing assignment, not the
	// last administrator.
	if err := svc.Unassign(ctx, p, bob, systemRole); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("Unassign(non-holder) = %v, want ErrNotFound", err)
	}

	// An inactive second holder does not count.
	store.assigned[k(tenantA, bob)][systemRole] = true
	store.members[k(tenantA, bob)] = false
	if err := svc.Unassign(ctx, p, alice, systemRole); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("Unassign(with inactive second holder) = %v, want ErrConflict", err)
	}
	store.members[k(tenantA, bob)] = true
	if err := svc.Unassign(ctx, p, alice, systemRole); err != nil {
		t.Fatalf("Unassign(with active second holder) = %v", err)
	}
	if store.bumps != 1 {
		t.Fatalf("bumps = %d, want 1", store.bumps)
	}
}

func TestGuardLastAdmin(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	if err := GuardLastAdmin(ctx, nil, store, tenantA, alice); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("guard(last admin) = %v, want ErrConflict", err)
	}
	if err := GuardLastAdmin(ctx, nil, store, tenantA, bob); err != nil {
		t.Fatalf("guard(non-admin) = %v", err)
	}
	// A tenant without a system role has nothing to protect.
	if err := GuardLastAdmin(ctx, nil, store, tenantB, carol); err != nil {
		t.Fatalf("guard(no system role) = %v", err)
	}
}

func TestMemberPermissionsAreTheUnionOfRoles(t *testing.T) {
	ctx := context.Background()
	p := adminOf(tenantA, allPerms...)
	svc, store := newTestService(t)
	store.roles[k(tenantA, missing)] = Role{ID: missing, Name: "Creator"}
	store.grants[k(tenantA, missing)] = map[string]bool{"user:create": true, "user:list": true}
	store.assigned[k(tenantA, bob)][missing] = true

	got, err := svc.MemberPermissions(ctx, p, bob)
	want := []string{"user:create", "user:list", "user:read"}
	if err != nil || len(got) != len(want) {
		t.Fatalf("MemberPermissions() = %v, %v; want %v", got, err, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("MemberPermissions() = %v, want %v", got, want)
		}
	}
}

func TestRoleInputValidation(t *testing.T) {
	ctx := context.Background()
	p := adminOf(tenantA, allPerms...)
	svc, store := newTestService(t)
	for _, in := range []CreateRoleInput{{Name: "   "}, {Name: string(make([]rune, 101))}} {
		var verr *apperr.ValidationError
		if _, err := svc.CreateRole(ctx, p, in); !errors.As(err, &verr) {
			t.Errorf("CreateRole(%q) = %v, want a validation error", in.Name, err)
		}
	}
	if _, err := svc.UpdateRole(ctx, p, viewerRole, UpdateRoleInput{}); err == nil {
		t.Error("UpdateRole(no fields) succeeded")
	}
	if len(store.tenants) != 0 {
		t.Fatalf("invalid input reached the store: %v", store.tenants)
	}
}
