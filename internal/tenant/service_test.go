package tenant

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/audit/audittest"
	"github.com/sakibcoolz/USI/internal/pagination"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/principal"
)

type fakePool struct {
	database.Executor
	txs int
}

func (p *fakePool) InTx(_ context.Context, fn func(database.Executor) error) error {
	p.txs++
	return fn(nil)
}

type fakeStore struct {
	tenants    map[string]Tenant
	identities map[string]string // email -> user ID
	calls      []string
	revoked    []string
	failStep   string // bootstrap step that returns errBoom
}

var errBoom = errors.New("boom")

type fakeHasher struct{ calls int }

func (h *fakeHasher) Hash(_ context.Context, pw string) (string, error) {
	h.calls++
	return "hash:" + pw, nil
}

const (
	acmeID  = "10000000-0000-7000-8000-000000000001"
	otherID = "10000000-0000-7000-8000-000000000002"
)

func newFakeStore() *fakeStore {
	return &fakeStore{
		tenants: map[string]Tenant{
			acmeID:  {ID: acmeID, Code: "acme", Name: "Acme", Status: StatusActive},
			otherID: {ID: otherID, Code: "globex", Name: "Globex", Status: StatusActive},
		},
		identities: map[string]string{"existing@example.com": "u-existing"},
	}
}

func (f *fakeStore) step(name string) error {
	f.calls = append(f.calls, name)
	if f.failStep == name {
		return errBoom
	}
	return nil
}

func (f *fakeStore) FindIdentity(_ context.Context, _ database.Executor, email string) (string, bool, error) {
	if err := f.step("find-identity:" + email); err != nil {
		return "", false, err
	}
	id, ok := f.identities[email]
	return id, ok, nil
}

func (f *fakeStore) CreateIdentity(_ context.Context, _ database.Executor, email, hash string) (string, bool, error) {
	if err := f.step("create-identity:" + email + ":" + hash); err != nil {
		return "", false, err
	}
	f.identities[email] = "u-new"
	return "u-new", true, nil
}

func (f *fakeStore) CreateSystemRole(_ context.Context, _ database.Executor, tenantID string) (string, error) {
	return "r-admin", f.step("system-role:" + tenantID)
}

func (f *fakeStore) CreateMembership(_ context.Context, _ database.Executor, tenantID, userID string) (string, error) {
	return "m-admin", f.step("membership:" + tenantID + ":" + userID)
}

func (f *fakeStore) AssignRole(_ context.Context, _ database.Executor, tenantID, membershipID, roleID string) error {
	return f.step("assign:" + tenantID + ":" + membershipID + ":" + roleID)
}

func (f *fakeStore) Create(_ context.Context, _ database.Executor, in CreateInput) (Tenant, error) {
	f.calls = append(f.calls, "create")
	for _, t := range f.tenants {
		if t.Code == in.Code {
			return Tenant{}, apperr.ErrConflict
		}
	}
	t := Tenant{ID: "new", Code: in.Code, Name: in.Name, Status: StatusActive}
	f.tenants[t.ID] = t
	return t, nil
}

func (f *fakeStore) Get(_ context.Context, _ database.Executor, id string) (Tenant, error) {
	f.calls = append(f.calls, "get:"+id)
	t, ok := f.tenants[id]
	if !ok {
		return Tenant{}, apperr.ErrNotFound
	}
	return t, nil
}

func (f *fakeStore) List(context.Context, database.Executor, ListFilter, pagination.Params) ([]Tenant, error) {
	f.calls = append(f.calls, "list")
	return nil, nil
}

func (f *fakeStore) Rename(_ context.Context, _ database.Executor, id, name string) (Tenant, error) {
	f.calls = append(f.calls, "rename:"+id)
	t, ok := f.tenants[id]
	if !ok {
		return Tenant{}, apperr.ErrNotFound
	}
	t.Name = name
	f.tenants[id] = t
	return t, nil
}

func (f *fakeStore) Transition(_ context.Context, _ database.Executor, id, from, to string) (Tenant, error) {
	f.calls = append(f.calls, "transition:"+id)
	t, ok := f.tenants[id]
	if !ok {
		return Tenant{}, apperr.ErrNotFound
	}
	if t.Status != from {
		return Tenant{}, apperr.ErrConflict
	}
	t.Status = to
	f.tenants[id] = t
	return t, nil
}

func (f *fakeStore) RevokeSessions(_ context.Context, _ database.Executor, tenantID, reason string) error {
	f.revoked = append(f.revoked, tenantID+"|"+reason)
	return nil
}

func newTestService(t *testing.T) (*Service, *fakeStore, *fakePool) {
	t.Helper()
	store, pool := newFakeStore(), &fakePool{}
	svc, err := NewService(pool, store, &fakeHasher{}, &audittest.Recorder{})
	if err != nil {
		t.Fatal(err)
	}
	return svc, store, pool
}

var ops = principal.ForPlatformAdmin("u-ops")

var admin = AdminInput{Email: "root@initech.example", Password: "correct horse battery"}

func newTenant(code, name string) CreateInput {
	return CreateInput{Code: code, Name: name, Admin: admin}
}

func TestPlatformOperationsRequirePlatformAdmin(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*Service, principal.Principal) error{
		"create": func(s *Service, p principal.Principal) error {
			_, err := s.Create(ctx, p, newTenant("initech", "Initech"))
			return err
		},
		"get": func(s *Service, p principal.Principal) error { _, err := s.Get(ctx, p, acmeID); return err },
		"list": func(s *Service, p principal.Principal) error {
			_, _, err := s.List(ctx, p, ListFilter{}, pagination.Params{Limit: 20})
			return err
		},
		"rename":     func(s *Service, p principal.Principal) error { _, err := s.Rename(ctx, p, acmeID, "New"); return err },
		"suspend":    func(s *Service, p principal.Principal) error { _, err := s.Suspend(ctx, p, acmeID); return err },
		"reactivate": func(s *Service, p principal.Principal) error { _, err := s.Reactivate(ctx, p, acmeID); return err },
	}
	// A tenant administrator holding every tenant permission is still not a
	// platform administrator.
	tenantAdmin := principal.ForTenant("u1", acmeID, "m1", "tenant:read", "tenant:update", "user:create")

	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			for _, c := range []struct {
				who  string
				p    principal.Principal
				want error
			}{
				{who: "anonymous", p: principal.Principal{}, want: apperr.ErrUnauthenticated},
				{who: "tenant admin", p: tenantAdmin, want: apperr.ErrPermissionDenied},
			} {
				svc, store, _ := newTestService(t)
				if err := call(svc, c.p); !errors.Is(err, c.want) {
					t.Errorf("%s: error = %v, want %v", c.who, err, c.want)
				}
				if len(store.calls) != 0 {
					t.Errorf("%s: denied call reached the store: %v", c.who, store.calls)
				}
			}
		})
	}
}

func TestCreateValidation(t *testing.T) {
	tests := []struct {
		name      string
		in        CreateInput
		wantField string
	}{
		{name: "missing code", in: newTenant("", "Initech"), wantField: "code"},
		{name: "upper-case code", in: newTenant("Initech", "Initech"), wantField: "code"},
		{name: "code with space", in: newTenant("ini tech", "Initech"), wantField: "code"},
		{name: "code too long", in: newTenant(strings.Repeat("a", 64), "Initech"), wantField: "code"},
		{name: "blank name", in: newTenant("initech", "   "), wantField: "name"},
		{name: "name too long", in: newTenant("initech", strings.Repeat("n", 201)), wantField: "name"},
		{name: "missing admin email", in: CreateInput{Code: "initech", Name: "Initech", Admin: AdminInput{Password: admin.Password}}, wantField: "admin.email"},
		{name: "malformed admin email", in: CreateInput{Code: "initech", Name: "Initech", Admin: AdminInput{Email: "root", Password: admin.Password}}, wantField: "admin.email"},
		{name: "missing admin password", in: CreateInput{Code: "initech", Name: "Initech", Admin: AdminInput{Email: admin.Email}}, wantField: "admin.password"},
		{name: "short admin password", in: CreateInput{Code: "initech", Name: "Initech", Admin: AdminInput{Email: admin.Email, Password: "short"}}, wantField: "admin.password"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, store, _ := newTestService(t)
			_, err := svc.Create(context.Background(), ops, tt.in)
			var verr *apperr.ValidationError
			if !errors.As(err, &verr) || verr.Fields[0].Field != tt.wantField {
				t.Fatalf("Create() error = %v, want validation error on %s", err, tt.wantField)
			}
			if len(store.calls) != 0 {
				t.Fatal("invalid input reached the store")
			}
		})
	}
}

func TestCreateTrimsAndDetectsDuplicates(t *testing.T) {
	svc, _, _ := newTestService(t)
	got, err := svc.Create(context.Background(), ops, newTenant(" initech ", "  Initech  "))
	if err != nil || got.Code != "initech" || got.Name != "Initech" {
		t.Fatalf("Create() = %+v, %v", got, err)
	}
	if _, err := svc.Create(context.Background(), ops, newTenant("initech", "Again")); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("duplicate Create() = %v, want ErrConflict", err)
	}
}

func TestCreateBootstrapsAdministratorInOneTransaction(t *testing.T) {
	ctx := context.Background()

	t.Run("new identity", func(t *testing.T) {
		svc, store, pool := newTestService(t)
		in := newTenant("initech", "Initech")
		in.Admin.Email = "  Root@Initech.Example "
		if _, err := svc.Create(ctx, ops, in); err != nil {
			t.Fatal(err)
		}
		want := []string{
			"create",
			"system-role:new",
			"find-identity:root@initech.example",
			"create-identity:root@initech.example:hash:" + admin.Password,
			"membership:new:u-new",
			"assign:new:m-admin:r-admin",
		}
		if strings.Join(store.calls, "\n") != strings.Join(want, "\n") || pool.txs != 1 {
			t.Fatalf("calls = %q in %d transactions, want %q in 1", store.calls, pool.txs, want)
		}
	})

	t.Run("existing identity keeps its password", func(t *testing.T) {
		svc, store, _ := newTestService(t)
		in := newTenant("initech", "Initech")
		in.Admin.Email = "existing@example.com"
		if _, err := svc.Create(ctx, ops, in); err != nil {
			t.Fatal(err)
		}
		for _, c := range store.calls {
			if strings.HasPrefix(c, "create-identity") {
				t.Fatalf("existing identity was recreated: %q", store.calls)
			}
		}
		if !contains(store.calls, "membership:new:u-existing") {
			t.Fatalf("calls = %q, want membership for the existing identity", store.calls)
		}
	})

	for _, step := range []string{"system-role:new", "membership:new:u-new", "assign:new:m-admin:r-admin"} {
		t.Run("failure at "+step, func(t *testing.T) {
			svc, store, pool := newTestService(t)
			store.failStep = step
			if _, err := svc.Create(ctx, ops, newTenant("initech", "Initech")); !errors.Is(err, errBoom) {
				t.Fatalf("Create() = %v, want the step's error", err)
			}
			if pool.txs != 1 {
				t.Fatalf("transactions = %d, want every step in one", pool.txs)
			}
		})
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func TestSuspendAndReactivate(t *testing.T) {
	svc, store, pool := newTestService(t)
	ctx := context.Background()

	got, err := svc.Suspend(ctx, ops, acmeID)
	if err != nil || got.Status != StatusSuspended {
		t.Fatalf("Suspend() = %+v, %v", got, err)
	}
	if pool.txs != 1 || len(store.revoked) != 1 || store.revoked[0] != acmeID+"|tenant_suspended" {
		t.Fatalf("suspend must revoke sessions in its transaction: txs=%d revoked=%v", pool.txs, store.revoked)
	}
	if _, err := svc.Suspend(ctx, ops, acmeID); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("second Suspend() = %v, want ErrConflict", err)
	}

	got, err = svc.Reactivate(ctx, ops, acmeID)
	if err != nil || got.Status != StatusActive {
		t.Fatalf("Reactivate() = %+v, %v", got, err)
	}
	if _, err := svc.Reactivate(ctx, ops, acmeID); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("second Reactivate() = %v, want ErrConflict", err)
	}
}

func TestUnknownAndMalformedIDs(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()
	for _, id := range []string{"10000000-0000-7000-8000-0000000000ff", "acme", ""} {
		if _, err := svc.Get(ctx, ops, id); !errors.Is(err, apperr.ErrNotFound) {
			t.Errorf("Get(%q) = %v, want ErrNotFound", id, err)
		}
		if _, err := svc.Suspend(ctx, ops, id); !errors.Is(err, apperr.ErrNotFound) {
			t.Errorf("Suspend(%q) = %v, want ErrNotFound", id, err)
		}
	}
}

func TestCurrentTenantUsesPrincipalTenant(t *testing.T) {
	svc, store, _ := newTestService(t)
	ctx := context.Background()
	p := principal.ForTenant("u1", acmeID, "m1", "tenant:read", "tenant:update")

	got, err := svc.GetCurrent(ctx, p)
	if err != nil || got.ID != acmeID {
		t.Fatalf("GetCurrent() = %+v, %v", got, err)
	}
	got, err = svc.RenameCurrent(ctx, p, "  Acme EMEA ")
	if err != nil || got.Name != "Acme EMEA" || store.tenants[otherID].Name != "Globex" {
		t.Fatalf("RenameCurrent() = %+v, %v", got, err)
	}

	readOnly := principal.ForTenant("u1", acmeID, "m1", "tenant:read")
	if _, err := svc.RenameCurrent(ctx, readOnly, "Nope"); !errors.Is(err, apperr.ErrPermissionDenied) {
		t.Fatalf("RenameCurrent() without tenant:update = %v, want ErrPermissionDenied", err)
	}
	if _, err := svc.GetCurrent(ctx, ops); !errors.Is(err, apperr.ErrPermissionDenied) {
		t.Fatalf("GetCurrent() as platform admin = %v, want ErrPermissionDenied (no tenant)", err)
	}
}

func TestListRejectsUnknownStatus(t *testing.T) {
	svc, _, _ := newTestService(t)
	if _, _, err := svc.List(context.Background(), ops, ListFilter{Status: "deleted"}, pagination.Params{Limit: 20}); !errors.Is(err, apperr.ErrValidation) {
		t.Fatalf("List() error = %v, want validation error", err)
	}
}
