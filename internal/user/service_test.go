package user

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/audit/audittest"
	"github.com/sakibcoolz/USI/internal/pagination"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/principal"
)

// fakePool runs InTx callbacks directly; fakeStore has no real executor.
type fakePool struct {
	database.Executor
	txs int
}

func (p *fakePool) InTx(_ context.Context, fn func(database.Executor) error) error {
	p.txs++
	return fn(nil)
}

type fakeHasher struct{ calls int }

func (h *fakeHasher) Hash(_ context.Context, pw string) (string, error) {
	h.calls++
	return "hash(" + pw + ")", nil
}

type fakeStore struct {
	identities  map[string]string // email -> user ID
	created     map[string]string // email -> hash, for identities created here
	memberships map[string]Member // key tenant|user
	calls       []string
	listTenant  string
	listFilter  ListFilter
	listRows    []Member
	deleted     map[string]bool
	revoked     []string
	lastAdmin   map[string]bool // membership IDs the guard refuses
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		identities:  map[string]string{"existing@example.com": "u-existing"},
		created:     map[string]string{},
		memberships: map[string]Member{},
		deleted:     map[string]bool{},
	}
}

func (f *fakeStore) FindIdentity(_ context.Context, _ database.Executor, email string) (string, bool, error) {
	f.calls = append(f.calls, "find")
	id, ok := f.identities[email]
	return id, ok, nil
}

func (f *fakeStore) CreateIdentity(_ context.Context, _ database.Executor, email, hash string) (string, bool, error) {
	f.calls = append(f.calls, "create-identity")
	id := "u-" + email
	f.identities[email] = id
	f.created[email] = hash
	return id, true, nil
}

func (f *fakeStore) CreateMembership(_ context.Context, _ database.Executor, tenantID, userID, status string) (Member, error) {
	f.calls = append(f.calls, "create-membership")
	key := tenantID + "|" + userID
	if _, ok := f.memberships[key]; ok {
		return Member{}, apperr.ErrConflict
	}
	m := Member{ID: "m-" + key, UserID: userID, Status: status}
	f.memberships[key] = m
	return m, nil
}

func (f *fakeStore) Get(_ context.Context, _ database.Executor, tenantID, id string) (Member, error) {
	f.calls = append(f.calls, "get:"+tenantID)
	return Member{ID: id}, nil
}

func (f *fakeStore) List(_ context.Context, _ database.Executor, tenantID string, flt ListFilter, _ pagination.Params) ([]Member, error) {
	f.listTenant, f.listFilter = tenantID, flt
	return f.listRows, nil
}

func (f *fakeStore) UpdateStatus(_ context.Context, _ database.Executor, tenantID, id, status string) (Member, error) {
	f.calls = append(f.calls, "update:"+tenantID)
	return Member{ID: id, Status: status}, nil
}

func (f *fakeStore) SoftDelete(_ context.Context, _ database.Executor, tenantID, id string) error {
	if f.deleted[id] {
		return apperr.ErrNotFound
	}
	f.deleted[id] = true
	f.calls = append(f.calls, "delete:"+tenantID)
	return nil
}

func (f *fakeStore) GuardLastAdmin(_ context.Context, _ database.Executor, tenantID, id string) error {
	f.calls = append(f.calls, "guard:"+id+":"+tenantID)
	if f.lastAdmin[id] {
		return apperr.ErrConflict
	}
	return nil
}

func (f *fakeStore) RevokeSessions(_ context.Context, _ database.Executor, tenantID, id, reason string) error {
	f.revoked = append(f.revoked, tenantID+"|"+id+"|"+reason)
	return nil
}

const (
	tenantA  = "10000000-0000-7000-8000-000000000001"
	memberID = "30000000-0000-7000-8000-000000000002"
)

var all = []string{"user:create", "user:read", "user:list", "user:update", "user:delete"}

func admin(perms ...string) principal.Principal {
	return principal.ForTenant("u-admin", tenantA, "m-admin", perms...)
}

func newTestService(t *testing.T) (*Service, *fakeStore, *fakeHasher, *fakePool) {
	t.Helper()
	store, hasher, pool := newFakeStore(), &fakeHasher{}, &fakePool{}
	svc, err := NewService(pool, store, hasher, &audittest.Recorder{})
	if err != nil {
		t.Fatal(err)
	}
	return svc, store, hasher, pool
}

func TestCreateNewIdentity(t *testing.T) {
	svc, store, hasher, pool := newTestService(t)

	m, err := svc.Create(context.Background(), admin(all...), CreateInput{Email: "  Dana@Example.COM ", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if store.created["dana@example.com"] != "hash(correct-horse-battery)" {
		t.Fatalf("new identity hash = %q; email must be normalized and password hashed", store.created["dana@example.com"])
	}
	if m.Status != StatusActive || pool.txs != 1 || hasher.calls != 1 {
		t.Fatalf("status=%s txs=%d hashes=%d; want active, one transaction, one hash", m.Status, pool.txs, hasher.calls)
	}
}

func TestCreateExistingIdentityPreservesCredentials(t *testing.T) {
	svc, store, hasher, _ := newTestService(t)

	m, err := svc.Create(context.Background(), admin(all...), CreateInput{Email: "existing@example.com", Password: "a-different-password"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if m.UserID != "u-existing" {
		t.Fatalf("UserID = %q, want existing identity", m.UserID)
	}
	if _, ok := store.created["existing@example.com"]; ok {
		t.Fatal("existing identity was re-created; credentials must be preserved")
	}
	for _, c := range store.calls {
		if c == "create-identity" {
			t.Fatal("CreateIdentity called for an existing email")
		}
	}
	// Hashing still happens so timing does not reveal that the identity exists.
	if hasher.calls != 1 {
		t.Fatalf("hash calls = %d, want 1", hasher.calls)
	}
}

func TestCreateDuplicateMembershipConflicts(t *testing.T) {
	svc, _, _, _ := newTestService(t)
	in := CreateInput{Email: "existing@example.com", Password: "correct-horse-battery"}
	if _, err := svc.Create(context.Background(), admin(all...), in); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(context.Background(), admin(all...), in); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("second Create() error = %v, want ErrConflict", err)
	}
}

func TestCreateValidation(t *testing.T) {
	tests := []struct {
		name      string
		in        CreateInput
		wantField string
	}{
		{name: "missing email", in: CreateInput{Password: "correct-horse-battery"}, wantField: "email"},
		{name: "malformed email", in: CreateInput{Email: "not-an-email", Password: "correct-horse-battery"}, wantField: "email"},
		{name: "overlong email", in: CreateInput{Email: strings.Repeat("a", 250) + "@x.io", Password: "correct-horse-battery"}, wantField: "email"},
		{name: "missing password", in: CreateInput{Email: "dana@example.com"}, wantField: "password"},
		{name: "short password", in: CreateInput{Email: "dana@example.com", Password: "short"}, wantField: "password"},
		{name: "invalid status", in: CreateInput{Email: "dana@example.com", Password: "correct-horse-battery", Status: "banned"}, wantField: "status"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, store, hasher, _ := newTestService(t)
			_, err := svc.Create(context.Background(), admin(all...), tt.in)
			var verr *apperr.ValidationError
			if !errors.As(err, &verr) || verr.Fields[0].Field != tt.wantField {
				t.Fatalf("Create() error = %v, want validation error on %s", err, tt.wantField)
			}
			if len(store.calls) != 0 || hasher.calls != 0 {
				t.Fatal("invalid input reached the store or the hasher")
			}
		})
	}
}

func TestPermissionsAreEnforced(t *testing.T) {
	ctx := context.Background()
	ops := map[string]func(*Service, principal.Principal) error{
		"user:create": func(s *Service, p principal.Principal) error {
			_, err := s.Create(ctx, p, CreateInput{Email: "dana@example.com", Password: "correct-horse-battery"})
			return err
		},
		"user:read": func(s *Service, p principal.Principal) error { _, err := s.Get(ctx, p, memberID); return err },
		"user:list": func(s *Service, p principal.Principal) error {
			_, _, err := s.List(ctx, p, ListFilter{}, pagination.Params{Limit: 20})
			return err
		},
		"user:update": func(s *Service, p principal.Principal) error {
			_, err := s.UpdateStatus(ctx, p, memberID, StatusInactive)
			return err
		},
		"user:delete": func(s *Service, p principal.Principal) error { return s.Remove(ctx, p, memberID) },
	}
	for perm, op := range ops {
		t.Run(perm, func(t *testing.T) {
			// Every other user permission, but not this one.
			var others []string
			for _, p := range all {
				if p != perm {
					others = append(others, p)
				}
			}
			cases := []struct {
				name string
				p    principal.Principal
				want error
			}{
				{name: "anonymous", p: principal.Principal{}, want: apperr.ErrUnauthenticated},
				{name: "platform admin", p: principal.ForPlatformAdmin("ops"), want: apperr.ErrPermissionDenied},
				{name: "missing permission", p: admin(others...), want: apperr.ErrPermissionDenied},
			}
			for _, c := range cases {
				svc, store, _, _ := newTestService(t)
				if err := op(svc, c.p); !errors.Is(err, c.want) {
					t.Errorf("%s: error = %v, want %v", c.name, err, c.want)
				}
				if len(store.calls) != 0 {
					t.Errorf("%s: denied call reached the store: %v", c.name, store.calls)
				}
			}
			svc, _, _, _ := newTestService(t)
			if err := op(svc, admin(perm)); err != nil {
				t.Errorf("with %s: error = %v", perm, err)
			}
		})
	}
}

func TestOperationsUsePrincipalTenantOnly(t *testing.T) {
	svc, store, _, _ := newTestService(t)
	ctx := context.Background()
	p := admin(all...)

	if _, err := svc.Get(ctx, p, memberID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateStatus(ctx, p, memberID, StatusInactive); err != nil {
		t.Fatal(err)
	}
	if err := svc.Remove(ctx, p, memberID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.List(ctx, p, ListFilter{EmailPrefix: " Al "}, pagination.Params{Limit: 20}); err != nil {
		t.Fatal(err)
	}
	for _, c := range store.calls {
		if !strings.HasSuffix(c, tenantA) {
			t.Errorf("store call %q not scoped to the principal's tenant", c)
		}
	}
	if store.listTenant != tenantA || store.listFilter.EmailPrefix != "al" {
		t.Errorf("list tenant = %q, prefix = %q", store.listTenant, store.listFilter.EmailPrefix)
	}
}

func TestMalformedIDsAreNotFound(t *testing.T) {
	svc, store, _, _ := newTestService(t)
	ctx := context.Background()
	p := admin(all...)
	for _, id := range []string{"", "abc", "1; DROP TABLE users"} {
		if _, err := svc.Get(ctx, p, id); !errors.Is(err, apperr.ErrNotFound) {
			t.Errorf("Get(%q) = %v, want ErrNotFound", id, err)
		}
		if _, err := svc.UpdateStatus(ctx, p, id, StatusActive); !errors.Is(err, apperr.ErrNotFound) {
			t.Errorf("UpdateStatus(%q) = %v, want ErrNotFound", id, err)
		}
		if err := svc.Remove(ctx, p, id); !errors.Is(err, apperr.ErrNotFound) {
			t.Errorf("Remove(%q) = %v, want ErrNotFound", id, err)
		}
	}
	if len(store.calls) != 0 {
		t.Fatalf("malformed IDs reached the store: %v", store.calls)
	}
}

func TestUpdateRejectsInvalidStatus(t *testing.T) {
	svc, _, _, _ := newTestService(t)
	for _, status := range []string{"", "suspended", "ACTIVE"} {
		_, err := svc.UpdateStatus(context.Background(), admin(all...), memberID, status)
		if !errors.Is(err, apperr.ErrValidation) {
			t.Errorf("UpdateStatus(%q) = %v, want validation error", status, err)
		}
	}
}

func TestRemoveRevokesSessionsAtomically(t *testing.T) {
	svc, store, _, pool := newTestService(t)
	if err := svc.Remove(context.Background(), admin(all...), memberID); err != nil {
		t.Fatal(err)
	}
	if pool.txs != 1 || len(store.revoked) != 1 || store.revoked[0] != tenantA+"|"+memberID+"|membership_ended" {
		t.Fatalf("txs = %d, revoked = %v", pool.txs, store.revoked)
	}
	if err := svc.Remove(context.Background(), admin(all...), memberID); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("second Remove() = %v, want ErrNotFound", err)
	}
}

func TestListTrimsToPage(t *testing.T) {
	svc, store, _, _ := newTestService(t)
	base := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	for i := range 3 {
		store.listRows = append(store.listRows, Member{ID: string(rune('a' + i)), CreatedAt: base})
	}
	items, next, err := svc.List(context.Background(), admin(all...), ListFilter{}, pagination.Params{Limit: 2})
	if err != nil || len(items) != 2 || next == nil {
		t.Fatalf("List() = %d items, next %v, err %v; want 2 and a cursor", len(items), next, err)
	}
}

func TestListValidatesFilter(t *testing.T) {
	svc, _, _, _ := newTestService(t)
	_, _, err := svc.List(context.Background(), admin(all...), ListFilter{Status: "deleted"}, pagination.Params{Limit: 20})
	if !errors.Is(err, apperr.ErrValidation) {
		t.Fatalf("List() error = %v, want validation error", err)
	}
}

func TestLastAdminCannotBeRemovedOrDeactivated(t *testing.T) {
	ctx := context.Background()
	p := admin("user:delete", "user:update")

	svc, store, _, _ := newTestService(t)
	store.lastAdmin = map[string]bool{memberID: true}
	if err := svc.Remove(ctx, p, memberID); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("Remove(last admin) = %v, want ErrConflict", err)
	}
	if store.deleted[memberID] || len(store.revoked) != 0 {
		t.Fatal("refused removal changed state")
	}
	if _, err := svc.UpdateStatus(ctx, p, memberID, StatusInactive); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("UpdateStatus(last admin, inactive) = %v, want ErrConflict", err)
	}
	// Reactivating never needs the guard.
	store.calls = nil
	if _, err := svc.UpdateStatus(ctx, p, memberID, StatusActive); err != nil {
		t.Fatalf("UpdateStatus(active) = %v", err)
	}
	for _, c := range store.calls {
		if strings.HasPrefix(c, "guard:") {
			t.Fatal("activation consulted the last-admin guard")
		}
	}
}
