package audit

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/pagination"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/principal"
)

const (
	tenantA = "10000000-0000-7000-8000-000000000001"
	userA   = "20000000-0000-7000-8000-000000000001"
	logA    = "60000000-0000-7000-8000-000000000001"
)

func TestEntryValidate(t *testing.T) {
	valid := Entry{TenantID: tenantA, Event: RoleCreated, ActorUserID: userA, ActorMembershipID: "m",
		TargetType: TargetRole, TargetID: "r", Outcome: Success,
		Metadata: Metadata{"name": "Viewer", "fields": []string{"name"}, "nested": map[string]any{"n": 1}}}
	if err := valid.Validate(); err != nil {
		t.Fatalf("Validate(valid) = %v", err)
	}
	tests := map[string]func(*Entry){
		"bad event":                 func(e *Entry) { e.Event = "Role Created" },
		"single-part event":         func(e *Entry) { e.Event = "role" },
		"bad outcome":               func(e *Entry) { e.Outcome = "maybe" },
		"target type without id":    func(e *Entry) { e.TargetID = "" },
		"target id without type":    func(e *Entry) { e.TargetType = "" },
		"membership without tenant": func(e *Entry) { e.TenantID = "" },
		"password key":              func(e *Entry) { e.Metadata = Metadata{"password": "x"} },
		"token key in any case":     func(e *Entry) { e.Metadata = Metadata{"Refresh_Token": "x"} },
		"hash key":                  func(e *Entry) { e.Metadata = Metadata{"password_hash": "x"} },
		"nested secret":             func(e *Entry) { e.Metadata = Metadata{"x": map[string]any{"client_secret": "s"}} },
		"authorization key":         func(e *Entry) { e.Metadata = Metadata{"authorization": "Bearer x"} },
		"unsupported type":          func(e *Entry) { e.Metadata = Metadata{"at": time.Now()} },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			e := valid
			mutate(&e)
			if err := e.Validate(); err == nil {
				t.Fatalf("Validate(%+v) = nil, want an error", e)
			}
		})
	}
}

func TestEntryConstructors(t *testing.T) {
	member := principal.ForTenant(userA, tenantA, "m1")
	e := ByPrincipal(member, RoleCreated, TargetRole, "r1", nil)
	if e.TenantID != tenantA || e.ActorUserID != userA || e.ActorMembershipID != "m1" || e.Outcome != Success {
		t.Fatalf("ByPrincipal() = %+v", e)
	}
	ops := principal.ForPlatformAdmin(userA)
	e = ByPlatformAdmin(ops, tenantA, TenantUpdated, TargetTenant, tenantA, nil)
	if e.TenantID != tenantA || e.ActorMembershipID != "" || e.Validate() != nil {
		t.Fatalf("ByPlatformAdmin() = %+v", e)
	}
}

func TestParseFilter(t *testing.T) {
	q := url.Values{
		"event": {"role.created"}, "actor_user_id": {userA}, "target_type": {"role"}, "target_id": {"r1"},
		"since": {"2026-12-01T00:00:00Z"}, "until": {"2026-12-02T00:00:00.5Z"},
	}
	f, err := ParseFilter(q.Get)
	if err != nil {
		t.Fatal(err)
	}
	if f.Event != "role.created" || f.ActorUserID != userA || f.TargetType != "role" || f.TargetID != "r1" ||
		f.Since == nil || f.Until == nil || f.Until.Nanosecond() != 5e8 {
		t.Fatalf("ParseFilter() = %+v", f)
	}
	if f, err := ParseFilter(url.Values{}.Get); err != nil || f != (Filter{}) {
		t.Fatalf("ParseFilter(empty) = %+v, %v", f, err)
	}

	bad := []struct {
		q     url.Values
		field string
	}{
		{url.Values{"event": {"DROP TABLE"}}, "event"},
		{url.Values{"event": {strings.Repeat("a.", 60) + "a"}}, "event"},
		{url.Values{"actor_user_id": {"me"}}, "actor_user_id"},
		{url.Values{"target_type": {"audit_log"}}, "target_type"},
		{url.Values{"target_id": {"r1"}}, "target_type"},
		{url.Values{"target_type": {"role"}, "target_id": {strings.Repeat("x", 101)}}, "target_id"},
		{url.Values{"since": {"yesterday"}}, "since"},
		{url.Values{"until": {"2026-12-01"}}, "until"},
		{url.Values{"since": {"2026-12-02T00:00:00Z"}, "until": {"2026-12-01T00:00:00Z"}}, "until"},
		{url.Values{"since": {"2026-12-01T00:00:00Z"}, "until": {"2026-12-01T00:00:00Z"}}, "until"},
	}
	for _, tt := range bad {
		_, err := ParseFilter(tt.q.Get)
		var verr *apperr.ValidationError
		if !errors.As(err, &verr) || len(verr.Fields) == 0 || verr.Fields[0].Field != tt.field {
			t.Errorf("ParseFilter(%v) = %v, want a %s error", tt.q, err, tt.field)
		}
	}
}

type fakePool struct{ database.Executor }

func (fakePool) InTx(_ context.Context, fn func(database.Executor) error) error { return fn(nil) }

type fakeStore struct{ tenants []string }

func (f *fakeStore) Get(_ context.Context, _ database.Executor, tenantID, id string) (Log, error) {
	f.tenants = append(f.tenants, tenantID)
	if tenantID != tenantA || id != logA {
		return Log{}, apperr.ErrNotFound
	}
	return Log{ID: id}, nil
}

func (f *fakeStore) List(_ context.Context, _ database.Executor, tenantID string, _ Filter, page pagination.Params) ([]Log, error) {
	f.tenants = append(f.tenants, tenantID)
	out := make([]Log, page.Limit+1)
	for i := range out {
		out[i] = Log{ID: logA, CreatedAt: time.Unix(int64(1000-i), 0)}
	}
	return out, nil
}

func TestReadServicePermissionsAndScope(t *testing.T) {
	store := &fakeStore{}
	svc, err := NewService(fakePool{}, store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	reader := principal.ForTenant(userA, tenantA, "m1", "audit:list", "audit:read")

	if _, _, err := svc.List(ctx, principal.ForTenant(userA, tenantA, "m1", "audit:read"), Filter{}, pagination.Params{Limit: 2}); !errors.Is(err, apperr.ErrPermissionDenied) {
		t.Fatalf("List(without audit:list) = %v", err)
	}
	if _, err := svc.Get(ctx, principal.ForTenant(userA, tenantA, "m1", "audit:list"), logA); !errors.Is(err, apperr.ErrPermissionDenied) {
		t.Fatalf("Get(without audit:read) = %v", err)
	}
	if _, _, err := svc.List(ctx, principal.ForPlatformAdmin(userA), Filter{}, pagination.Params{Limit: 2}); !errors.Is(err, apperr.ErrPermissionDenied) {
		t.Fatalf("List(platform admin) = %v", err)
	}
	if len(store.tenants) != 0 {
		t.Fatalf("store reached before the permission check: %v", store.tenants)
	}

	items, next, err := svc.List(ctx, reader, Filter{}, pagination.Params{Limit: 2})
	if err != nil || len(items) != 2 || next == nil {
		t.Fatalf("List() = %d items, next %v, %v", len(items), next, err)
	}
	if _, err := svc.Get(ctx, reader, logA); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Get(ctx, reader, "not-a-uuid"); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatalf("Get(malformed) = %v", err)
	}
	for _, tenant := range store.tenants {
		if tenant != tenantA {
			t.Fatalf("store called with tenant %q, want the principal's", tenant)
		}
	}
}
