package tenant

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sakibcoolz/USI/internal/audit"
	"github.com/sakibcoolz/USI/internal/audit/audittest"
	"github.com/sakibcoolz/USI/internal/principal"
)

func newAudited(t *testing.T, rec *audittest.Recorder) (*Service, *fakeStore) {
	t.Helper()
	store := newFakeStore()
	svc, err := NewService(&fakePool{}, store, &fakeHasher{}, rec)
	if err != nil {
		t.Fatal(err)
	}
	return svc, store
}

func TestTenantChangesAreAudited(t *testing.T) {
	rec := &audittest.Recorder{}
	svc, _ := newAudited(t, rec)
	ctx := context.Background()

	created, err := svc.Create(ctx, ops, newTenant("initech", "Initech"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Rename(ctx, ops, acmeID, "Acme Corp"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Suspend(ctx, ops, acmeID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Reactivate(ctx, ops, acmeID); err != nil {
		t.Fatal(err)
	}
	member := principal.ForTenant("u-alice", otherID, "m-alice", "tenant:read", "tenant:update")
	if _, err := svc.RenameCurrent(ctx, member, "Globex Inc"); err != nil {
		t.Fatal(err)
	}

	want := []string{audit.TenantCreated, audit.TenantUpdated, audit.TenantUpdated, audit.TenantUpdated, audit.TenantUpdated}
	if got := rec.Events(); !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	e := rec.Entries()

	// Bootstrap is recorded in the new tenant's own history, attributed to
	// the platform administrator, who has no membership there.
	c := e[0]
	if c.TenantID != created.ID || c.TargetID != created.ID || c.ActorUserID != "u-ops" || c.ActorMembershipID != "" {
		t.Fatalf("tenant.created = %+v", c)
	}
	if c.Metadata["code"] != "initech" || c.Metadata["admin_membership_id"] != "m-admin" || c.Metadata["admin_identity_created"] != true {
		t.Fatalf("tenant.created metadata = %v", c.Metadata)
	}
	if strings.Contains(fmt.Sprintf("%#v", c), admin.Password) {
		t.Fatal("tenant.created holds the administrator password")
	}

	if f, _ := e[1].Metadata["fields"].([]string); !slices.Equal(f, []string{"name"}) || e[1].TenantID != acmeID {
		t.Fatalf("rename entry = %+v", e[1])
	}
	if e[2].Metadata["status"] != StatusSuspended || e[3].Metadata["status"] != StatusActive {
		t.Fatalf("status entries = %+v %+v", e[2], e[3])
	}
	// A member renaming their own tenant acts from inside it.
	if e[4].TenantID != otherID || e[4].ActorMembershipID != "m-alice" {
		t.Fatalf("member rename entry = %+v", e[4])
	}
}

func TestTenantBootstrapAuditFailureRollsBack(t *testing.T) {
	svc, _ := newAudited(t, &audittest.Recorder{Err: errors.New("audit down")})
	if _, err := svc.Create(context.Background(), ops, newTenant("initech", "Initech")); err == nil {
		t.Fatal("Create() succeeded without its audit entry")
	}
}

func TestRefusedTenantChangesAreNotAudited(t *testing.T) {
	rec := &audittest.Recorder{}
	svc, store := newAudited(t, rec)
	ctx := context.Background()
	_, _ = svc.Create(ctx, ops, newTenant("acme", "Duplicate"))
	_, _ = svc.Reactivate(ctx, ops, acmeID) // already active
	store.failStep = "assign:new:m-admin:r-admin"
	_, _ = svc.Create(ctx, ops, newTenant("initech", "Initech"))
	if n := len(rec.Entries()); n != 0 {
		t.Fatalf("refused changes were audited: %v", rec.Events())
	}
}
