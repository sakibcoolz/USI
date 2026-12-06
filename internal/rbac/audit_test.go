package rbac

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/sakibcoolz/USI/internal/audit"
	"github.com/sakibcoolz/USI/internal/audit/audittest"
)

func TestMutationsAreAudited(t *testing.T) {
	rec := &audittest.Recorder{}
	pool := &fakePool{}
	svc, err := NewService(pool, newFakeStore(), rec)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p := adminOf(tenantA, allPerms...)

	r, err := svc.CreateRole(ctx, p, CreateRoleInput{Name: "Auditor"})
	if err != nil {
		t.Fatal(err)
	}
	name := "Auditors"
	steps := []func() error{
		func() error { _, err := svc.UpdateRole(ctx, p, r.ID, UpdateRoleInput{Name: &name}); return err },
		func() error { _, err := svc.Grant(ctx, p, r.ID, "user:list"); return err },
		func() error { _, err := svc.Assign(ctx, p, bob, r.ID); return err },
		func() error { return svc.Unassign(ctx, p, bob, r.ID) },
		func() error { return svc.Revoke(ctx, p, r.ID, "user:list") },
		func() error { return svc.DeleteRole(ctx, p, r.ID) },
	}
	for i, step := range steps {
		if err := step(); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}

	want := []string{audit.RoleCreated, audit.RoleUpdated, audit.RolePermissionGranted, audit.MemberRoleAssigned,
		audit.MemberRoleRevoked, audit.RolePermissionRevoked, audit.RoleDeleted}
	if got := rec.Events(); !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	// Every write ran in a transaction, with its audit entry inside it.
	if pool.txs != len(want) {
		t.Fatalf("transactions = %d, want %d", pool.txs, len(want))
	}
	entries := rec.Entries()
	for _, e := range entries {
		if e.TenantID != tenantA || e.ActorUserID != "u-admin" || e.ActorMembershipID != alice || e.Outcome != audit.Success {
			t.Fatalf("entry = %+v; want the principal's tenant and identity", e)
		}
	}
	checks := []struct {
		i          int
		targetType string
		targetID   string
		key, value string
	}{
		{2, audit.TargetRole, r.ID, "permission", "user:list"},
		{3, audit.TargetMembership, bob, "role_id", r.ID},
		{4, audit.TargetMembership, bob, "role_id", r.ID},
		{5, audit.TargetRole, r.ID, "permission", "user:list"},
	}
	for _, c := range checks {
		e := entries[c.i]
		if e.TargetType != c.targetType || e.TargetID != c.targetID || e.Metadata[c.key] != c.value {
			t.Errorf("%s entry = %+v", e.Event, e)
		}
	}
	if f, _ := entries[1].Metadata["fields"].([]string); !slices.Equal(f, []string{"name"}) {
		t.Errorf("role.updated fields = %v", entries[1].Metadata["fields"])
	}
}

func TestAuditFailureFailsTheMutation(t *testing.T) {
	rec := &audittest.Recorder{Err: errors.New("audit down")}
	svc, err := NewService(&fakePool{}, newFakeStore(), rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateRole(context.Background(), adminOf(tenantA, allPerms...), CreateRoleInput{Name: "X"}); err == nil {
		t.Fatal("CreateRole() succeeded although its audit entry failed")
	}
}

func TestRefusedMutationsAreNotAudited(t *testing.T) {
	rec := &audittest.Recorder{}
	svc, err := NewService(&fakePool{}, newFakeStore(), rec)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p := adminOf(tenantA, allPerms...)
	_, _ = svc.CreateRole(ctx, adminOf(tenantA), CreateRoleInput{Name: "X"}) // no permission
	_, _ = svc.CreateRole(ctx, p, CreateRoleInput{Name: ""})                 // invalid
	_, _ = svc.Grant(ctx, p, otherRole, "user:list")                         // foreign role
	_, _ = svc.Assign(ctx, p, carol, viewerRole)                             // foreign member
	if n := len(rec.Entries()); n != 0 {
		t.Fatalf("refused mutations were audited: %v", rec.Events())
	}
}
