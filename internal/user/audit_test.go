package user

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sakibcoolz/USI/internal/audit"
	"github.com/sakibcoolz/USI/internal/audit/audittest"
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

func TestMembershipChangesAreAudited(t *testing.T) {
	rec := &audittest.Recorder{}
	svc, _ := newAudited(t, rec)
	ctx := context.Background()
	p := admin(all...)
	const pw = "correct-horse-battery"

	created, err := svc.Create(ctx, p, CreateInput{Email: "dana@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(ctx, p, CreateInput{Email: "existing@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateStatus(ctx, p, memberID, StatusInactive); err != nil {
		t.Fatal(err)
	}
	if err := svc.Remove(ctx, p, memberID); err != nil {
		t.Fatal(err)
	}

	// A new identity records user.created; linking an existing one does not.
	want := []string{audit.UserCreated, audit.MembershipCreated, audit.MembershipCreated, audit.MembershipUpdated, audit.MembershipDeleted}
	if got := rec.Events(); !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	e := rec.Entries()
	if e[0].TargetType != audit.TargetUser || e[0].TargetID != created.UserID {
		t.Fatalf("user.created = %+v", e[0])
	}
	if e[1].TargetType != audit.TargetMembership || e[1].TargetID != created.ID || e[1].Metadata["user_id"] != created.UserID {
		t.Fatalf("membership.created = %+v", e[1])
	}
	if e[3].TargetID != memberID || e[3].Metadata["status"] != StatusInactive || e[4].TargetID != memberID {
		t.Fatalf("update/delete entries = %+v %+v", e[3], e[4])
	}
	for _, entry := range e {
		if entry.TenantID != tenantA || entry.ActorMembershipID != "m-admin" {
			t.Fatalf("entry = %+v; want the principal's tenant and membership", entry)
		}
		dump := fmt.Sprintf("%#v", entry)
		if strings.Contains(dump, pw) || strings.Contains(dump, "hash") {
			t.Fatalf("entry holds a credential: %s", dump)
		}
	}
}

func TestMembershipAuditFailureFailsTheChange(t *testing.T) {
	svc, _ := newAudited(t, &audittest.Recorder{Err: errors.New("audit down")})
	ctx := context.Background()
	if _, err := svc.Create(ctx, admin(all...), CreateInput{Email: "dana@example.com", Password: "correct-horse-battery"}); err == nil {
		t.Fatal("Create() succeeded without its audit entry")
	}
	if err := svc.Remove(ctx, admin(all...), memberID); err == nil {
		t.Fatal("Remove() succeeded without its audit entry")
	}
}

func TestRefusedMembershipChangesAreNotAudited(t *testing.T) {
	rec := &audittest.Recorder{}
	svc, store := newAudited(t, rec)
	store.lastAdmin = map[string]bool{memberID: true}
	ctx := context.Background()
	_, _ = svc.Create(ctx, admin(), CreateInput{Email: "dana@example.com", Password: "correct-horse-battery"})
	_, _ = svc.Create(ctx, admin(all...), CreateInput{Email: "not-an-email", Password: "correct-horse-battery"})
	_ = svc.Remove(ctx, admin(all...), memberID)
	_, _ = svc.UpdateStatus(ctx, admin(all...), "not-a-uuid", StatusInactive)
	if n := len(rec.Entries()); n != 0 {
		t.Fatalf("refused changes were audited: %v", rec.Events())
	}
}
