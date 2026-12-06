package session

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/audit"
	"github.com/sakibcoolz/USI/internal/principal"
)

func TestLoginAuditsSuccessInTheSessionTransaction(t *testing.T) {
	h := newHarness(t)
	h.store.tenantLogin["acme|alice@example.com"] = activeLogin()

	got, err := h.svc.Login(context.Background(), LoginInput{TenantCode: "acme", Email: "alice@example.com", Password: goodPW})
	if err != nil {
		t.Fatal(err)
	}
	e := onlyEntry(t, h)
	want := audit.Entry{TenantID: tTenant, Event: audit.LoginSucceeded, ActorUserID: tUser, ActorMembershipID: tMember,
		TargetType: audit.TargetSession, TargetID: tSession, Outcome: audit.Success}
	if !sameEntry(e, want) || e.Metadata["scope"] != "tenant" {
		t.Fatalf("entry = %+v", e)
	}
	noSecrets(t, e, goodPW, got.RefreshToken, got.AccessToken)
	if h.pool.committed != 1 {
		t.Fatalf("committed = %d", h.pool.committed)
	}
}

func TestLoginFailsWhenTheAuditWriteFails(t *testing.T) {
	h := newHarness(t)
	h.store.tenantLogin["acme|alice@example.com"] = activeLogin()
	h.audit.Err = errors.New("audit down")

	got, err := h.svc.Login(context.Background(), LoginInput{TenantCode: "acme", Email: "alice@example.com", Password: goodPW})
	if err == nil || got.AccessToken != "" || got.RefreshToken != "" {
		t.Fatalf("Login() = %+v, %v; want no tokens and an error", got, err)
	}
	// The session insert ran in the same transaction, which rolled back.
	if h.pool.committed != 0 || h.pool.rolledBack != 1 {
		t.Fatalf("committed = %d rolledBack = %d", h.pool.committed, h.pool.rolledBack)
	}
}

func TestFailedLoginAuditPolicy(t *testing.T) {
	member := activeLogin()
	suspended := activeLogin()
	suspended.TenantActive = false
	outsider := activeLogin()
	outsider.MembershipID, outsider.MembershipActive = "", false

	tests := []struct {
		name     string
		login    *TenantLogin
		pw       string
		recorded bool
	}{
		{"wrong password of a member", &member, "wrong-password", true},
		{"member of a suspended tenant", &suspended, goodPW, true},
		{"identity without a membership", &outsider, goodPW, false},
		{"unknown email", nil, goodPW, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			if tt.login != nil {
				h.store.tenantLogin["acme|alice@example.com"] = *tt.login
			}
			_, err := h.svc.Login(context.Background(), LoginInput{TenantCode: "acme", Email: "alice@example.com", Password: tt.pw})
			if !errors.Is(err, apperr.ErrInvalidCredentials) {
				t.Fatalf("Login() = %v", err)
			}
			entries := h.audit.Entries()
			if !tt.recorded {
				if len(entries) != 0 {
					t.Fatalf("entries = %+v, want none", entries)
				}
				return
			}
			e := onlyEntry(t, h)
			want := audit.Entry{TenantID: tTenant, Event: audit.LoginFailed, ActorUserID: tUser, ActorMembershipID: tMember, Outcome: audit.Failure}
			if !sameEntry(e, want) {
				t.Fatalf("entry = %+v", e)
			}
			noSecrets(t, e, tt.pw)
		})
	}
}

func TestPlatformLoginAudit(t *testing.T) {
	h := newHarness(t)
	h.store.platformLogin["ops@example.com"] = PlatformLogin{UserID: tUser, PasswordHash: "hash:" + goodPW, UserActive: true, PlatformAdmin: true}
	h.store.platformLogin["alice@example.com"] = PlatformLogin{UserID: "u-alice", PasswordHash: "hash:" + goodPW, UserActive: true}
	ctx := context.Background()

	_, _ = h.svc.PlatformLogin(ctx, PlatformLoginInput{Email: "alice@example.com", Password: goodPW})
	_, _ = h.svc.PlatformLogin(ctx, PlatformLoginInput{Email: "nobody@example.com", Password: goodPW})
	if n := len(h.audit.Entries()); n != 0 {
		t.Fatalf("non-administrators were audited: %+v", h.audit.Entries())
	}
	_, _ = h.svc.PlatformLogin(ctx, PlatformLoginInput{Email: "ops@example.com", Password: "wrong-password"})
	if _, err := h.svc.PlatformLogin(ctx, PlatformLoginInput{Email: "ops@example.com", Password: goodPW}); err != nil {
		t.Fatal(err)
	}
	entries := h.audit.Entries()
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if !sameEntry(entries[0], audit.Entry{Event: audit.LoginFailed, ActorUserID: tUser, Outcome: audit.Failure}) ||
		!sameEntry(entries[1], audit.Entry{Event: audit.LoginSucceeded, ActorUserID: tUser, TargetType: audit.TargetSession, TargetID: tSession, Outcome: audit.Success}) {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestRefreshAudit(t *testing.T) {
	ctx := context.Background()

	h := newHarness(t)
	tok := h.seedRefresh(tenantRefreshPrefix, liveState())
	got, err := h.svc.Refresh(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	e := onlyEntry(t, h)
	if !sameEntry(e, audit.Entry{TenantID: tTenant, Event: audit.SessionRefreshed, ActorUserID: tUser, ActorMembershipID: tMember,
		TargetType: audit.TargetSession, TargetID: tSession, Outcome: audit.Success}) {
		t.Fatalf("entry = %+v", e)
	}
	noSecrets(t, e, tok, got.RefreshToken, got.AccessToken)

	// Reuse revokes and records why, and the record commits with the
	// revocation although the call fails.
	h = newHarness(t)
	st := liveState()
	st.Rotated = true
	if _, err := h.svc.Refresh(ctx, h.seedRefresh(tenantRefreshPrefix, st)); !errors.Is(err, apperr.ErrSessionRevoked) {
		t.Fatalf("Refresh(reused) = %v", err)
	}
	e = onlyEntry(t, h)
	if e.Event != audit.SessionRevoked || e.Metadata["reason"] != reasonRefreshReuse || h.pool.committed != 1 {
		t.Fatalf("entry = %+v committed = %d", e, h.pool.committed)
	}

	// A plain refusal changes nothing and records nothing.
	h = newHarness(t)
	st = liveState()
	st.SessionRevoked = true
	if _, err := h.svc.Refresh(ctx, h.seedRefresh(tenantRefreshPrefix, st)); !errors.Is(err, apperr.ErrSessionRevoked) {
		t.Fatalf("Refresh(revoked) = %v", err)
	}
	if n := len(h.audit.Entries()); n != 0 {
		t.Fatalf("entries = %+v", h.audit.Entries())
	}

	// A failed audit write keeps the old token: the rotation rolls back.
	h = newHarness(t)
	h.audit.Err = errors.New("audit down")
	if _, err := h.svc.Refresh(ctx, h.seedRefresh(tenantRefreshPrefix, liveState())); err == nil {
		t.Fatal("Refresh() succeeded without its audit entry")
	}
	if h.pool.committed != 0 {
		t.Fatalf("committed = %d", h.pool.committed)
	}
}

func TestLogoutAudit(t *testing.T) {
	h := newHarness(t)
	member := principal.ForTenant(tUser, tTenant, tMember)
	member.SessionID = tSession
	if err := h.svc.Logout(context.Background(), member); err != nil {
		t.Fatal(err)
	}
	ops := principal.ForPlatformAdmin(tUser)
	ops.SessionID = tSession
	if err := h.svc.PlatformLogout(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	entries := h.audit.Entries()
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if !sameEntry(entries[0], audit.Entry{TenantID: tTenant, Event: audit.SessionRevoked, ActorUserID: tUser, ActorMembershipID: tMember,
		TargetType: audit.TargetSession, TargetID: tSession, Outcome: audit.Success}) || entries[0].Metadata["reason"] != reasonLogout {
		t.Fatalf("tenant logout entry = %+v", entries[0])
	}
	if entries[1].TenantID != "" || entries[1].ActorMembershipID != "" || entries[1].Metadata["reason"] != reasonLogout {
		t.Fatalf("platform logout entry = %+v", entries[1])
	}
}

func onlyEntry(t *testing.T, h *harness) audit.Entry {
	t.Helper()
	entries := h.audit.Entries()
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want exactly one", entries)
	}
	return entries[0]
}

// sameEntry compares everything but metadata.
func sameEntry(got, want audit.Entry) bool {
	got.Metadata, want.Metadata = nil, nil
	return fmt.Sprint(got) == fmt.Sprint(want)
}

// noSecrets fails if any credential value appears anywhere in the entry.
func noSecrets(t *testing.T, e audit.Entry, secrets ...string) {
	t.Helper()
	dump := fmt.Sprintf("%#v", e)
	for _, s := range slices.DeleteFunc(secrets, func(s string) bool { return s == "" }) {
		if strings.Contains(dump, s) {
			t.Fatalf("audit entry contains a credential: %s", dump)
		}
	}
}
