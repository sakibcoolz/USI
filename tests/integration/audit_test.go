//go:build integration

package integration

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/platform/httpx"
	"github.com/sakibcoolz/USI/internal/ratelimit"
	"github.com/sakibcoolz/USI/internal/session"
)

type auditDTO struct {
	ID                string         `json:"id"`
	Event             string         `json:"event"`
	SchemaVersion     int            `json:"schema_version"`
	ActorUserID       *string        `json:"actor_user_id"`
	ActorMembershipID *string        `json:"actor_membership_id"`
	TargetType        *string        `json:"target_type"`
	TargetID          *string        `json:"target_id"`
	RequestID         *string        `json:"request_id"`
	Outcome           string         `json:"outcome"`
	Metadata          map[string]any `json:"metadata"`
	CreatedAt         time.Time      `json:"created_at"`
}

type auditPage struct {
	Data []auditDTO `json:"data"`
	Meta struct {
		NextCursor *string `json:"next_cursor"`
	} `json:"meta"`
}

func (a *authAPI) auditLogs(bearer, query string) auditPage {
	a.t.Helper()
	res := a.must(http.StatusOK, http.MethodGet, "/api/v1/audit-logs?"+query, bearer, nil)
	return decode[auditPage](a.t, res.Body)
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// TestAuditTrailThroughTheAPI drives real changes and reads them back: who
// acted, on what, in which tenant, with the request that caused it.
func TestAuditTrailThroughTheAPI(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	aliceLogin := a.login("acme", "alice@example.com")
	alice := aliceLogin.AccessToken

	create := a.must(http.StatusCreated, http.MethodPost, "/api/v1/roles", alice, map[string]any{"name": "Auditors"})
	roleID := decode[struct{ ID string }](t, create.Data).ID
	grant := a.must(http.StatusCreated, http.MethodPost, "/api/v1/roles/"+roleID+"/permissions", alice, map[string]any{"permission": "audit:list"})
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/users/"+memberBobAcme+"/roles", alice, map[string]any{"role_id": roleID})
	a.must(http.StatusOK, http.MethodPatch, "/api/v1/users/"+memberBobAcme, alice, map[string]any{"status": "inactive"})
	a.must(http.StatusOK, http.MethodPatch, "/api/v1/users/"+memberBobAcme, alice, map[string]any{"status": "active"})
	// A failed login by a member is recorded in that tenant.
	a.expect(a.do(http.MethodPost, "/api/v1/auth/login", "", map[string]any{"tenant_code": "acme", "email": "bob@example.com", "password": "wrong-password"}),
		http.StatusUnauthorized, "invalid_credentials")
	// Failed logins that name no member of acme are not.
	a.expect(a.do(http.MethodPost, "/api/v1/auth/login", "", map[string]any{"tenant_code": "acme", "email": "carol@example.com", "password": "wrong-password"}),
		http.StatusUnauthorized, "invalid_credentials")
	a.expect(a.do(http.MethodPost, "/api/v1/auth/login", "", map[string]any{"tenant_code": "acme", "email": "nobody@example.com", "password": "wrong-password"}),
		http.StatusUnauthorized, "invalid_credentials")

	page := a.auditLogs(alice, "page_size=100")
	var events []string
	for _, e := range page.Data {
		events = append(events, e.Event)
	}
	want := []string{"auth.login.failed", "membership.updated", "membership.updated", "member.role_assigned",
		"role.permission_granted", "role.created", "auth.login.succeeded", "role.created"}
	if !slices.Equal(events, want) {
		t.Fatalf("acme history = %v\nwant %v", events, want)
	}
	for i := 1; i < len(page.Data); i++ {
		if page.Data[i].CreatedAt.After(page.Data[i-1].CreatedAt) {
			t.Fatal("history is not newest first")
		}
	}

	byEvent := map[string]auditDTO{}
	for _, e := range page.Data {
		if _, seen := byEvent[e.Event]; !seen {
			byEvent[e.Event] = e
		}
	}
	login := byEvent["auth.login.succeeded"]
	if str(login.ActorUserID) != userAlice || str(login.ActorMembershipID) != memberAliceAcme ||
		str(login.TargetType) != "session" || str(login.TargetID) != aliceLogin.SessionID || login.Outcome != "success" {
		t.Fatalf("login entry = %+v", login)
	}
	failed := byEvent["auth.login.failed"]
	if str(failed.ActorUserID) != userBob || str(failed.ActorMembershipID) != memberBobAcme || failed.Outcome != "failure" || failed.TargetType != nil {
		t.Fatalf("failed login entry = %+v", failed)
	}
	granted := byEvent["role.permission_granted"]
	if str(granted.TargetID) != roleID || granted.Metadata["permission"] != "audit:list" ||
		str(granted.ActorMembershipID) != memberAliceAcme || granted.SchemaVersion != 1 {
		t.Fatalf("grant entry = %+v", granted)
	}
	// The entry carries the request ID the client saw.
	if rid := grant.Header.Get(httpx.HeaderRequestID); rid == "" || str(granted.RequestID) != rid {
		t.Fatalf("grant request_id = %q, response header = %q", str(granted.RequestID), rid)
	}

	// Filters.
	for query, wantEvents := range map[string][]string{
		"event=membership.updated":                          {"membership.updated", "membership.updated"},
		"target_type=role&target_id=" + roleID:              {"role.permission_granted", "role.created"},
		"target_type=membership&target_id=" + memberBobAcme: {"membership.updated", "membership.updated", "member.role_assigned"},
		"actor_user_id=" + userBob:                          {"auth.login.failed"},
		"event=tenant.created":                              nil,
		"until=2026-01-02T00:00:00Z":                        {"role.created"}, // the seeded entry
	} {
		var got []string
		for _, e := range a.auditLogs(alice, query).Data {
			got = append(got, e.Event)
		}
		if !slices.Equal(got, wantEvents) {
			t.Errorf("?%s = %v, want %v", query, got, wantEvents)
		}
	}
	since := url.QueryEscape(login.CreatedAt.Format(time.RFC3339Nano))
	if n := len(a.auditLogs(alice, "since="+since).Data); n != 7 {
		t.Errorf("since the login: %d entries, want 7", n)
	}

	// Keyset pages walk the same history without gaps or repeats.
	var walked []string
	q := "page_size=3"
	for range 10 {
		p := a.auditLogs(alice, q)
		for _, e := range p.Data {
			walked = append(walked, e.ID)
		}
		if p.Meta.NextCursor == nil {
			break
		}
		q = "page_size=3&cursor=" + *p.Meta.NextCursor
	}
	var all []string
	for _, e := range page.Data {
		all = append(all, e.ID)
	}
	if !slices.Equal(walked, all) {
		t.Fatalf("paged ids = %v\nwant %v", walked, all)
	}

	// One entry by ID; another tenant's entry is not found.
	one := decode[auditDTO](t, a.must(http.StatusOK, http.MethodGet, "/api/v1/audit-logs/"+granted.ID, alice, nil).Data)
	if one.ID != granted.ID || one.Event != granted.Event {
		t.Fatalf("GET one = %+v", one)
	}
	a.expect(a.do(http.MethodGet, "/api/v1/audit-logs/"+auditGlobex, alice, nil), http.StatusNotFound, "resource_not_found")

	// Globex history holds none of this, although alice is a globex member.
	carol := a.login("globex", "carol@example.com").AccessToken
	for _, e := range a.auditLogs(carol, "page_size=100").Data {
		if e.ID != auditGlobex && !(e.Event == "auth.login.succeeded" && str(e.ActorUserID) == userCarol) {
			t.Fatalf("globex history contains %+v", e)
		}
	}

	// Validation.
	for _, query := range []string{"event=Bad", "actor_user_id=x", "target_type=widget", "target_id=x", "since=yesterday",
		"since=2026-02-01T00:00:00Z&until=2026-01-01T00:00:00Z", "page_size=101"} {
		a.expect(a.do(http.MethodGet, "/api/v1/audit-logs?"+query, alice, nil), http.StatusUnprocessableEntity, "validation_failed")
	}
}

// TestAuditLogsHoldNoCredentials scans every stored audit row after a run
// of credential-bearing requests.
func TestAuditLogsHoldNoCredentials(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	login := a.login("acme", "alice@example.com")
	refreshed := a.must(http.StatusOK, http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": login.RefreshToken})
	next := decode[tokenBody](t, refreshed.Data)
	a.must(http.StatusOK, http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": next.RefreshToken})
	// Reuse of the consumed token revokes the session.
	a.expect(a.do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": login.RefreshToken}), http.StatusUnauthorized, "session_revoked")
	other := a.login("acme", "alice@example.com")
	const newPassword = "member-password-123"
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/users", other.AccessToken, map[string]any{"email": "erin@example.com", "password": newPassword})
	a.must(http.StatusNoContent, http.MethodPost, "/api/v1/auth/logout", other.AccessToken, nil)
	ops := a.platformLogin("ops@example.com")
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/platform/tenants", ops.AccessToken,
		map[string]any{"code": "initech", "name": "Initech", "admin": map[string]any{"email": "root@initech.example", "password": newPassword}})
	a.do(http.MethodPost, "/api/v1/auth/login", "", map[string]any{"tenant_code": "acme", "email": "alice@example.com", "password": "typo-" + devPassword})

	var dump string
	if err := a.db.QueryRowContext(context.Background(), `SELECT string_agg(to_jsonb(a)::text, E'\n') FROM audit_logs a`).Scan(&dump); err != nil {
		t.Fatal(err)
	}
	var hashes []string
	rows, err := a.db.QueryContext(context.Background(), `SELECT password_hash FROM users`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, h)
	}
	secrets := append([]string{devPassword, newPassword, login.AccessToken, login.RefreshToken, next.AccessToken, next.RefreshToken,
		other.AccessToken, other.RefreshToken, ops.AccessToken, ops.RefreshToken, "$2a$", "$2b$"}, hashes...)
	for _, s := range secrets {
		if strings.Contains(dump, s) {
			t.Fatalf("audit_logs contains a credential (%.12s...)", s)
		}
	}
	for _, event := range []string{"auth.session.refreshed", "auth.session.revoked", "user.created", "membership.created", "tenant.created", "auth.login.failed"} {
		if !strings.Contains(dump, `"event": "`+event+`"`) {
			t.Errorf("no %s entry was written", event)
		}
	}
}

// TestRolledBackChangesLeaveNoSuccessEvent: a change that fails after it
// has started leaves no success entry, and a failed audit write undoes the
// change it describes.
func TestRolledBackChangesLeaveNoSuccessEvent(t *testing.T) {
	a := newAuthAPI(t, seededDB(t), time.Now)
	ops := a.platformLogin("ops@example.com").AccessToken
	alice := a.login("acme", "alice@example.com").AccessToken
	count := func(query string, args ...any) int {
		var n int
		if err := a.db.QueryRowContext(context.Background(), query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Tenant bootstrap fails at its last data step (the role assignment),
	// after the tenant, role and membership rows were written.
	a.exec(`ALTER TABLE user_roles ADD CONSTRAINT test_block_assignments CHECK (false) NOT VALID`)
	res := a.do(http.MethodPost, "/api/v1/platform/tenants", ops,
		map[string]any{"code": "initech", "name": "Initech", "admin": map[string]any{"email": "root@initech.example", "password": "initech-password-1"}})
	a.expect(res, http.StatusInternalServerError, "internal_error")
	a.exec(`ALTER TABLE user_roles DROP CONSTRAINT test_block_assignments`)
	if n := count(`SELECT count(*) FROM tenants WHERE code = 'initech'`); n != 0 {
		t.Fatalf("rolled-back bootstrap left %d tenants", n)
	}
	if n := count(`SELECT count(*) FROM audit_logs WHERE event = 'tenant.created'`); n != 0 {
		t.Fatalf("rolled-back bootstrap left %d tenant.created entries", n)
	}

	// Adding a member fails after the new identity row was written. Every
	// row an audit entry would reference already exists, so only the
	// transaction keeps a premature user.created entry out.
	a.exec(`ALTER TABLE tenant_users ADD CONSTRAINT test_block_members CHECK (false) NOT VALID`)
	a.expect(a.do(http.MethodPost, "/api/v1/users", alice, map[string]any{"email": "ghost@example.com", "password": "ghost-password-1"}),
		http.StatusInternalServerError, "internal_error")
	a.exec(`ALTER TABLE tenant_users DROP CONSTRAINT test_block_members`)
	if n := count(`SELECT count(*) FROM users WHERE email = 'ghost@example.com'`); n != 0 {
		t.Fatal("a rolled-back member addition left its identity")
	}
	if n := count(`SELECT count(*) FROM audit_logs WHERE event IN ('user.created', 'membership.created') AND NOT metadata ? 'seed'`); n != 0 {
		t.Fatalf("a rolled-back member addition left %d success entries", n)
	}

	// A failed audit write rolls back the role it describes.
	a.exec(`ALTER TABLE audit_logs ADD CONSTRAINT test_block_role_created CHECK (event <> 'role.created') NOT VALID`)
	a.expect(a.do(http.MethodPost, "/api/v1/roles", alice, map[string]any{"name": "Ghost"}), http.StatusInternalServerError, "internal_error")
	a.exec(`ALTER TABLE audit_logs DROP CONSTRAINT test_block_role_created`)
	if n := count(`SELECT count(*) FROM roles WHERE name = 'Ghost'`); n != 0 {
		t.Fatal("a role was created without its audit entry")
	}

	// The same holds for a login: no session without its entry.
	before := count(`SELECT count(*) FROM sessions`)
	a.exec(`ALTER TABLE audit_logs ADD CONSTRAINT test_block_login CHECK (event <> 'auth.login.succeeded') NOT VALID`)
	a.expect(a.do(http.MethodPost, "/api/v1/auth/login", "", map[string]any{"tenant_code": "acme", "email": "bob@example.com", "password": devPassword}),
		http.StatusInternalServerError, "internal_error")
	a.exec(`ALTER TABLE audit_logs DROP CONSTRAINT test_block_login`)
	if after := count(`SELECT count(*) FROM sessions`); after != before {
		t.Fatalf("sessions %d -> %d; a login committed without its audit entry", before, after)
	}

	// With the faults removed the same requests succeed and are recorded.
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/roles", alice, map[string]any{"name": "Ghost"})
	if n := count(`SELECT count(*) FROM audit_logs WHERE event = 'role.created' AND tenant_id = $1 AND metadata = '{}'::jsonb`, tenantAcme); n != 1 {
		t.Fatalf("role.created entries = %d, want 1", n)
	}
}

// TestRevokedPermissionStopsOnASecondReplica: two replicas with their own
// permission caches share one database. A revocation through one is
// enforced by the other on its next request.
func TestRevokedPermissionStopsOnASecondReplica(t *testing.T) {
	db := seededDB(t)
	one := newReplica(t, db, time.Now, replicaOptions{cacheSize: 100})
	two := newReplica(t, db, time.Now, replicaOptions{cacheSize: 100})
	alice := one.login("acme", "alice@example.com").AccessToken
	bob := one.login("acme", "bob@example.com").AccessToken

	// Warm both caches with bob's viewer permissions (role:list, role:read).
	for range 3 {
		one.must(http.StatusOK, http.MethodGet, "/api/v1/roles", bob, nil)
		two.must(http.StatusOK, http.MethodGet, "/api/v1/roles", bob, nil)
	}

	one.must(http.StatusNoContent, http.MethodDelete, "/api/v1/roles/"+roleAcmeViewer+"/permissions/role:list", alice, nil)
	two.expect(two.do(http.MethodGet, "/api/v1/roles", bob, nil), http.StatusForbidden, "permission_denied")
	one.expect(one.do(http.MethodGet, "/api/v1/roles", bob, nil), http.StatusForbidden, "permission_denied")
	// Permissions the change did not touch still work.
	two.must(http.StatusOK, http.MethodGet, "/api/v1/roles/"+roleAcmeViewer, bob, nil)

	// A grant through the second replica takes effect on the first.
	two.must(http.StatusCreated, http.MethodPost, "/api/v1/roles/"+roleAcmeViewer+"/permissions", alice, map[string]any{"permission": "role:list"})
	one.must(http.StatusOK, http.MethodGet, "/api/v1/roles", bob, nil)

	// A change in another tenant leaves acme's decisions alone, and an
	// unassignment through one replica is enforced by the other.
	carol := two.login("globex", "carol@example.com").AccessToken
	two.must(http.StatusCreated, http.MethodPost, "/api/v1/roles", carol, map[string]any{"name": "globex-only"})
	one.must(http.StatusOK, http.MethodGet, "/api/v1/roles", bob, nil)
	two.must(http.StatusNoContent, http.MethodDelete, "/api/v1/users/"+memberBobAcme+"/roles/"+roleAcmeViewer, alice, nil)
	one.expect(one.do(http.MethodGet, "/api/v1/roles/"+roleAcmeViewer, bob, nil), http.StatusForbidden, "permission_denied")
}

// TestRateLimitsAreSharedAcrossReplicas: attempts through either replica
// count against one PostgreSQL counter.
func TestRateLimitsAreSharedAcrossReplicas(t *testing.T) {
	db := seededDB(t)
	limiter, err := ratelimit.New(database.SQLPool{DB: db})
	if err != nil {
		t.Fatal(err)
	}
	limits := &session.Limits{
		Limiter:      limiter,
		LoginIP:      ratelimit.Rule{Name: "login_ip", Limit: 100, Window: time.Minute},
		LoginAccount: ratelimit.Rule{Name: "login_account", Limit: 3, Window: time.Minute},
		RefreshIP:    ratelimit.Rule{Name: "refresh_ip", Limit: 4, Window: time.Minute},
	}
	replicas := []*authAPI{
		newReplica(t, db, time.Now, replicaOptions{cacheSize: 10, limits: limits}),
		newReplica(t, db, time.Now, replicaOptions{cacheSize: 10, limits: limits}),
	}
	wrong := map[string]any{"tenant_code": "acme", "email": "bob@example.com", "password": "wrong-password"}
	for i := range 3 {
		replicas[i%2].expect(replicas[i%2].do(http.MethodPost, "/api/v1/auth/login", "", wrong), http.StatusUnauthorized, "invalid_credentials")
	}
	// The fourth attempt on the account is refused on either replica, even
	// with the right password, and the refusal says when to retry.
	for _, r := range replicas {
		res := r.do(http.MethodPost, "/api/v1/auth/login", "", map[string]any{"tenant_code": "ACME", "email": "Bob@Example.com", "password": devPassword})
		r.expect(res, http.StatusTooManyRequests, "rate_limited")
		if ra := res.Header.Get("Retry-After"); ra == "" || ra == "0" || len(ra) > 2 {
			t.Fatalf("Retry-After = %q, want 1..60 seconds", ra)
		}
	}
	// Other accounts are unaffected.
	replicas[1].login("acme", "alice@example.com")

	// The window rolls over: age the counter and bob can log in again.
	replicas[0].exec(`UPDATE rate_limits SET window_start = window_start - interval '1 hour' WHERE rule = 'login_account'`)
	replicas[0].login("acme", "bob@example.com")

	// Refresh is limited per address across replicas.
	for i := range 4 {
		replicas[i%2].expect(replicas[i%2].do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": "usi_rt_nope"}), http.StatusUnauthorized, "invalid_credentials")
	}
	replicas[0].expect(replicas[0].do(http.MethodPost, "/api/v1/auth/refresh", "", map[string]any{"refresh_token": "usi_rt_nope"}), http.StatusTooManyRequests, "rate_limited")

	// The table stores hashes only.
	var plain int
	if err := db.QueryRowContext(context.Background(), `
		SELECT count(*) FROM rate_limits
		WHERE position(convert_to('bob@example.com', 'UTF8') IN key_hash) > 0
		   OR position(convert_to('192.0.2.1', 'UTF8') IN key_hash) > 0`).Scan(&plain); err != nil {
		t.Fatal(err)
	}
	if plain != 0 {
		t.Fatal("rate_limits stores a raw key")
	}
}
