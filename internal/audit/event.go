package audit

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/principal"
)

// Event names (docs/events.md).
const (
	LoginSucceeded   = "auth.login.succeeded"
	LoginFailed      = "auth.login.failed"
	SessionRefreshed = "auth.session.refreshed"
	SessionRevoked   = "auth.session.revoked"

	TenantCreated = "tenant.created"
	TenantUpdated = "tenant.updated"

	UserCreated       = "user.created"
	MembershipCreated = "membership.created"
	MembershipUpdated = "membership.updated"
	MembershipDeleted = "membership.deleted"

	RoleCreated           = "role.created"
	RoleUpdated           = "role.updated"
	RoleDeleted           = "role.deleted"
	RolePermissionGranted = "role.permission_granted"
	RolePermissionRevoked = "role.permission_revoked"
	MemberRoleAssigned    = "member.role_assigned"
	MemberRoleRevoked     = "member.role_revoked"
)

// Target types.
const (
	TargetTenant     = "tenant"
	TargetUser       = "user"
	TargetMembership = "membership"
	TargetRole       = "role"
	TargetSession    = "session"
)

// Outcomes.
const (
	Success = "success"
	Failure = "failure"
)

// SchemaVersion is the version of Entry.Metadata written by this code.
const SchemaVersion = 1

// Metadata is safe structured context. Values must be identifiers, keys,
// statuses or field names, never credentials or personal data.
type Metadata map[string]any

// Entry is one audit record to write. TenantID is empty for platform-level
// events. The request ID comes from the context.
type Entry struct {
	TenantID          string
	Event             string
	ActorUserID       string
	ActorMembershipID string
	TargetType        string
	TargetID          string
	Outcome           string
	Metadata          Metadata
}

// Writer records audit entries inside the caller's transaction, so a
// rolled-back change leaves no success entry and a failed write rolls the
// change back.
type Writer interface {
	Record(ctx context.Context, ex database.Executor, e Entry) error
}

// ByPrincipal returns a successful entry acting as p in p's tenant.
func ByPrincipal(p principal.Principal, event, targetType, targetID string, md Metadata) Entry {
	return Entry{
		TenantID: p.TenantID, Event: event,
		ActorUserID: p.UserID, ActorMembershipID: p.MembershipID,
		TargetType: targetType, TargetID: targetID, Outcome: Success, Metadata: md,
	}
}

// ByPlatformAdmin returns a successful entry acting as platform
// administrator p on tenantID's history.
func ByPlatformAdmin(p principal.Principal, tenantID, event, targetType, targetID string, md Metadata) Entry {
	return Entry{
		TenantID: tenantID, Event: event, ActorUserID: p.UserID,
		TargetType: targetType, TargetID: targetID, Outcome: Success, Metadata: md,
	}
}

var eventPattern = regexp.MustCompile(`^[a-z_]+(\.[a-z_]+)+$`)

// forbiddenKeyParts reject metadata keys that suggest a credential. This is
// a guard against mistakes; callers must not pass secrets at all.
var forbiddenKeyParts = []string{"password", "secret", "token", "hash", "authorization", "credential", "cookie"}

// Validate rejects malformed entries and metadata that looks like it holds
// a credential. It is a programming error, so it is never shown to clients.
func (e Entry) Validate() error {
	switch {
	case !eventPattern.MatchString(e.Event):
		return fmt.Errorf("audit: invalid event %q", e.Event)
	case e.Outcome != Success && e.Outcome != Failure:
		return fmt.Errorf("audit: invalid outcome %q", e.Outcome)
	case (e.TargetType == "") != (e.TargetID == ""):
		return fmt.Errorf("audit: %s: target type and ID must be set together", e.Event)
	case e.ActorMembershipID != "" && e.TenantID == "":
		return fmt.Errorf("audit: %s: an acting membership needs a tenant", e.Event)
	}
	return checkMetadata(e.Event, e.Metadata)
}

func checkMetadata(event string, md map[string]any) error {
	for k, v := range md {
		lk := strings.ToLower(k)
		for _, part := range forbiddenKeyParts {
			if strings.Contains(lk, part) {
				return fmt.Errorf("audit: %s: metadata key %q is not allowed", event, k)
			}
		}
		switch val := v.(type) {
		case string, bool, int, int64, nil, []string:
		case map[string]any:
			if err := checkMetadata(event, val); err != nil {
				return err
			}
		default:
			return fmt.Errorf("audit: %s: metadata %q has unsupported type %T", event, k, v)
		}
	}
	return nil
}

// Log is a stored audit entry.
type Log struct {
	ID                string
	Event             string
	SchemaVersion     int
	ActorUserID       *string
	ActorMembershipID *string
	TargetType        *string
	TargetID          *string
	RequestID         *string
	Outcome           string
	Metadata          map[string]any
	CreatedAt         time.Time
}

// Filter narrows a tenant's audit history. Empty fields do not filter.
type Filter struct {
	Event       string
	ActorUserID string
	TargetType  string
	TargetID    string
	Since       *time.Time
	Until       *time.Time
}
