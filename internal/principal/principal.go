// Package principal describes the authenticated caller.
//
// A Principal is built only from verified authentication state: the Phase 4
// token verifier and the Phase 6 middleware create it and store it in the
// request context. Services read the tenant from the Principal and never
// from request input, which is how tenant context stays trustworthy.
package principal

import (
	"context"

	"github.com/sakibcoolz/USI/internal/apperr"
)

// Principal is the verified caller of one request. The zero value is an
// unauthenticated caller.
type Principal struct {
	// UserID is the global identity.
	UserID string
	// TenantID and MembershipID are set for tenant principals.
	TenantID     string
	MembershipID string
	// PlatformAdmin is set for platform principals, whose authority comes
	// from platform_admins rather than tenant roles (ADR 0003).
	PlatformAdmin bool
	// SessionID is the verified session behind the access token: a tenant
	// session for tenant principals, a platform session otherwise.
	SessionID string

	permissions map[string]struct{}
}

// ForTenant returns a principal acting in one tenant with the given
// effective permissions.
func ForTenant(userID, tenantID, membershipID string, permissions ...string) Principal {
	set := make(map[string]struct{}, len(permissions))
	for _, p := range permissions {
		set[p] = struct{}{}
	}
	return Principal{UserID: userID, TenantID: tenantID, MembershipID: membershipID, permissions: set}
}

// ForPlatformAdmin returns a platform principal. It carries no tenant.
func ForPlatformAdmin(userID string) Principal {
	return Principal{UserID: userID, PlatformAdmin: true}
}

// Authenticated reports whether the principal has a verified identity.
func (p Principal) Authenticated() bool { return p.UserID != "" }

// Has reports whether a tenant principal holds permission.
func (p Principal) Has(permission string) bool {
	_, ok := p.permissions[permission]
	return ok
}

// RequireTenant returns nil when the principal is a tenant member holding
// permission. It returns ErrUnauthenticated for an anonymous caller and
// ErrPermissionDenied for an authenticated caller without a tenant (a
// platform administrator) or without the permission.
func (p Principal) RequireTenant(permission string) error {
	if !p.Authenticated() {
		return apperr.ErrUnauthenticated
	}
	if p.TenantID == "" || p.MembershipID == "" || !p.Has(permission) {
		return apperr.ErrPermissionDenied
	}
	return nil
}

// RequireTenantSession returns nil for any authenticated tenant member,
// whatever their permissions. Logout uses it.
func (p Principal) RequireTenantSession() error {
	if !p.Authenticated() {
		return apperr.ErrUnauthenticated
	}
	if p.TenantID == "" || p.MembershipID == "" || p.SessionID == "" {
		return apperr.ErrPermissionDenied
	}
	return nil
}

// RequirePlatformAdmin returns nil for a platform administrator,
// ErrUnauthenticated for an anonymous caller and ErrPermissionDenied for
// anyone else, including every tenant principal.
func (p Principal) RequirePlatformAdmin() error {
	if !p.Authenticated() {
		return apperr.ErrUnauthenticated
	}
	if !p.PlatformAdmin {
		return apperr.ErrPermissionDenied
	}
	return nil
}

type ctxKey struct{}

// WithContext stores p in ctx.
func WithContext(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// FromContext returns the principal stored in ctx, or the zero
// (unauthenticated) Principal.
func FromContext(ctx context.Context) Principal {
	p, _ := ctx.Value(ctxKey{}).(Principal)
	return p
}
