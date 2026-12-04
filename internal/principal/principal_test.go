package principal_test

import (
	"context"
	"errors"
	"testing"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/principal"
)

func TestRequireTenant(t *testing.T) {
	tests := []struct {
		name string
		p    principal.Principal
		want error
	}{
		{name: "anonymous", p: principal.Principal{}, want: apperr.ErrUnauthenticated},
		{name: "platform admin has no tenant", p: principal.ForPlatformAdmin("u1"), want: apperr.ErrPermissionDenied},
		{name: "member without permission", p: principal.ForTenant("u1", "t1", "m1", "user:read"), want: apperr.ErrPermissionDenied},
		{name: "member with permission", p: principal.ForTenant("u1", "t1", "m1", "user:list")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.p.RequireTenant("user:list"); !errors.Is(err, tt.want) && !(tt.want == nil && err == nil) {
				t.Fatalf("RequireTenant() = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestRequirePlatformAdmin(t *testing.T) {
	tests := []struct {
		name string
		p    principal.Principal
		want error
	}{
		{name: "anonymous", p: principal.Principal{}, want: apperr.ErrUnauthenticated},
		{name: "tenant member with every permission", p: principal.ForTenant("u1", "t1", "m1", "tenant:read", "tenant:update"), want: apperr.ErrPermissionDenied},
		{name: "platform admin", p: principal.ForPlatformAdmin("u1")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.p.RequirePlatformAdmin(); !errors.Is(err, tt.want) && !(tt.want == nil && err == nil) {
				t.Fatalf("RequirePlatformAdmin() = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestContextRoundTrip(t *testing.T) {
	if p := principal.FromContext(context.Background()); p.Authenticated() {
		t.Fatal("empty context yields an authenticated principal")
	}
	want := principal.ForTenant("u1", "t1", "m1", "user:read")
	got := principal.FromContext(principal.WithContext(context.Background(), want))
	if got.UserID != "u1" || got.TenantID != "t1" || !got.Has("user:read") {
		t.Fatalf("FromContext() = %+v", got)
	}
}

func TestRequireTenantSession(t *testing.T) {
	member := principal.ForTenant("u1", "t1", "m1")
	member.SessionID = "s1"
	ops := principal.ForPlatformAdmin("u2")
	ops.SessionID = "s2"
	tests := []struct {
		name string
		p    principal.Principal
		want error
	}{
		{name: "anonymous", p: principal.Principal{}, want: apperr.ErrUnauthenticated},
		{name: "platform admin", p: ops, want: apperr.ErrPermissionDenied},
		{name: "member without session", p: principal.ForTenant("u1", "t1", "m1"), want: apperr.ErrPermissionDenied},
		{name: "member with no permissions", p: member},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.p.RequireTenantSession(); !errors.Is(err, tt.want) && !(tt.want == nil && err == nil) {
				t.Fatalf("RequireTenantSession() = %v, want %v", err, tt.want)
			}
		})
	}
}
