package tenant

import (
	"context"
	"errors"
	"strings"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/audit"
	"github.com/sakibcoolz/USI/internal/auth"
	"github.com/sakibcoolz/USI/internal/ids"
	"github.com/sakibcoolz/USI/internal/pagination"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/principal"
	"github.com/sakibcoolz/USI/internal/user"
	"github.com/sakibcoolz/USI/internal/validate"
)

// Store is the persistence the service needs. Repository implements it.
type Store interface {
	Create(ctx context.Context, ex database.Executor, in CreateInput) (Tenant, error)
	Get(ctx context.Context, ex database.Executor, id string) (Tenant, error)
	List(ctx context.Context, ex database.Executor, f ListFilter, page pagination.Params) ([]Tenant, error)
	Rename(ctx context.Context, ex database.Executor, id, name string) (Tenant, error)
	Transition(ctx context.Context, ex database.Executor, id, from, to string) (Tenant, error)
	RevokeSessions(ctx context.Context, ex database.Executor, tenantID, reason string) error

	// Bootstrap steps (ADR 0005).
	user.IdentityStore
	CreateMembership(ctx context.Context, ex database.Executor, tenantID, userID string) (membershipID string, err error)
	CreateSystemRole(ctx context.Context, ex database.Executor, tenantID string) (roleID string, err error)
	AssignRole(ctx context.Context, ex database.Executor, tenantID, membershipID, roleID string) error
}

// Service owns tenant policy. Lifecycle operations require a platform
// administrator (ADR 0003); current-tenant operations act only on the
// principal's own tenant.
//
// Every successful change writes its audit entry, in the tenant's history,
// in the same transaction (ADR 0007).
type Service struct {
	pool   database.Pool
	store  Store
	hasher auth.Hasher
	audit  audit.Writer
}

// NewService returns a Service.
func NewService(pool database.Pool, store Store, hasher auth.Hasher, aw audit.Writer) (*Service, error) {
	if pool == nil || store == nil || hasher == nil || aw == nil {
		return nil, errors.New("tenant: NewService requires a pool, a store, a hasher and an audit writer")
	}
	return &Service{pool: pool, store: store, hasher: hasher, audit: aw}, nil
}

// entry attributes a tenant change to p: a platform administrator acts on
// the tenant from outside, a member from inside.
func entry(p principal.Principal, tenantID, event string, md audit.Metadata) audit.Entry {
	if p.PlatformAdmin {
		return audit.ByPlatformAdmin(p, tenantID, event, audit.TargetTenant, tenantID, md)
	}
	return audit.ByPrincipal(p, event, audit.TargetTenant, tenantID, md)
}

// Create creates an active tenant with its system administrator role and
// first administrator in one transaction (ADR 0005). Either everything
// exists afterwards or nothing does.
//
// The administrator identity is reused when the email already exists; its
// password then stays unchanged.
func (s *Service) Create(ctx context.Context, p principal.Principal, in CreateInput) (Tenant, error) {
	if err := p.RequirePlatformAdmin(); err != nil {
		return Tenant{}, err
	}
	in = in.normalized()
	if err := in.validate(); err != nil {
		return Tenant{}, err
	}
	// Hash outside the transaction: bcrypt is slow and needs no lock.
	hash, err := s.hasher.Hash(ctx, in.Admin.Password)
	if err != nil {
		return Tenant{}, err
	}
	var out Tenant
	err = s.pool.InTx(ctx, func(ex database.Executor) error {
		t, err := s.store.Create(ctx, ex, in)
		if err != nil {
			return err
		}
		roleID, err := s.store.CreateSystemRole(ctx, ex, t.ID)
		if err != nil {
			return err
		}
		userID, created, err := user.EnsureIdentity(ctx, ex, s.store, in.Admin.Email, hash)
		if err != nil {
			return err
		}
		membershipID, err := s.store.CreateMembership(ctx, ex, t.ID, userID)
		if err != nil {
			return err
		}
		if err := s.store.AssignRole(ctx, ex, t.ID, membershipID, roleID); err != nil {
			return err
		}
		out = t
		return s.audit.Record(ctx, ex, entry(p, t.ID, audit.TenantCreated, audit.Metadata{
			"code": t.Code, "system_role_id": roleID,
			"admin_user_id": userID, "admin_membership_id": membershipID, "admin_identity_created": created,
		}))
	})
	return out, err
}

// Get returns any tenant.
func (s *Service) Get(ctx context.Context, p principal.Principal, id string) (Tenant, error) {
	if err := p.RequirePlatformAdmin(); err != nil {
		return Tenant{}, err
	}
	if !ids.IsUUID(id) {
		return Tenant{}, apperr.ErrNotFound
	}
	return s.store.Get(ctx, s.pool, id)
}

// List returns one page of tenants and the cursor for the next page.
func (s *Service) List(ctx context.Context, p principal.Principal, f ListFilter, page pagination.Params) ([]Tenant, *string, error) {
	if err := p.RequirePlatformAdmin(); err != nil {
		return nil, nil, err
	}
	if err := f.validate(); err != nil {
		return nil, nil, err
	}
	rows, err := s.store.List(ctx, s.pool, f, page)
	if err != nil {
		return nil, nil, err
	}
	items, next := pagination.Trim(rows, page.Limit, func(t Tenant) pagination.Key {
		return pagination.Key{CreatedAt: t.CreatedAt, ID: t.ID}
	})
	return items, next, nil
}

// Rename renames any tenant.
func (s *Service) Rename(ctx context.Context, p principal.Principal, id, name string) (Tenant, error) {
	if err := p.RequirePlatformAdmin(); err != nil {
		return Tenant{}, err
	}
	return s.rename(ctx, p, id, name)
}

// Suspend suspends an active tenant and revokes all of its sessions in the
// same transaction. A suspended tenant returns apperr.ErrConflict.
func (s *Service) Suspend(ctx context.Context, p principal.Principal, id string) (Tenant, error) {
	if err := p.RequirePlatformAdmin(); err != nil {
		return Tenant{}, err
	}
	if !ids.IsUUID(id) {
		return Tenant{}, apperr.ErrNotFound
	}
	var out Tenant
	err := s.pool.InTx(ctx, func(ex database.Executor) error {
		t, err := s.store.Transition(ctx, ex, id, StatusActive, StatusSuspended)
		if err != nil {
			return err
		}
		if err := s.store.RevokeSessions(ctx, ex, id, "tenant_suspended"); err != nil {
			return err
		}
		out = t
		return s.audit.Record(ctx, ex, entry(p, id, audit.TenantUpdated, audit.Metadata{"status": StatusSuspended}))
	})
	return out, err
}

// Reactivate reactivates a suspended tenant. An active tenant returns
// apperr.ErrConflict. Sessions revoked by suspension stay revoked.
func (s *Service) Reactivate(ctx context.Context, p principal.Principal, id string) (Tenant, error) {
	if err := p.RequirePlatformAdmin(); err != nil {
		return Tenant{}, err
	}
	if !ids.IsUUID(id) {
		return Tenant{}, apperr.ErrNotFound
	}
	var out Tenant
	err := s.pool.InTx(ctx, func(ex database.Executor) error {
		t, err := s.store.Transition(ctx, ex, id, StatusSuspended, StatusActive)
		if err != nil {
			return err
		}
		out = t
		return s.audit.Record(ctx, ex, entry(p, id, audit.TenantUpdated, audit.Metadata{"status": StatusActive}))
	})
	return out, err
}

// GetCurrent returns the principal's own tenant.
func (s *Service) GetCurrent(ctx context.Context, p principal.Principal) (Tenant, error) {
	if err := p.RequireTenant("tenant:read"); err != nil {
		return Tenant{}, err
	}
	return s.store.Get(ctx, s.pool, p.TenantID)
}

// RenameCurrent renames the principal's own tenant.
func (s *Service) RenameCurrent(ctx context.Context, p principal.Principal, name string) (Tenant, error) {
	if err := p.RequireTenant("tenant:update"); err != nil {
		return Tenant{}, err
	}
	return s.rename(ctx, p, p.TenantID, name)
}

func (s *Service) rename(ctx context.Context, p principal.Principal, id, name string) (Tenant, error) {
	if !ids.IsUUID(id) {
		return Tenant{}, apperr.ErrNotFound
	}
	name = strings.TrimSpace(name)
	var v validate.Validator
	validateName(&v, name)
	if err := v.Err(); err != nil {
		return Tenant{}, err
	}
	var out Tenant
	err := s.pool.InTx(ctx, func(ex database.Executor) error {
		t, err := s.store.Rename(ctx, ex, id, name)
		if err != nil {
			return err
		}
		out = t
		return s.audit.Record(ctx, ex, entry(p, id, audit.TenantUpdated, audit.Metadata{"fields": []string{"name"}}))
	})
	return out, err
}
