package rbac

import (
	"context"
	"errors"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/audit"
	"github.com/sakibcoolz/USI/internal/ids"
	"github.com/sakibcoolz/USI/internal/pagination"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/principal"
	"github.com/sakibcoolz/USI/internal/validate"
)

// Store is the persistence the service needs. Repository implements it.
type Store interface {
	CreateRole(ctx context.Context, ex database.Executor, tenantID string, in CreateRoleInput) (Role, error)
	GetRole(ctx context.Context, ex database.Executor, tenantID, id string) (Role, error)
	ListRoles(ctx context.Context, ex database.Executor, tenantID string, page pagination.Params) ([]Role, error)
	UpdateRole(ctx context.Context, ex database.Executor, tenantID, id string, in UpdateRoleInput) (Role, error)
	DeleteRole(ctx context.Context, ex database.Executor, tenantID, id string) error
	Catalog(ctx context.Context, ex database.Executor) ([]Permission, error)
	FindPermission(ctx context.Context, ex database.Executor, key string) (Permission, error)
	RoleGrants(ctx context.Context, ex database.Executor, tenantID, roleID string) ([]Permission, error)
	Grant(ctx context.Context, ex database.Executor, tenantID, roleID, permissionID string) error
	Revoke(ctx context.Context, ex database.Executor, tenantID, roleID, permissionID string) error
	LiveMember(ctx context.Context, ex database.Executor, tenantID, membershipID string) error
	MemberRoles(ctx context.Context, ex database.Executor, tenantID, membershipID string) ([]Role, error)
	Assign(ctx context.Context, ex database.Executor, tenantID, membershipID, roleID string) error
	Unassign(ctx context.Context, ex database.Executor, tenantID, membershipID, roleID string) error
	EffectivePermissions(ctx context.Context, ex database.Executor, tenantID, membershipID string) ([]string, error)
	LockSystemRole(ctx context.Context, ex database.Executor, tenantID string) (string, error)
	ActiveHolders(ctx context.Context, ex database.Executor, tenantID, roleID, except string) (int, error)
	HoldsRole(ctx context.Context, ex database.Executor, tenantID, membershipID, roleID string) (bool, error)
	BumpAuthzVersion(ctx context.Context, ex database.Executor, tenantID string) error
}

// Service owns role policy (ADR 0005):
//
//   - Every operation acts only in the principal's tenant.
//   - No escalation: changing what a role grants, or who holds a role,
//     requires the caller to hold every permission involved.
//   - The system role is read-only, and a tenant keeps at least one active
//     holder of it.
//   - Every grant or assignment change bumps the tenant's authz_version in
//     the same transaction.
//   - Every successful change writes its audit entry in the same
//     transaction (ADR 0007).
type Service struct {
	pool  database.Pool
	store Store
	audit audit.Writer
}

// NewService returns a Service.
func NewService(pool database.Pool, store Store, aw audit.Writer) (*Service, error) {
	if pool == nil || store == nil || aw == nil {
		return nil, errors.New("rbac: NewService requires a pool, a store and an audit writer")
	}
	return &Service{pool: pool, store: store, audit: aw}, nil
}

// CreateRole adds a role with no grants.
func (s *Service) CreateRole(ctx context.Context, p principal.Principal, in CreateRoleInput) (Role, error) {
	if err := p.RequireTenant("role:create"); err != nil {
		return Role{}, err
	}
	in = in.normalized()
	if err := in.validate(); err != nil {
		return Role{}, err
	}
	var out Role
	err := s.pool.InTx(ctx, func(ex database.Executor) error {
		role, err := s.store.CreateRole(ctx, ex, p.TenantID, in)
		if err != nil {
			return err
		}
		out = role
		return s.audit.Record(ctx, ex, audit.ByPrincipal(p, audit.RoleCreated, audit.TargetRole, role.ID, nil))
	})
	return out, err
}

// GetRole returns a live role.
func (s *Service) GetRole(ctx context.Context, p principal.Principal, id string) (Role, error) {
	if err := p.RequireTenant("role:read"); err != nil {
		return Role{}, err
	}
	if !ids.IsUUID(id) {
		return Role{}, apperr.ErrNotFound
	}
	return s.store.GetRole(ctx, s.pool, p.TenantID, id)
}

// ListRoles returns one page of live roles.
func (s *Service) ListRoles(ctx context.Context, p principal.Principal, page pagination.Params) ([]Role, *string, error) {
	if err := p.RequireTenant("role:list"); err != nil {
		return nil, nil, err
	}
	rows, err := s.store.ListRoles(ctx, s.pool, p.TenantID, page)
	if err != nil {
		return nil, nil, err
	}
	items, next := pagination.Trim(rows, page.Limit, func(r Role) pagination.Key {
		return pagination.Key{CreatedAt: r.CreatedAt, ID: r.ID}
	})
	return items, next, nil
}

// UpdateRole renames or describes a custom role. Grants do not change, so
// no escalation check applies.
func (s *Service) UpdateRole(ctx context.Context, p principal.Principal, id string, in UpdateRoleInput) (Role, error) {
	if err := p.RequireTenant("role:update"); err != nil {
		return Role{}, err
	}
	if !ids.IsUUID(id) {
		return Role{}, apperr.ErrNotFound
	}
	in = in.normalized()
	if err := in.validate(); err != nil {
		return Role{}, err
	}
	var out Role
	err := s.pool.InTx(ctx, func(ex database.Executor) error {
		role, err := s.store.UpdateRole(ctx, ex, p.TenantID, id, in)
		if err != nil {
			return err
		}
		out = role
		return s.audit.Record(ctx, ex, audit.ByPrincipal(p, audit.RoleUpdated, audit.TargetRole, id,
			audit.Metadata{"fields": in.fields()}))
	})
	return out, err
}

// DeleteRole soft-deletes a custom role and removes it from every member.
// The caller must hold every permission the role grants.
func (s *Service) DeleteRole(ctx context.Context, p principal.Principal, id string) error {
	if err := p.RequireTenant("role:delete"); err != nil {
		return err
	}
	if !ids.IsUUID(id) {
		return apperr.ErrNotFound
	}
	return s.pool.InTx(ctx, func(ex database.Executor) error {
		role, err := s.store.GetRole(ctx, ex, p.TenantID, id)
		if err != nil {
			return err
		}
		if role.IsSystem {
			return apperr.ErrConflict
		}
		if err := s.requireHoldsGrants(ctx, ex, p, id); err != nil {
			return err
		}
		if err := s.store.DeleteRole(ctx, ex, p.TenantID, id); err != nil {
			return err
		}
		if err := s.store.BumpAuthzVersion(ctx, ex, p.TenantID); err != nil {
			return err
		}
		return s.audit.Record(ctx, ex, audit.ByPrincipal(p, audit.RoleDeleted, audit.TargetRole, id, nil))
	})
}

// Catalog lists every grantable permission.
func (s *Service) Catalog(ctx context.Context, p principal.Principal) ([]Permission, error) {
	if err := p.RequireTenant("role_permission:read"); err != nil {
		return nil, err
	}
	return s.store.Catalog(ctx, s.pool)
}

// RoleGrants lists what a live role grants.
func (s *Service) RoleGrants(ctx context.Context, p principal.Principal, roleID string) ([]Permission, error) {
	if err := p.RequireTenant("role_permission:read"); err != nil {
		return nil, err
	}
	if !ids.IsUUID(roleID) {
		return nil, apperr.ErrNotFound
	}
	if _, err := s.store.GetRole(ctx, s.pool, p.TenantID, roleID); err != nil {
		return nil, err
	}
	return s.store.RoleGrants(ctx, s.pool, p.TenantID, roleID)
}

// Grant adds a permission to a custom role. The caller must hold it.
func (s *Service) Grant(ctx context.Context, p principal.Principal, roleID, key string) (Permission, error) {
	if err := p.RequireTenant("role_permission:grant"); err != nil {
		return Permission{}, err
	}
	if !ids.IsUUID(roleID) {
		return Permission{}, apperr.ErrNotFound
	}
	var v validate.Validator
	v.Required("permission", key)
	if key != "" && !ValidKey(key) {
		v.Add("permission", validate.ReasonInvalidFormat)
	}
	if err := v.Err(); err != nil {
		return Permission{}, err
	}

	var out Permission
	err := s.pool.InTx(ctx, func(ex database.Executor) error {
		role, err := s.store.GetRole(ctx, ex, p.TenantID, roleID)
		if err != nil {
			return err
		}
		perm, err := s.store.FindPermission(ctx, ex, key)
		if errors.Is(err, apperr.ErrNotFound) {
			return apperr.Invalid(apperr.FieldError{Field: "permission", Reason: validate.ReasonInvalidValue})
		}
		if err != nil {
			return err
		}
		if !p.Has(key) {
			return apperr.ErrPermissionDenied
		}
		if role.IsSystem {
			return apperr.ErrConflict
		}
		if err := s.store.Grant(ctx, ex, p.TenantID, roleID, perm.ID); err != nil {
			return err
		}
		out = perm
		if err := s.store.BumpAuthzVersion(ctx, ex, p.TenantID); err != nil {
			return err
		}
		return s.audit.Record(ctx, ex, audit.ByPrincipal(p, audit.RolePermissionGranted, audit.TargetRole, roleID,
			audit.Metadata{"permission": key}))
	})
	return out, err
}

// Revoke removes a permission from a custom role. The caller must hold it.
func (s *Service) Revoke(ctx context.Context, p principal.Principal, roleID, key string) error {
	if err := p.RequireTenant("role_permission:revoke"); err != nil {
		return err
	}
	if !ids.IsUUID(roleID) || !ValidKey(key) {
		return apperr.ErrNotFound
	}
	return s.pool.InTx(ctx, func(ex database.Executor) error {
		role, err := s.store.GetRole(ctx, ex, p.TenantID, roleID)
		if err != nil {
			return err
		}
		perm, err := s.store.FindPermission(ctx, ex, key)
		if err != nil {
			return err
		}
		if !p.Has(key) {
			return apperr.ErrPermissionDenied
		}
		if role.IsSystem {
			return apperr.ErrConflict
		}
		if err := s.store.Revoke(ctx, ex, p.TenantID, roleID, perm.ID); err != nil {
			return err
		}
		if err := s.store.BumpAuthzVersion(ctx, ex, p.TenantID); err != nil {
			return err
		}
		return s.audit.Record(ctx, ex, audit.ByPrincipal(p, audit.RolePermissionRevoked, audit.TargetRole, roleID,
			audit.Metadata{"permission": key}))
	})
}

// MemberRoles lists a live member's live roles.
func (s *Service) MemberRoles(ctx context.Context, p principal.Principal, memberID string) ([]Role, error) {
	if err := p.RequireTenant("user_role:read"); err != nil {
		return nil, err
	}
	if !ids.IsUUID(memberID) {
		return nil, apperr.ErrNotFound
	}
	if err := s.store.LiveMember(ctx, s.pool, p.TenantID, memberID); err != nil {
		return nil, err
	}
	return s.store.MemberRoles(ctx, s.pool, p.TenantID, memberID)
}

// MemberPermissions returns a live member's effective permissions.
func (s *Service) MemberPermissions(ctx context.Context, p principal.Principal, memberID string) ([]string, error) {
	if err := p.RequireTenant("user_role:read"); err != nil {
		return nil, err
	}
	if !ids.IsUUID(memberID) {
		return nil, apperr.ErrNotFound
	}
	if err := s.store.LiveMember(ctx, s.pool, p.TenantID, memberID); err != nil {
		return nil, err
	}
	return s.store.EffectivePermissions(ctx, s.pool, p.TenantID, memberID)
}

// Assign gives a live role to a live member. The caller must hold every
// permission the role grants.
func (s *Service) Assign(ctx context.Context, p principal.Principal, memberID, roleID string) (Role, error) {
	if err := p.RequireTenant("user_role:assign"); err != nil {
		return Role{}, err
	}
	if !ids.IsUUID(memberID) {
		return Role{}, apperr.ErrNotFound
	}
	var v validate.Validator
	v.Required("role_id", roleID)
	if roleID != "" && !ids.IsUUID(roleID) {
		v.Add("role_id", validate.ReasonInvalidFormat)
	}
	if err := v.Err(); err != nil {
		return Role{}, err
	}

	var out Role
	err := s.pool.InTx(ctx, func(ex database.Executor) error {
		if err := s.store.LiveMember(ctx, ex, p.TenantID, memberID); err != nil {
			return err
		}
		role, err := s.store.GetRole(ctx, ex, p.TenantID, roleID)
		if err != nil {
			return err
		}
		if err := s.requireHoldsGrants(ctx, ex, p, roleID); err != nil {
			return err
		}
		if err := s.store.Assign(ctx, ex, p.TenantID, memberID, roleID); err != nil {
			return err
		}
		out = role
		if err := s.store.BumpAuthzVersion(ctx, ex, p.TenantID); err != nil {
			return err
		}
		return s.audit.Record(ctx, ex, audit.ByPrincipal(p, audit.MemberRoleAssigned, audit.TargetMembership, memberID,
			audit.Metadata{"role_id": roleID}))
	})
	return out, err
}

// Unassign removes a role from a live member. The caller must hold every
// permission the role grants, and the system role keeps at least one
// active holder.
func (s *Service) Unassign(ctx context.Context, p principal.Principal, memberID, roleID string) error {
	if err := p.RequireTenant("user_role:revoke"); err != nil {
		return err
	}
	if !ids.IsUUID(memberID) || !ids.IsUUID(roleID) {
		return apperr.ErrNotFound
	}
	return s.pool.InTx(ctx, func(ex database.Executor) error {
		systemID, err := s.store.LockSystemRole(ctx, ex, p.TenantID)
		if err != nil {
			return err
		}
		if err := s.store.LiveMember(ctx, ex, p.TenantID, memberID); err != nil {
			return err
		}
		if _, err := s.store.GetRole(ctx, ex, p.TenantID, roleID); err != nil {
			return err
		}
		if err := s.requireHoldsGrants(ctx, ex, p, roleID); err != nil {
			return err
		}
		if roleID == systemID {
			if err := GuardLastAdmin(ctx, ex, s.store, p.TenantID, memberID); err != nil {
				return err
			}
		}
		if err := s.store.Unassign(ctx, ex, p.TenantID, memberID, roleID); err != nil {
			return err
		}
		if err := s.store.BumpAuthzVersion(ctx, ex, p.TenantID); err != nil {
			return err
		}
		return s.audit.Record(ctx, ex, audit.ByPrincipal(p, audit.MemberRoleRevoked, audit.TargetMembership, memberID,
			audit.Metadata{"role_id": roleID}))
	})
}

// GuardLastAdmin returns apperr.ErrConflict when membershipID is the last
// active holder of the tenant's system role. Member removal and
// deactivation call it inside their transaction; it locks the system role
// so concurrent changes in one tenant serialize.
func (s *Service) GuardLastAdmin(ctx context.Context, ex database.Executor, tenantID, membershipID string) error {
	return GuardLastAdmin(ctx, ex, s.store, tenantID, membershipID)
}

// AdminGuardStore is the subset of Store GuardLastAdmin needs.
type AdminGuardStore interface {
	LockSystemRole(ctx context.Context, ex database.Executor, tenantID string) (string, error)
	ActiveHolders(ctx context.Context, ex database.Executor, tenantID, roleID, except string) (int, error)
	HoldsRole(ctx context.Context, ex database.Executor, tenantID, membershipID, roleID string) (bool, error)
}

// GuardLastAdmin is the package-level form of Service.GuardLastAdmin, for
// callers that hold only a store.
func GuardLastAdmin(ctx context.Context, ex database.Executor, store AdminGuardStore, tenantID, membershipID string) error {
	systemID, err := store.LockSystemRole(ctx, ex, tenantID)
	if err != nil || systemID == "" {
		return err
	}
	held, err := store.HoldsRole(ctx, ex, tenantID, membershipID, systemID)
	if err != nil || !held {
		return err
	}
	others, err := store.ActiveHolders(ctx, ex, tenantID, systemID, membershipID)
	if err != nil {
		return err
	}
	if others == 0 {
		return apperr.ErrConflict
	}
	return nil
}

// requireHoldsGrants enforces no-escalation: the caller must hold every
// permission roleID grants.
func (s *Service) requireHoldsGrants(ctx context.Context, ex database.Executor, p principal.Principal, roleID string) error {
	grants, err := s.store.RoleGrants(ctx, ex, p.TenantID, roleID)
	if err != nil {
		return err
	}
	for _, g := range grants {
		if !p.Has(g.Key) {
			return apperr.ErrPermissionDenied
		}
	}
	return nil
}
