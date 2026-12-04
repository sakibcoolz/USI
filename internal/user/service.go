package user

import (
	"context"
	"errors"
	"fmt"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/auth"
	"github.com/sakibcoolz/USI/internal/ids"
	"github.com/sakibcoolz/USI/internal/pagination"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/principal"
	"github.com/sakibcoolz/USI/internal/validate"
)

// Store is the persistence the service needs. Repository implements it.
type Store interface {
	FindIdentity(ctx context.Context, ex database.Executor, email string) (string, bool, error)
	CreateIdentity(ctx context.Context, ex database.Executor, email, passwordHash string) (string, bool, error)
	CreateMembership(ctx context.Context, ex database.Executor, tenantID, userID, status string) (Member, error)
	Get(ctx context.Context, ex database.Executor, tenantID, id string) (Member, error)
	List(ctx context.Context, ex database.Executor, tenantID string, f ListFilter, page pagination.Params) ([]Member, error)
	UpdateStatus(ctx context.Context, ex database.Executor, tenantID, id, status string) (Member, error)
	SoftDelete(ctx context.Context, ex database.Executor, tenantID, id string) error
	RevokeSessions(ctx context.Context, ex database.Executor, tenantID, membershipID, reason string) error
}

// Service owns membership policy. Every operation acts only in the
// principal's tenant; the tenant never comes from request input.
//
// Global identities are never deleted here, and their credentials never
// change here: adding an existing identity preserves its password and its
// other memberships.
type Service struct {
	pool   database.Pool
	store  Store
	hasher auth.Hasher
}

// NewService returns a Service.
func NewService(pool database.Pool, store Store, hasher auth.Hasher) (*Service, error) {
	if pool == nil || store == nil || hasher == nil {
		return nil, errors.New("user: NewService requires a pool, a store and a hasher")
	}
	return &Service{pool: pool, store: store, hasher: hasher}, nil
}

// Create adds a person to the principal's tenant.
//
// When no identity exists for the email, one is created with the given
// password, atomically with the membership. When one exists, it is linked
// unchanged and the password is ignored. The password is required and
// hashed in both cases, so neither the response nor its timing reveals
// whether the email belongs to an identity in another tenant. An existing
// live membership returns apperr.ErrConflict.
func (s *Service) Create(ctx context.Context, p principal.Principal, in CreateInput) (Member, error) {
	if err := p.RequireTenant("user:create"); err != nil {
		return Member{}, err
	}
	in = in.normalized()
	if err := in.validate(); err != nil {
		return Member{}, err
	}

	// Hash before the transaction so no row locks are held during bcrypt.
	hash, err := s.hasher.Hash(ctx, in.Password)
	if err != nil {
		return Member{}, fmt.Errorf("user: create: %w", err)
	}

	var out Member
	err = s.pool.InTx(ctx, func(ex database.Executor) error {
		userID, err := s.identityFor(ctx, ex, in.Email, hash)
		if err != nil {
			return err
		}
		out, err = s.store.CreateMembership(ctx, ex, p.TenantID, userID, in.Status)
		return err
	})
	return out, err
}

// identityFor returns the identity for email, creating it with hash when
// absent. A concurrent creator winning the insert is handled by looking up
// the identity it committed.
func (s *Service) identityFor(ctx context.Context, ex database.Executor, email, hash string) (string, error) {
	if id, found, err := s.store.FindIdentity(ctx, ex, email); err != nil || found {
		return id, err
	}
	id, created, err := s.store.CreateIdentity(ctx, ex, email, hash)
	if err != nil || created {
		return id, err
	}
	id, found, err := s.store.FindIdentity(ctx, ex, email)
	if err != nil {
		return "", err
	}
	if !found {
		return "", errors.New("user: identity vanished after conflicting insert")
	}
	return id, nil
}

// Get returns a live member of the principal's tenant.
func (s *Service) Get(ctx context.Context, p principal.Principal, id string) (Member, error) {
	if err := p.RequireTenant("user:read"); err != nil {
		return Member{}, err
	}
	if !ids.IsUUID(id) {
		return Member{}, apperr.ErrNotFound
	}
	return s.store.Get(ctx, s.pool, p.TenantID, id)
}

// List returns one page of live members and the next-page cursor.
func (s *Service) List(ctx context.Context, p principal.Principal, f ListFilter, page pagination.Params) ([]Member, *string, error) {
	if err := p.RequireTenant("user:list"); err != nil {
		return nil, nil, err
	}
	f = f.normalized()
	if err := f.validate(); err != nil {
		return nil, nil, err
	}
	rows, err := s.store.List(ctx, s.pool, p.TenantID, f, page)
	if err != nil {
		return nil, nil, err
	}
	items, next := pagination.Trim(rows, page.Limit, func(m Member) pagination.Key {
		return pagination.Key{CreatedAt: m.CreatedAt, ID: m.ID}
	})
	return items, next, nil
}

// UpdateStatus changes a member's status in the principal's tenant.
func (s *Service) UpdateStatus(ctx context.Context, p principal.Principal, id, status string) (Member, error) {
	if err := p.RequireTenant("user:update"); err != nil {
		return Member{}, err
	}
	if !ids.IsUUID(id) {
		return Member{}, apperr.ErrNotFound
	}
	var v validate.Validator
	validateStatus(&v, status)
	if err := v.Err(); err != nil {
		return Member{}, err
	}
	return s.store.UpdateStatus(ctx, s.pool, p.TenantID, id, status)
}

// Remove soft-deletes a membership of the principal's tenant and revokes
// its sessions in the same transaction. The identity and its other
// memberships are untouched. Removing a removed member returns
// apperr.ErrNotFound.
func (s *Service) Remove(ctx context.Context, p principal.Principal, id string) error {
	if err := p.RequireTenant("user:delete"); err != nil {
		return err
	}
	if !ids.IsUUID(id) {
		return apperr.ErrNotFound
	}
	return s.pool.InTx(ctx, func(ex database.Executor) error {
		if err := s.store.SoftDelete(ctx, ex, p.TenantID, id); err != nil {
			return err
		}
		return s.store.RevokeSessions(ctx, ex, p.TenantID, id, "membership_ended")
	})
}
