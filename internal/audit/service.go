package audit

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/ids"
	"github.com/sakibcoolz/USI/internal/pagination"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/principal"
	"github.com/sakibcoolz/USI/internal/validate"
)

// Store is the persistence the read service needs. Repository implements it.
type Store interface {
	Get(ctx context.Context, ex database.Executor, tenantID, id string) (Log, error)
	List(ctx context.Context, ex database.Executor, tenantID string, f Filter, page pagination.Params) ([]Log, error)
}

// Service reads the principal's tenant history. Writing happens through
// Writer inside other services' transactions.
type Service struct {
	pool  database.Pool
	store Store
}

// NewService returns a Service.
func NewService(pool database.Pool, store Store) (*Service, error) {
	if pool == nil || store == nil {
		return nil, errors.New("audit: NewService requires a pool and a store")
	}
	return &Service{pool: pool, store: store}, nil
}

// maxTargetIDLen bounds the target_id filter.
const maxTargetIDLen = 100

var targetTypes = []string{TargetTenant, TargetUser, TargetMembership, TargetRole, TargetSession}

// ParseFilter validates raw query values. get returns "" for an absent
// parameter.
func ParseFilter(get func(string) string) (Filter, error) {
	var v validate.Validator
	f := Filter{
		Event: get("event"), ActorUserID: get("actor_user_id"),
		TargetType: get("target_type"), TargetID: get("target_id"),
	}
	if f.Event != "" && (len(f.Event) > 100 || !eventPattern.MatchString(f.Event)) {
		v.Add("event", validate.ReasonInvalidFormat)
	}
	if f.ActorUserID != "" && !ids.IsUUID(f.ActorUserID) {
		v.Add("actor_user_id", validate.ReasonInvalidFormat)
	}
	if f.TargetType != "" && !slices.Contains(targetTypes, f.TargetType) {
		v.Add("target_type", validate.ReasonInvalidValue)
	}
	if f.TargetID != "" {
		v.MaxLen("target_id", f.TargetID, maxTargetIDLen)
		if f.TargetType == "" {
			v.Add("target_type", validate.ReasonRequired)
		}
	}
	for _, field := range []struct {
		name string
		dst  **time.Time
	}{{"since", &f.Since}, {"until", &f.Until}} {
		name, dst := field.name, field.dst
		raw := get(name)
		if raw == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			v.Add(name, validate.ReasonInvalidFormat)
			continue
		}
		*dst = &t
	}
	if f.Since != nil && f.Until != nil && !f.Since.Before(*f.Until) {
		v.Add("until", validate.ReasonInvalidValue)
	}
	return f, v.Err()
}

// List returns one page of the principal's tenant history, newest first.
func (s *Service) List(ctx context.Context, p principal.Principal, f Filter, page pagination.Params) ([]Log, *string, error) {
	if err := p.RequireTenant("audit:list"); err != nil {
		return nil, nil, err
	}
	rows, err := s.store.List(ctx, s.pool, p.TenantID, f, page)
	if err != nil {
		return nil, nil, err
	}
	items, next := pagination.Trim(rows, page.Limit, func(l Log) pagination.Key {
		return pagination.Key{CreatedAt: l.CreatedAt, ID: l.ID}
	})
	return items, next, nil
}

// Get returns one entry of the principal's tenant history.
func (s *Service) Get(ctx context.Context, p principal.Principal, id string) (Log, error) {
	if err := p.RequireTenant("audit:read"); err != nil {
		return Log{}, err
	}
	if !ids.IsUUID(id) {
		return Log{}, apperr.ErrNotFound
	}
	return s.store.Get(ctx, s.pool, p.TenantID, id)
}
