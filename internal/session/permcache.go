package session

import (
	"container/list"
	"slices"
	"sync"
)

// PermissionCache holds effective permissions per membership, tagged with
// the tenant's authz_version (ADR 0007). Verify reads the current version
// in its session check, so an entry for an older version never matches:
// invalidation needs no messages between replicas. A cache that cannot
// answer reports a miss, and Verify falls back to the database.
type PermissionCache interface {
	Get(tenantID, membershipID string, version int64) ([]string, bool)
	Put(tenantID, membershipID string, version int64, permissions []string)
}

type cacheKey struct{ tenantID, membershipID string }

type cacheEntry struct {
	key         cacheKey
	version     int64
	permissions []string
}

// LRUCache is a bounded in-process PermissionCache. It keeps one entry per
// membership, so a version change replaces the entry rather than adding
// one. It is safe for concurrent use.
type LRUCache struct {
	mu    sync.Mutex
	size  int
	order *list.List // front is most recently used
	items map[cacheKey]*list.Element
}

// NewLRUCache returns a cache holding at most size memberships. A size
// below 1 returns nil, which disables caching.
func NewLRUCache(size int) *LRUCache {
	if size < 1 {
		return nil
	}
	return &LRUCache{size: size, order: list.New(), items: make(map[cacheKey]*list.Element, size)}
}

// Get returns a copy of the cached permissions for exactly this version.
func (c *LRUCache) Get(tenantID, membershipID string, version int64) ([]string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[cacheKey{tenantID, membershipID}]
	if !ok {
		return nil, false
	}
	e := el.Value.(*cacheEntry)
	if e.version != version {
		return nil, false
	}
	c.order.MoveToFront(el)
	return slices.Clone(e.permissions), true
}

// Put stores a copy of permissions for this version, unless a newer
// version is already cached.
func (c *LRUCache) Put(tenantID, membershipID string, version int64, permissions []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := cacheKey{tenantID, membershipID}
	if el, ok := c.items[key]; ok {
		e := el.Value.(*cacheEntry)
		if e.version > version {
			return
		}
		e.version, e.permissions = version, slices.Clone(permissions)
		c.order.MoveToFront(el)
		return
	}
	c.items[key] = c.order.PushFront(&cacheEntry{key: key, version: version, permissions: slices.Clone(permissions)})
	for c.order.Len() > c.size {
		oldest := c.order.Back()
		c.order.Remove(oldest)
		delete(c.items, oldest.Value.(*cacheEntry).key)
	}
}

// Len reports the number of cached memberships.
func (c *LRUCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}
