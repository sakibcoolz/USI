package session

import (
	"fmt"
	"testing"
)

func TestLRUCacheVersioning(t *testing.T) {
	c := NewLRUCache(4)
	c.Put("t1", "m1", 3, []string{"a", "b"})

	if got, ok := c.Get("t1", "m1", 3); !ok || len(got) != 2 {
		t.Fatalf("Get(same version) = %v, %v", got, ok)
	}
	for _, v := range []int64{2, 4} {
		if _, ok := c.Get("t1", "m1", v); ok {
			t.Fatalf("Get(version %d) hit; a different authz_version must miss", v)
		}
	}
	if _, ok := c.Get("t2", "m1", 3); ok {
		t.Fatal("Get(other tenant) hit")
	}

	// An older version never replaces a newer one (a slow request racing a
	// change), and a newer one replaces the old entry in place.
	c.Put("t1", "m1", 2, []string{"stale"})
	if got, ok := c.Get("t1", "m1", 3); !ok || got[0] != "a" {
		t.Fatalf("stale Put replaced the entry: %v, %v", got, ok)
	}
	c.Put("t1", "m1", 4, nil)
	if got, ok := c.Get("t1", "m1", 4); !ok || len(got) != 0 {
		t.Fatalf("Get(new version) = %v, %v", got, ok)
	}
	if c.Len() != 1 {
		t.Fatalf("Len() = %d, want one entry per membership", c.Len())
	}
}

func TestLRUCacheCopiesAndEvicts(t *testing.T) {
	c := NewLRUCache(2)
	in := []string{"a"}
	c.Put("t", "m1", 1, in)
	in[0] = "mutated"
	got, _ := c.Get("t", "m1", 1)
	got[0] = "mutated too"
	if again, _ := c.Get("t", "m1", 1); again[0] != "a" {
		t.Fatalf("cache shares slices with callers: %v", again)
	}

	c.Put("t", "m2", 1, nil)
	c.Get("t", "m1", 1) // m1 is now most recently used
	c.Put("t", "m3", 1, nil)
	if _, ok := c.Get("t", "m2", 1); ok {
		t.Fatal("least recently used entry was not evicted")
	}
	if _, ok := c.Get("t", "m1", 1); !ok {
		t.Fatal("recently used entry was evicted")
	}
	if c.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", c.Len())
	}
}

func TestLRUCacheDisabled(t *testing.T) {
	if c := NewLRUCache(0); c != nil {
		t.Fatalf("NewLRUCache(0) = %v, want nil (disabled)", c)
	}
}

func TestLRUCacheConcurrentUse(t *testing.T) {
	c := NewLRUCache(8)
	done := make(chan struct{})
	for g := range 8 {
		go func() {
			defer func() { done <- struct{}{} }()
			for i := range 500 {
				m := fmt.Sprint("m", (g+i)%16)
				c.Put("t", m, int64(i), []string{"p"})
				c.Get("t", m, int64(i))
			}
		}()
	}
	for range 8 {
		<-done
	}
	if c.Len() > 8 {
		t.Fatalf("Len() = %d exceeds the bound", c.Len())
	}
}
