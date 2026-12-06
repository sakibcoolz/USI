package ratelimit

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestRuleValidate(t *testing.T) {
	for _, r := range []Rule{
		{Name: "x", Limit: 1, Window: time.Second},
		{Name: "x", Limit: 1, Window: 24 * time.Hour},
		{Name: "x"}, // disabled
	} {
		if err := r.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v", r, err)
		}
	}
	for _, r := range []Rule{
		{Limit: 1, Window: time.Minute},
		{Name: "x", Limit: 1, Window: 500 * time.Millisecond},
		{Name: "x", Limit: 1, Window: 25 * time.Hour},
	} {
		if err := r.Validate(); err == nil {
			t.Errorf("Validate(%+v) = nil", r)
		}
	}
}

func TestHashSeparatesRulesAndKeys(t *testing.T) {
	a := Hash("login_ip", "10.0.0.1")
	if len(a) != 32 {
		t.Fatalf("len = %d", len(a))
	}
	if !bytes.Equal(a, Hash("login_ip", "10.0.0.1")) {
		t.Fatal("Hash is not deterministic")
	}
	for _, other := range [][]byte{Hash("refresh_ip", "10.0.0.1"), Hash("login_ip", "10.0.0.2"), Hash("login_ip1", "0.0.0.1")} {
		if bytes.Equal(a, other) {
			t.Fatal("distinct rule/key pairs hash alike")
		}
	}
	if bytes.Contains(a, []byte("10.0.0.1")) {
		t.Fatal("hash contains the key")
	}
}

func TestDisabledRuleTouchesNoStorage(t *testing.T) {
	// A nil executor would panic if used.
	l := &Limiter{roll: func() bool { return true }}
	if err := l.Allow(context.Background(), Rule{Name: "off"}, "k"); err != nil {
		t.Fatal(err)
	}
}

func TestNewRequiresExecutor(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("New(nil) = nil error")
	}
}
