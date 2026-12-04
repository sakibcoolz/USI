package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func lookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestRunRejectsBadUsage(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "no command", args: nil, want: "usage"},
		{name: "two commands", args: []string{"up", "seed"}, want: "usage"},
		{name: "unknown command", args: []string{"down"}, want: `unknown command "down"`},
		{name: "platform-admin without action", args: []string{"platform-admin"}, want: "usage"},
		{name: "platform-admin without email", args: []string{"platform-admin", "grant"}, want: "usage"},
		{name: "platform-admin unknown action", args: []string{"platform-admin", "promote", "a@example.com"}, want: `unknown platform-admin action "promote"`},
		{name: "grant with extra argument", args: []string{"platform-admin", "grant", "a@example.com", "note", "extra"}, want: "usage"},
		{name: "revoke with note", args: []string{"platform-admin", "revoke", "a@example.com", "note"}, want: "usage"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := run(context.Background(), tt.args, lookup(nil), &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("run() error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestSeedRefusedInDeployedEnvironments(t *testing.T) {
	for _, env := range []string{"staging", "production"} {
		t.Run(env, func(t *testing.T) {
			err := run(context.Background(), []string{"seed"}, lookup(map[string]string{
				"APP_ENV":      env,
				"DATABASE_URL": "postgres://usi:pw@db.internal:5432/usi?sslmode=verify-full",
			}), &bytes.Buffer{})
			if !errors.Is(err, ErrSeedRefused) {
				t.Fatalf("run(seed) error = %v, want ErrSeedRefused", err)
			}
		})
	}
}

func TestRunRequiresConfiguration(t *testing.T) {
	err := run(context.Background(), []string{"up"}, lookup(nil), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Fatalf("run(up) error = %v, want DATABASE_URL error", err)
	}
}
