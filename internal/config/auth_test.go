package config

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

var testSeed = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

func authLookup(m map[string]string) LookupFunc {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestLoadAuthDefaults(t *testing.T) {
	a, err := LoadAuth(authLookup(map[string]string{"JWT_SIGNING_KEY": testSeed}))
	if err != nil {
		t.Fatal(err)
	}
	if a.Issuer != "usi" || a.Audience != "usi-api" || a.AccessTokenTTL != 10*time.Minute || a.RefreshTokenTTL != 7*24*time.Hour {
		t.Fatalf("defaults = %v", a)
	}
	if len(a.SigningKey) == 0 {
		t.Fatal("signing key not loaded")
	}
}

func TestLoadAuthRejects(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"missing key", map[string]string{}, "JWT_SIGNING_KEY: is required"},
		{"not base64", map[string]string{"JWT_SIGNING_KEY": "!!!"}, "JWT_SIGNING_KEY: must be base64"},
		{"short key", map[string]string{"JWT_SIGNING_KEY": base64.StdEncoding.EncodeToString([]byte("short"))}, "must decode to 32 bytes"},
		{"access ttl too long", map[string]string{"JWT_SIGNING_KEY": testSeed, "ACCESS_TOKEN_TTL": "1h"}, "ACCESS_TOKEN_TTL"},
		{"access ttl too short", map[string]string{"JWT_SIGNING_KEY": testSeed, "ACCESS_TOKEN_TTL": "10s"}, "ACCESS_TOKEN_TTL"},
		{"refresh ttl too long", map[string]string{"JWT_SIGNING_KEY": testSeed, "REFRESH_TOKEN_TTL": "1000h"}, "REFRESH_TOKEN_TTL"},
		{"issuer with space", map[string]string{"JWT_SIGNING_KEY": testSeed, "JWT_ISSUER": "us i"}, "JWT_ISSUER"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadAuth(authLookup(tt.env))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("LoadAuth() error = %v, want containing %q", err, tt.want)
			}
			if strings.Contains(err.Error(), testSeed) {
				t.Fatal("error leaks the key")
			}
		})
	}
}

func TestAuthNeverPrintsKey(t *testing.T) {
	a, err := LoadAuth(authLookup(map[string]string{"JWT_SIGNING_KEY": testSeed}))
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{fmt.Sprint(a), fmt.Sprintf("%+v", a), fmt.Sprintf("%#v", a)} {
		if !strings.Contains(out, redacted) || strings.Contains(out, string(a.SigningKey)) {
			t.Fatalf("formatted Auth = %q", out)
		}
	}
}
