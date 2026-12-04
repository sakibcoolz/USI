package ids_test

import (
	"testing"

	"github.com/sakibcoolz/USI/internal/ids"
)

func TestIsUUID(t *testing.T) {
	tests := map[string]bool{
		"10000000-0000-7000-8000-000000000001": true,
		"0193A4B0-6C1E-7A52-9D3F-2B8E4C1A0F11": true,
		"":                                     false,
		"acme":                                 false,
		"10000000000070008000000000000001":     false,
		"10000000-0000-7000-8000-00000000000g": false,
		"10000000-0000-7000-8000-000000000001'; DROP TABLE users; --": false,
	}
	for in, want := range tests {
		if got := ids.IsUUID(in); got != want {
			t.Errorf("IsUUID(%q) = %v, want %v", in, got, want)
		}
	}
}
