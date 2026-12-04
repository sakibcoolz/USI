package migrate_test

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/sakibcoolz/USI/internal/platform/migrate"
	"github.com/sakibcoolz/USI/migrations"
)

func TestLoadOrdersAndChecksums(t *testing.T) {
	fsys := fstest.MapFS{
		"0002_second.sql": {Data: []byte("SELECT 2;")},
		"0001_first.sql":  {Data: []byte("SELECT 1;")},
		"README.md":       {Data: []byte("ignored")},
	}
	ms, err := migrate.Load(fsys)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if len(ms) != 2 || ms[0].Version != 1 || ms[0].Name != "first" || ms[1].Version != 2 {
		t.Fatalf("Load() = %+v", ms)
	}
	if len(ms[0].Checksum) != 64 || ms[0].Checksum == ms[1].Checksum {
		t.Fatalf("checksums = %q, %q", ms[0].Checksum, ms[1].Checksum)
	}
}

func TestLoadRejectsInvalidSets(t *testing.T) {
	tests := []struct {
		name string
		fsys fstest.MapFS
		want string
	}{
		{name: "empty", fsys: fstest.MapFS{}, want: "no migrations"},
		{name: "bad name", fsys: fstest.MapFS{"1_x.sql": {Data: []byte("")}}, want: "NNNN_description"},
		{name: "upper case name", fsys: fstest.MapFS{"0001_Create.sql": {Data: []byte("")}}, want: "NNNN_description"},
		{name: "gap", fsys: fstest.MapFS{"0001_a.sql": {}, "0003_c.sql": {}}, want: "contiguous"},
		{name: "duplicate version", fsys: fstest.MapFS{"0001_a.sql": {}, "0001_b.sql": {}}, want: "contiguous"},
		{name: "starts above one", fsys: fstest.MapFS{"0002_a.sql": {}}, want: "contiguous"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := migrate.Load(tt.fsys)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load() error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

// TestRepositoryMigrationsLoad guards the shipped migration set.
func TestRepositoryMigrationsLoad(t *testing.T) {
	ms, err := migrate.Load(migrations.FS)
	if err != nil {
		t.Fatalf("Load(migrations.FS) error = %v", err)
	}
	for _, m := range ms {
		if !strings.Contains(m.SQL, "Repair:") {
			t.Errorf("%04d_%s must document its repair or rollback approach in a 'Repair:' comment", m.Version, m.Name)
		}
	}
}
