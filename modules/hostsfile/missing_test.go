package hostsfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMissingHostsRecovery(t *testing.T) {
	for _, extra := range []string{"", "127.0.0.1 local.example\r\n"} {
		path := filepath.Join(t.TempDir(), "hosts")
		m := Manager{Path: path, Journal: path + ".state", Backup: path + ".backup"}
		if m.Apply("bad", Owner{}) == nil {
			t.Fatal("invalid lease")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("created without valid lease")
		}
		if err := m.Apply(testLease, Owner{}); err != nil {
			t.Fatal(err)
		}
		b, e := os.ReadFile(path)
		if e != nil || len(b) == 0 {
			t.Fatal("missing mapping")
		}
		if extra != "" {
			if err := os.WriteFile(path, append(b, extra...), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := m.Recover(); err != nil {
			t.Fatal(err)
		}
		b, e = os.ReadFile(path)
		if extra == "" && !os.IsNotExist(e) || string(b) != extra {
			t.Fatalf("restore %q %v", b, e)
		}
		if err := m.Restore(testLease); err != nil {
			t.Fatal(err)
		}
	}
}
