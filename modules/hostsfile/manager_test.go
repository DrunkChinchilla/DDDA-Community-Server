package hostsfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const testLease = "0123456789abcdef0123456789abcdef"

func hostFixture(t *testing.T, b []byte) Manager {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hosts")
	if os.WriteFile(p, b, 0600) != nil {
		t.Fatal("fixture")
	}
	return Manager{Path: p, Journal: p + ".state", Backup: p + ".backup"}
}
func TestHostsPreserveFormattingAndRepeatedCycles(t *testing.T) {
	for _, original := range []string{"", "# comment\r\n127.0.0.1 localhost\r\n", "# comment\n127.0.0.1 localhost", "\ufeff# UTF8 BOM\r\n127.0.0.1 localhost\r\n"} {
		t.Run(original, func(t *testing.T) {
			m := hostFixture(t, []byte(original))
			for i := 0; i < 3; i++ {
				if e := m.Apply(testLease, Owner{}); e != nil {
					t.Fatal(e)
				}
				if e := m.Restore(testLease); e != nil {
					t.Fatal(e)
				}
				b, _ := os.ReadFile(m.Path)
				if string(b) != original {
					t.Fatal("unrelated formatting changed")
				}
			}
		})
	}
}
func TestHostsExistingMappingsAndConflicts(t *testing.T) {
	for _, line := range []string{"127.0.0.1 " + Domain + " other # user\n", "1.2.3.4 " + Domain + "\n", "::1 " + Domain + "\n", "127.0.0.1 " + Domain + "\n127.0.0.1 " + Domain + "\n"} {
		m := hostFixture(t, []byte(line))
		e := m.Apply(testLease, Owner{})
		if line == "127.0.0.1 "+Domain+" other # user\n" {
			if e != nil {
				t.Fatal(e)
			}
			if e = m.Restore(testLease); e != nil {
				t.Fatal(e)
			}
		} else if !errors.Is(e, ErrConflict) {
			t.Fatal("conflict not refused")
		}
		b, _ := os.ReadFile(m.Path)
		if string(b) != line {
			t.Fatal("user mapping overwritten")
		}
	}
}
func TestHostsExternalModificationIsPreserved(t *testing.T) {
	m := hostFixture(t, []byte("# original\n"))
	if e := m.Apply(testLease, Owner{}); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(m.Path)
	b = append([]byte("# unrelated new prefix\n"), b...)
	b = append(b, []byte("192.0.2.1 custom.local # keep\n")...)
	os.WriteFile(m.Path, b, 0600)
	if e := m.Restore(testLease); e != nil {
		t.Fatal(e)
	}
	after, _ := os.ReadFile(m.Path)
	if bytes.Contains(after, []byte("DDDA Connector")) || !bytes.Contains(after, []byte("192.0.2.1 custom.local # keep")) || !bytes.HasPrefix(after, []byte("# unrelated new prefix")) {
		t.Fatal("external edit lost")
	}
}
func TestHostsModifiedOwnedBlockFailsWithoutOverwrite(t *testing.T) {
	m := hostFixture(t, []byte("# original\n"))
	m.Apply(testLease, Owner{})
	b, _ := os.ReadFile(m.Path)
	b = bytes.ReplaceAll(b, []byte("127.0.0.1 "+Domain), []byte("192.0.2.2 "+Domain))
	os.WriteFile(m.Path, b, 0600)
	if m.Restore(testLease) == nil {
		t.Fatal("ambiguous owned entry overwritten")
	}
	after, _ := os.ReadFile(m.Path)
	if !bytes.Equal(b, after) {
		t.Fatal("external change overwritten")
	}
}
func TestHostsCrashRecoveryAndLiveOwner(t *testing.T) {
	m := hostFixture(t, []byte("# initial"))
	if e := m.Apply(testLease, Owner{PID: 7}); e != nil {
		t.Fatal(e)
	}
	if m.Apply(testLease, Owner{}) == nil {
		t.Fatal("stale state silently reused")
	}
	m.OwnerAlive = func(Owner) bool { return true }
	if m.Recover() == nil {
		t.Fatal("live connector recovered")
	}
	m.OwnerAlive = func(Owner) bool { return false }
	if e := m.Recover(); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(m.Path)
	if string(b) != "# initial" {
		t.Fatal("crash recovery changed initial bytes")
	}
}
func TestHostsPartialAppendAndRestoreRecovery(t *testing.T) {
	for _, restore := range []bool{false, true} {
		m := hostFixture(t, []byte("# baseline\n"))
		m.Apply(testLease, Owner{})
		s, _ := readState(m.Journal)
		if restore {
			full, _ := os.ReadFile(m.Path)
			full = append(full, []byte("192.0.2.5 keep.after # external\n")...)
			s.Restoring = true
			s.RestoreBefore = full
			s.RestoreAfter = append(append([]byte{}, s.Before...), []byte("192.0.2.5 keep.after # external\n")...)
			save(m.Journal, s, false)
			mixed := append([]byte{}, full...)
			copy(mixed[:len(s.Before)+8], s.RestoreAfter[:len(s.Before)+8])
			os.WriteFile(m.Path, mixed, 0600)
		} else {
			os.WriteFile(m.Path, append(append([]byte{}, s.Before...), s.Added[:11]...), 0600)
		}
		if e := m.Recover(); e != nil {
			t.Fatal(e)
		}
		after, _ := os.ReadFile(m.Path)
		expected := s.Before
		if restore {
			expected = s.RestoreAfter
		}
		if !bytes.Equal(after, expected) {
			t.Fatal("recoverable partial write not restored")
		}
	}
}
func TestHostsPermissionDenialAndUnknownJournal(t *testing.T) {
	m := hostFixture(t, []byte("# base\n"))
	m.Open = func(string) (Locked, error) { return nil, os.ErrPermission }
	if m.Apply(testLease, Owner{}) == nil {
		t.Fatal("permission ignored")
	}
	b, _ := os.ReadFile(m.Path)
	if string(b) != "# base\n" {
		t.Fatal("denied edit mutated hosts")
	}
	m.Open = nil
	os.WriteFile(m.Journal, []byte("not ours"), 0600)
	if m.Apply(testLease, Owner{}) == nil || m.Recover() == nil {
		t.Fatal("unknown journal overwritten")
	}
}
