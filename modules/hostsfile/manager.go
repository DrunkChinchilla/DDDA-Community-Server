// Package hostsfile manages one reversible, journaled mapping. Production uses
// only fixed Windows system paths; tests use temporary files, never system hosts.
package hostsfile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const Domain = "game-server-dd.gog.com"
const maxHosts = 1 << 20

var ErrConflict = errors.New("conflicting hosts entry; no changes made")
var ErrRecovery = errors.New("hosts recovery requires review; no unrelated state will be overwritten")

type Owner struct {
	PID     uint32 `json:"pid"`
	Created uint64 `json:"created"`
}
type State struct {
	CreatedID     string `json:"created_id,omitempty"`
	Schema        int    `json:"schema"`
	Lease         string `json:"lease"`
	Owner         Owner  `json:"owner"`
	Before        []byte `json:"before"`
	Added         []byte `json:"added"`
	BeforeHash    string `json:"before_sha256"`
	RestoreBefore []byte `json:"restore_before,omitempty"`
	RestoreAfter  []byte `json:"restore_after,omitempty"`
	Restoring     bool   `json:"restoring"`
}
type Locked interface {
	Read() ([]byte, error)
	Write([]byte) error
	Close() error
}
type Manager struct {
	Path, Journal, Backup string
	Open                  func(string) (Locked, error)
	OwnerAlive            func(Owner) bool
}

func leaseValid(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 16 && len(s) == 32
}
func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func (m Manager) lock() (Locked, error) {
	if m.Open != nil {
		return m.Open(m.Path)
	}
	return OpenLocked(m.Path)
}
func readState(path string) (State, error) {
	var s State
	f, e := os.Open(path)
	if e != nil {
		return s, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, (6<<20)+1))
	if e != nil || len(b) > 6<<20 || json.Unmarshal(b, &s) != nil || s.Schema != 1 || !leaseValid(s.Lease) || len(s.Before) > maxHosts || s.BeforeHash != sum(s.Before) || len(s.Added) > 512 || len(s.RestoreBefore) > maxHosts+512 || len(s.RestoreAfter) > maxHosts+512 {
		return s, ErrRecovery
	}
	return s, nil
}
func save(path string, s State, newOnly bool) error {
	if newOnly {
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			return ErrRecovery
		}
	} else if _, e := os.Stat(path); e == nil {
		if _, e = readState(path); e != nil {
			return ErrRecovery
		}
	}
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".ddda-hosts-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = secureMetadata(f); e != nil {
		f.Close()
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e == nil {
		e = os.Rename(f.Name(), path)
	}
	return e
}
func mapping(b []byte) (bool, error) {
	if len(b) > maxHosts || bytes.Contains(b, []byte{0}) {
		return false, ErrConflict
	}
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimPrefix(line, "\ufeff")
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for _, name := range fields[1:] {
			if strings.EqualFold(strings.TrimSuffix(name, "."), Domain) {
				if !net.ParseIP(fields[0]).Equal(net.ParseIP("127.0.0.1")) || fields[0] != "127.0.0.1" {
					return false, ErrConflict
				}
				n++
			}
		}
	}
	if n > 1 {
		return false, ErrConflict
	}
	return n == 1, nil
}
func (m Manager) Apply(lease string, owner Owner) error {
	if m.OwnerAlive != nil && !m.OwnerAlive(owner) {
		return ErrRecovery
	}
	if !leaseValid(lease) || m.Journal == "" || m.Backup == "" {
		return ErrRecovery
	}
	f, e := m.lock()
	created := ""
	if os.IsNotExist(e) && m.Open == nil {
		if _, err := os.Lstat(m.Journal); !os.IsNotExist(err) {
			return ErrRecovery
		}
		var lf *lockedFile
		lf, e = openSpecial(m.Path, true)
		if e == nil {
			created = lf.identity()
			if created == "" {
				lf.Close()
				return ErrRecovery
			}
			f = lf
		}
	}
	if e != nil {
		return e
	}
	defer f.Close()
	journalReady := false
	if created != "" {
		defer func() {
			if !journalReady {
				if data, err := f.Read(); err == nil && len(data) == 0 {
					_ = f.(*lockedFile).removeOwned()
				}
			}
		}()
	}
	if _, e = os.Lstat(m.Journal); !os.IsNotExist(e) {
		return ErrRecovery
	}
	before, e := f.Read()
	if e != nil {
		return e
	}
	present, e := mapping(before)
	if e != nil {
		return e
	}
	if present {
		return nil
	} // User-owned entry is never adopted or removed.
	nl := "\n"
	if len(before) == 0 || bytes.Contains(before, []byte("\r\n")) {
		nl = "\r\n"
	}
	prefix := ""
	if len(before) > 0 && before[len(before)-1] != '\n' {
		prefix = nl
	}
	block := "# DDDA Connector BEGIN " + lease + nl + "127.0.0.1 " + Domain + " # DDDA Connector " + lease + nl + "# DDDA Connector END " + lease + nl
	s := State{CreatedID: created, Schema: 1, Lease: lease, Owner: owner, Before: before, Added: []byte(prefix + block), BeforeHash: sum(before)}
	if e = save(m.Backup, s, false); e != nil {
		return e
	}
	if e = save(m.Journal, s, true); e != nil {
		return e
	}
	journalReady = true
	current, e := f.Read()
	if e != nil || !bytes.Equal(current, before) {
		return ErrRecovery
	}
	return f.Write(append(append([]byte{}, before...), s.Added...))
}
func (m Manager) Recover() error {
	s, e := readState(m.Journal)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return ErrRecovery
	}
	if m.OwnerAlive != nil && m.OwnerAlive(s.Owner) {
		return errors.New("another connector session is active")
	}
	return m.Restore(s.Lease)
}
func (m Manager) RecoverOwned(owner Owner) error {
	s, e := readState(m.Journal)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return ErrRecovery
	}
	if s.Owner == owner {
		return m.Restore(s.Lease)
	}
	return m.Recover()
}
func (m Manager) Restore(lease string) error {
	s, e := readState(m.Journal)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil || lease != s.Lease {
		return ErrRecovery
	}
	var f Locked
	var owned *lockedFile
	if s.CreatedID != "" {
		if len(s.Before) != 0 {
			return ErrRecovery
		}
		owned, e = openSpecial(m.Path, false)
		if os.IsNotExist(e) {
			return os.Remove(m.Journal)
		}
		if e != nil {
			return e
		}
		if owned.identity() != s.CreatedID {
			owned.Close()
			return ErrRecovery
		}
		f = owned
	} else {
		f, e = m.lock()
		if e != nil {
			return e
		}
	}
	defer f.Close()
	current, e := f.Read()
	if e != nil {
		return e
	}
	var after []byte
	if s.Restoring && interruptedWrite(current, s.RestoreBefore, s.RestoreAfter) {
		after = s.RestoreAfter
	} else if bytes.Equal(current, s.Before) {
		after = current
	} else if bytes.Equal(current, append(append([]byte{}, s.Before...), s.Added...)) {
		after = s.Before
	} else if bytes.HasPrefix(current, s.Before) && len(current) > len(s.Before) && len(current) < len(s.Before)+len(s.Added) && bytes.Equal(current[len(s.Before):], s.Added[:len(current)-len(s.Before)]) {
		after = s.Before
	} else {
		// Remove only the exact owned block. Keep a separator newline when an
		// external edit means deleting it could join unrelated hosts lines.
		block := s.Added
		if len(block) > 0 && (block[0] == '\n' || block[0] == '\r') {
			if block[0] == '\r' {
				block = block[2:]
			} else {
				block = block[1:]
			}
		}
		if bytes.Count(current, block) != 1 {
			return ErrRecovery
		}
		i := bytes.Index(current, block)
		if i > 0 && current[i-1] != '\n' {
			return ErrRecovery
		}
		after = append(append([]byte{}, current[:i]...), current[i+len(block):]...)
	}
	s.Restoring = true
	s.RestoreBefore = append([]byte{}, current...)
	s.RestoreAfter = append([]byte{}, after...)
	if e = save(m.Journal, s, false); e != nil {
		return e
	}
	latest, e := f.Read()
	if e != nil || !bytes.Equal(latest, current) {
		return ErrRecovery
	}
	if owned != nil && len(after) == 0 {
		if e = owned.removeOwned(); e != nil {
			return e
		}
	} else if e = f.Write(after); e != nil {
		return e
	}
	return os.Remove(m.Journal)
}
func interruptedWrite(current, before, after []byte) bool {
	if bytes.Equal(current, before) || bytes.Equal(current, after) {
		return true
	}
	if len(current) != len(before) {
		return false
	}
	n := 0
	for n < len(current) && n < len(after) && current[n] == after[n] {
		n++
	}
	return bytes.Equal(current[n:], before[n:])
}
