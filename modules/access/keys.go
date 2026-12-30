package access

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var ErrCredential = errors.New("access denied")
var ErrSessionCapacity = fmt.Errorf("%w: session capacity", ErrCredential)

type KeyInfo struct {
	ID          string    `json:"id"`
	Participant string    `json:"participant"`
	Issued      time.Time `json:"issued_utc"`
	Expires     time.Time `json:"expires_utc,omitempty"`
	Disabled    bool      `json:"disabled"`
}
type KeyRecord struct {
	KeyInfo
	Verifier string `json:"verifier"`
}

func sameKey(a, b KeyRecord) bool {
	return a.ID == b.ID && a.Participant == b.Participant && a.Disabled == b.Disabled && a.Verifier == b.Verifier && a.Issued.Equal(b.Issued) && a.Expires.Equal(b.Expires)
}

type KeyFile struct {
	Schema int         `json:"schema"`
	Keys   []KeyRecord `json:"keys"`
}

func keyDigest(token string) string {
	s := sha256.Sum256([]byte("ddda-access-key-v1\x00" + token))
	return hex.EncodeToString(s[:])
}
func tokenID(token string) (string, error) {
	p := strings.Split(token, ".")
	if len(p) != 3 || p[0] != "DDDA1" || len(p[1]) != 16 || len(p[2]) != 64 || strings.ToLower(p[1]) != p[1] || strings.ToLower(p[2]) != p[2] {
		return "", ErrCredential
	}
	if _, e := hex.DecodeString(p[1]); e != nil {
		return "", ErrCredential
	}
	if _, e := hex.DecodeString(p[2]); e != nil {
		return "", ErrCredential
	}
	return p[1], nil
}
func (k KeyFile) Validate() error {
	if k.Schema != 1 {
		return ErrCredential
	}
	seen := map[string]bool{}
	active := map[string]bool{}
	for _, r := range k.Keys {
		b, e := hex.DecodeString(r.ID)
		v, ve := hex.DecodeString(r.Verifier)
		if e != nil || ve != nil || len(b) != 8 || len(v) != 32 || seen[r.ID] || r.Participant == "" || r.Issued.IsZero() || (!r.Expires.IsZero() && !r.Expires.After(r.Issued)) {
			return ErrCredential
		}
		seen[r.ID] = true
		if !r.Disabled {
			if active[r.Participant] {
				return ErrCredential
			}
			active[r.Participant] = true
		}
	}
	return nil
}
func ReadKeys(path string) (KeyFile, error) {
	var f KeyFile
	if ReadPrivateJSON(path, MaxEnrollmentFileBytes, &f) != nil || f.Validate() != nil {
		return f, ErrCredential
	}
	return f, nil
}

// EditKeys persists only verifiers. The returned plaintext is the one issuance
// result; no error, metadata list or file contains it. Call only from local CLI.
func EditKeys(path, participant, rotateID, revokeID string, expires time.Time) (string, KeyInfo, error) {
	var info KeyInfo
	if path == "" {
		return "", info, ErrCredential
	}
	lock, e := os.OpenFile(path+".edit-lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return "", info, ErrCredential
	}
	defer os.Remove(lock.Name())
	if lock.Close() != nil {
		return "", info, ErrCredential
	}
	f := KeyFile{Schema: 1, Keys: []KeyRecord{}}
	if st, e := os.Lstat(path); e == nil {
		if !st.Mode().IsRegular() {
			return "", info, ErrCredential
		}
		var err error
		f, err = ReadKeys(path)
		if err != nil {
			return "", info, err
		}
	} else if !os.IsNotExist(e) {
		return "", info, ErrCredential
	}
	if rotateID != "" || revokeID != "" {
		found := false
		for i := range f.Keys {
			r := &f.Keys[i]
			if r.ID == rotateID || r.ID == revokeID {
				if participant != "" && participant != r.Participant {
					return "", info, ErrCredential
				}
				participant = r.Participant
				r.Disabled = true
				info = r.KeyInfo
				found = true
			}
		}
		if !found {
			return "", info, ErrCredential
		}
	}
	token := ""
	if revokeID == "" {
		now := time.Now().UTC()
		if participant == "" || !expires.IsZero() && !expires.After(now) {
			return "", info, ErrCredential
		}
		for _, r := range f.Keys {
			if r.Participant == participant && !r.Disabled {
				return "", info, errors.New("active key exists; rotate it")
			}
		}
		var id [8]byte
		var secret [32]byte
		if _, e = rand.Read(id[:]); e != nil {
			return "", info, ErrCredential
		}
		if _, e = rand.Read(secret[:]); e != nil {
			return "", info, ErrCredential
		}
		token = "DDDA1." + hex.EncodeToString(id[:]) + "." + hex.EncodeToString(secret[:])
		info = KeyInfo{ID: hex.EncodeToString(id[:]), Participant: participant, Issued: now, Expires: expires}
		f.Keys = append(f.Keys, KeyRecord{info, keyDigest(token)})
	}
	if f.Validate() != nil {
		return "", info, ErrCredential
	}
	if WritePrivateJSON(path, f) != nil {
		return "", info, ErrCredential
	}
	return token, info, nil
}

type KeyManager struct {
	mu, reloadMu       sync.Mutex
	path, registryPath string
	directory          *Directory
	records            map[string]KeyRecord
	sessions           map[*KeySession]bool
	maxSessions        int
	maxPerParticipant  int
	failed, closed     bool
	community          bool
	reloadRejected     bool // protected by reloadMu
	cancel             context.CancelFunc
}
type KeySession struct {
	manager     *KeyManager
	record      KeyRecord
	participant Participant
	done        chan struct{}
	once        sync.Once
	timer       *time.Timer
}

func NewKeyManager(path, registryPath string, d *Directory) (*KeyManager, error) {
	return NewKeyManagerWithLimits(path, registryPath, d, 32, 16)
}

func NewKeyManagerWithLimits(path, registryPath string, d *Directory, maxSessions, maxPerParticipant int) (*KeyManager, error) {
	return newKeyManager(path, registryPath, d, maxSessions, maxPerParticipant, false)
}

func NewCommunityKeyManager(path, registryPath string, d *Directory, maxSessions, maxPerParticipant int) (*KeyManager, error) {
	return newKeyManager(path, registryPath, d, maxSessions, maxPerParticipant, true)
}

func newKeyManager(path, registryPath string, d *Directory, maxSessions, maxPerParticipant int, community bool) (*KeyManager, error) {
	if d == nil || !d.gateway || maxSessions < 1 || maxPerParticipant < 1 || maxPerParticipant > maxSessions {
		return nil, ErrCredential
	}
	m := &KeyManager{
		path: path, registryPath: registryPath, directory: d,
		records: map[string]KeyRecord{}, sessions: map[*KeySession]bool{},
		maxSessions: maxSessions, maxPerParticipant: maxPerParticipant, community: community,
	}
	if m.Reload() != nil {
		return nil, ErrCredential
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	go func() {
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				_ = m.Reload()
			}
		}
	}()
	return m, nil
}
func (m *KeyManager) fail() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failed = true
	for s := range m.sessions {
		s.end()
		delete(m.sessions, s)
	}
}
func (m *KeyManager) Reload() error {
	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()
	if err := m.reload(); err != nil {
		if !m.community {
			m.fail()
		} else if !m.reloadRejected {
			log.Print("Community access update rejected; keeping the last valid registry and keys")
			m.reloadRejected = true
		}
		return err
	}
	if m.reloadRejected {
		log.Print("Community access files are valid again")
		m.reloadRejected = false
	}
	return nil
}

func (m *KeyManager) reload() error {
	// CLI enrollment publishes the participant before its first key. Reading
	// keys first avoids pairing the new key with a registry from before enrollment.
	f, e := ReadKeys(m.path)
	if e != nil {
		return ErrCredential
	}
	registry, e := ReadRegistry(m.registryPath)
	if e != nil {
		return ErrCredential
	}
	next := map[string]KeyRecord{}
	for _, r := range f.Keys {
		next[r.ID] = r
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failed || m.closed {
		return ErrCredential
	}
	if m.community {
		for id, previous := range m.records {
			current, ok := next[id]
			if !ok || previous.Disabled && !current.Disabled {
				return ErrCredential
			}
			previous.Disabled = current.Disabled
			if !sameKey(previous, current) {
				return ErrCredential
			}
		}
	}
	if m.directory.publishGateway(registry, next, m.community) != nil {
		return ErrCredential
	}
	m.records = next
	for s := range m.sessions {
		r, ok := next[s.record.ID]
		if !ok || !sameKey(r, s.record) || !m.recordValid(r) {
			s.end()
			delete(m.sessions, s)
		}
	}
	return nil
}
func (m *KeyManager) recordValid(r KeyRecord) bool {
	if r.Disabled || !r.Expires.IsZero() && !time.Now().Before(r.Expires) {
		return false
	}
	m.directory.mu.RLock()
	member := m.directory.byID[r.Participant]
	valid := member != nil && !member.enrollment.Revoked
	m.directory.mu.RUnlock()
	return valid
}
func (m *KeyManager) Authenticate(ctx context.Context, token []byte) (*KeySession, error) {
	id, err := tokenID(string(token))
	if err != nil || ctx.Err() != nil || m.Reload() != nil && !m.community {
		return nil, ErrCredential
	}
	if ctx.Err() != nil {
		return nil, ErrCredential
	}
	digest := keyDigest(string(token))
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.records[id]
	expected := r.Verifier
	if !ok {
		expected = strings.Repeat("0", 64)
	}
	same := subtle.ConstantTimeCompare([]byte(digest), []byte(expected)) == 1
	if m.failed || m.closed || !same || !ok || !m.recordValid(r) {
		return nil, ErrCredential
	}
	if len(m.sessions) >= m.maxSessions {
		return nil, ErrSessionCapacity
	}
	count := 0
	for s := range m.sessions {
		if s.record.Participant == r.Participant {
			count++
		}
	}
	if count >= m.maxPerParticipant {
		return nil, ErrSessionCapacity
	}
	m.directory.mu.RLock()
	member := m.directory.byID[r.Participant]
	p := Participant{ID: r.Participant, GalaxyUserID: member.id, Method: "administrator_access_key", epoch: member.epoch, remote: member.ip, done: member.done}
	m.directory.mu.RUnlock()
	s := &KeySession{manager: m, record: r, participant: p, done: make(chan struct{})}
	m.sessions[s] = true
	if !r.Expires.IsZero() {
		s.timer = time.AfterFunc(time.Until(r.Expires), s.Release)
	}
	go func() {
		select {
		case <-p.done:
			s.Release()
		case <-s.done:
		}
	}()
	return s, nil
}
func (s *KeySession) Done() <-chan struct{} { return s.done }
func (s *KeySession) end() {
	s.once.Do(func() {
		close(s.done)
		if s.timer != nil {
			s.timer.Stop()
		}
	})
}
func (s *KeySession) Release() {
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	s.end()
	delete(s.manager.sessions, s)
}
func (s *KeySession) Validate(ctx context.Context) error {
	if ctx.Err() != nil || s.manager.Reload() != nil && !s.manager.community {
		return ErrCredential
	}
	select {
	case <-s.done:
		return ErrCredential
	default:
	}
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	if !s.manager.sessions[s] || !s.manager.recordValid(s.record) {
		return ErrCredential
	}
	return nil
}
func (s *KeySession) Bind(ctx context.Context, claim string) (Participant, error) {
	if s.Validate(ctx) != nil {
		return Participant{}, ErrCredential
	}
	id, e := strconv.ParseUint(claim, 16, 64)
	if e != nil || id != s.participant.GalaxyUserID {
		return Participant{}, ErrClaimMismatch
	}
	p := s.participant
	p.credential = s
	return p, nil
}
func (m *KeyManager) Close() {
	if m.cancel != nil {
		m.cancel()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for s := range m.sessions {
		s.end()
		delete(m.sessions, s)
	}
}
