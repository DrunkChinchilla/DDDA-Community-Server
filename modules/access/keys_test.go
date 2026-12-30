package access

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func keyFixture(t *testing.T) (*KeyManager, string, string, string, *Directory) {
	t.Helper()
	dir := t.TempDir()
	rp, kp := filepath.Join(dir, "participants.json"), filepath.Join(dir, "keys.json")
	r := Registry{Schema: 1, Transport: TransportGateway, Participants: []Enrollment{{Participant: "a", GalaxyUser: "0200000000000001", GOGUserID: "1", IDSource: ProfileUserSource}, {Participant: "b", GalaxyUser: "0200000000000002", GOGUserID: "2", IDSource: ProfileUserSource}}}
	raw, _ := json.Marshal(r)
	os.WriteFile(rp, raw, 0600)
	d, e := NewGatewayDirectory(r.Participants)
	if e != nil {
		t.Fatal(e)
	}
	token, _, e := EditKeys(kp, "a", "", "", time.Time{})
	if e != nil {
		t.Fatal(e)
	}
	m, e := NewKeyManager(kp, rp, d)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(m.Close)
	return m, token, kp, rp, d
}
func TestAccessKeyValidInvalidAndNoIPOrClaimAuthentication(t *testing.T) {
	m, token, kp, _, d := keyFixture(t)
	s, e := m.Authenticate(context.Background(), []byte(token))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Release()
	p, e := s.Bind(context.Background(), "0200000000000001")
	if e != nil || p.GOGVerified || d.Validate(context.Background(), p) != nil {
		t.Fatal("bad bound identity")
	}
	if _, e = s.Bind(context.Background(), "0200000000000002"); e == nil {
		t.Fatal("impersonation accepted")
	}
	if _, e = d.Authenticate(context.Background(), Evidence{ClaimedUser: "0200000000000001"}); e == nil {
		t.Fatal("direct claim bypass")
	}
	if _, e = m.Authenticate(context.Background(), []byte(strings.Repeat("x", 87))); e == nil || strings.Contains(e.Error(), token) {
		t.Fatal("invalid key accepted/leaked")
	}
	raw, _ := os.ReadFile(kp)
	if strings.Contains(string(raw), token) || strings.Contains(string(raw), strings.Split(token, ".")[2]) {
		t.Fatal("plaintext key persisted")
	}
}
func TestAccessKeyRotationRevocationAndActiveSessions(t *testing.T) {
	m, token, kp, _, _ := keyFixture(t)
	s, e := m.Authenticate(context.Background(), []byte(token))
	if e != nil {
		t.Fatal(e)
	}
	id, _ := tokenID(token)
	next, info, e := EditKeys(kp, "", id, "", time.Time{})
	if e != nil {
		t.Fatal(e)
	}
	if s.Validate(context.Background()) == nil {
		t.Fatal("old session survived rotation")
	}
	select {
	case <-s.Done():
	default:
		t.Fatal("session not terminated")
	}
	if _, e = m.Authenticate(context.Background(), []byte(token)); e == nil {
		t.Fatal("old key survived")
	}
	s2, e := m.Authenticate(context.Background(), []byte(next))
	if e != nil {
		t.Fatal(e)
	}
	defer s2.Release()
	if _, _, e = EditKeys(kp, "", "", info.ID, time.Time{}); e != nil {
		t.Fatal(e)
	}
	if s2.Validate(context.Background()) == nil {
		t.Fatal("revoked session survived")
	}
	if _, e = m.Authenticate(context.Background(), []byte(next)); e == nil {
		t.Fatal("revoked key accepted")
	}
}
func TestAccessKeyExpiryParticipantRevocationAndFailClosedReload(t *testing.T) {
	for _, kind := range []string{"expiry", "participant", "broken-file"} {
		t.Run(kind, func(t *testing.T) {
			m, token, kp, rp, _ := keyFixture(t)
			s, e := m.Authenticate(context.Background(), []byte(token))
			if e != nil {
				t.Fatal(e)
			}
			defer s.Release()
			switch kind {
			case "expiry":
				f, _ := ReadKeys(kp)
				f.Keys[0].Issued = time.Now().Add(-time.Hour)
				f.Keys[0].Expires = time.Now().Add(-time.Second)
				raw, _ := json.Marshal(f)
				os.WriteFile(kp, raw, 0600)
			case "participant":
				r, _ := ReadRegistry(rp)
				r.Participants[0].Revoked = true
				raw, _ := json.Marshal(r)
				os.WriteFile(rp, raw, 0600)
			case "broken-file":
				os.WriteFile(kp, []byte("invalid"), 0600)
			}
			if s.Validate(context.Background()) == nil {
				t.Fatal("invalidated credential continued")
			}
			if _, e = m.Authenticate(context.Background(), []byte(token)); e == nil {
				t.Fatal("invalid key admitted")
			}
		})
	}
}
func TestAccessKeyLimitsAndMetadataValidation(t *testing.T) {
	m, token, kp, _, _ := keyFixture(t)
	sessions := []*KeySession{}
	for i := 0; i < 16; i++ {
		s, e := m.Authenticate(context.Background(), []byte(token))
		if e != nil {
			t.Fatal(e)
		}
		sessions = append(sessions, s)
	}
	defer func() {
		for _, s := range sessions {
			s.Release()
		}
	}()
	if _, e := m.Authenticate(context.Background(), []byte(token)); !errors.Is(e, ErrSessionCapacity) {
		t.Fatal("session quota missing")
	}
	if _, _, e := EditKeys(kp, "a", "", "", time.Time{}); e == nil {
		t.Fatal("second active key accepted")
	}
	if _, _, e := EditKeys(kp, "b", "", "", time.Now().Add(-time.Hour)); e == nil {
		t.Fatal("past expiry accepted")
	}
}

func TestGatewayEnrollmentAndKeyHistoryBeyondBetaLimits(t *testing.T) {
	manager, token, keyPath, registryPath, _ := keyFixture(t)
	registry, err := ReadRegistry(registryPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewGatewayDirectory(registry.Participants[:1]); err != nil {
		t.Fatal("single gateway participant rejected", err)
	}
	old := token
	for i := 0; i < 80; i++ {
		id, err := tokenID(token)
		if err != nil {
			t.Fatal(err)
		}
		token, _, err = EditKeys(keyPath, "", id, "", time.Time{})
		if err != nil {
			t.Fatalf("rotation %d: %v", i+1, err)
		}
	}
	keys, err := ReadKeys(keyPath)
	if err != nil || len(keys.Keys) != 81 {
		t.Fatalf("reading retained key history: %d records, %v", len(keys.Keys), err)
	}
	if _, err := manager.Authenticate(context.Background(), []byte(old)); err == nil {
		t.Fatal("old key became active")
	}
	session, err := manager.Authenticate(context.Background(), []byte(token))
	if err != nil {
		t.Fatal(err)
	}
	session.Release()
}
