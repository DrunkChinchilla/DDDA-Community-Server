package testsupport

import (
	"encoding/json"
	"github.com/atvaark/dragons-dogma-server/modules/access"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type AccessFixture struct {
	Directory                             *access.Directory
	Manager                               *access.KeyManager
	TokenA, TokenB, KeyPath, RegistryPath string
}

func Keys(t *testing.T) AccessFixture {
	t.Helper()
	dir := t.TempDir()
	rp, kp := filepath.Join(dir, "participants.json"), filepath.Join(dir, "keys.json")
	r := access.Registry{Schema: 1, Transport: access.TransportGateway, Participants: []access.Enrollment{{Participant: "a", GalaxyUser: "0200000000000001", GOGUserID: "1", IDSource: access.ProfileUserSource}, {Participant: "b", GalaxyUser: "0200000000000002", GOGUserID: "2", IDSource: access.ProfileUserSource}}}
	raw, _ := json.Marshal(r)
	if os.WriteFile(rp, raw, 0600) != nil {
		t.Fatal("registry fixture")
	}
	a, _, e := access.EditKeys(kp, "a", "", "", time.Time{})
	if e != nil {
		t.Fatal(e)
	}
	b, _, e := access.EditKeys(kp, "b", "", "", time.Time{})
	if e != nil {
		t.Fatal(e)
	}
	d, e := access.NewGatewayDirectory(r.Participants)
	if e != nil {
		t.Fatal(e)
	}
	m, e := access.NewKeyManager(kp, rp, d)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(m.Close)
	return AccessFixture{Directory: d, Manager: m, TokenA: a, TokenB: b, KeyPath: kp, RegistryPath: rp}
}
