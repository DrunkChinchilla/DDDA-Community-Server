package network

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/internal/testsupport"
	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/db"
)

const queuedTarget = automaticB + 1

func sendQueue(t *testing.T, c *ClientConn, target uint64, a *UserArea, success bool) {
	t.Helper()
	data, err := WriteUserArea(a)
	if err != nil {
		t.Fatal(err)
	}
	mustSend(t, c, &TusUserAreaWriteRequestHeader{User: fmt.Sprintf("%016X", target), DataLength: uint32(len(data))})
	mustReceive(t, c, &TusUserAreaWriteResponseHeader{})
	sendChunk(t, c, 0, data[:1024])
	sendChunk(t, c, 1024, data[1024:])
	mustSend(t, c, &TusUserAreaWriteRequestFooter{})
	if success {
		mustReceive(t, c, &TusUserAreaWriteResponseFooter{})
	} else {
		expectClosed(t, c)
	}
}

func TestQueuedUnknownThenEnrolledReward(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restart.community.db")
	t.Run("send", func(t *testing.T) {
		g := communityFixture(t)
		a, b := g.connector(t, g.auth.TokenA), g.connector(t, g.auth.TokenB)
		ca := authClaimClient(t, a.Addr().String(), g.native.Roots, "0200000000000001", true)
		cb := authClaimClient(t, b.Addr().String(), g.native.Roots, "0200000000000002", true)
		empty, _ := readTarget(t, ca, queuedTarget)
		if *empty != *NewUserArea() {
			t.Fatal("unexpected initial view")
		}
		sendQueue(t, ca, queuedTarget, automaticArea(), true)
		sendQueue(t, ca, queuedTarget, automaticArea(), true)
		// Same authenticated stream must continue to the enrolled recipient.
		readTarget(t, ca, automaticB)
		submitAutomatic(t, ca, automaticArea())
		mustReceive(t, ca, &TusUserAreaWriteResponseFooter{})
		actual, _ := readTarget(t, cb, automaticB)
		if *actual != *automaticArea() {
			t.Fatal("enrolled reward missing")
		}
		other, _ := readTarget(t, cb, queuedTarget)
		if *other != *NewUserArea() {
			t.Fatal("other sender exposed")
		}
		other = automaticArea()
		other.Slots[0].User = automaticB
		sendQueue(t, cb, queuedTarget, other, true)
		check, _ := readTarget(t, cb, queuedTarget)
		if *check != *other {
			t.Fatal("sender B did not receive own virtual slot")
		}
		own, _ := readTarget(t, ca, queuedTarget)
		if *own != *automaticArea() {
			t.Fatal("sender A view changed")
		}
		own.Slots[0].ItemsCount = 2
		own.Slots[0].Items[1] = 7
		sendQueue(t, ca, queuedTarget, own, true)
		snap, err := g.data.GetRewardSnapshot(queuedTarget)
		if err != nil || snap.Generation != 3 {
			t.Fatal("incorrect generation", err)
		}
		if err := g.data.BackupTo(path); err != nil {
			t.Fatal(err)
		}
	})
	if t.Failed() {
		return
	}
	t.Run("enroll_after_restart", func(t *testing.T) {
		f := testsupport.Keys(t)
		f.Manager.Close()
		r, err := access.ReadRegistry(f.RegistryPath)
		if err != nil {
			t.Fatal(err)
		}
		r.Participants = append(r.Participants, access.Enrollment{Participant: "c", GalaxyUser: "0200000000000003", GOGUserID: "3", IDSource: access.ProfileUserSource})
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(f.RegistryPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		token, _, err := access.EditKeys(f.KeyPath, "c", "", "", time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		f.Directory, err = access.NewGatewayDirectory(r.Participants)
		if err != nil {
			t.Fatal(err)
		}
		f.Manager, err = access.NewKeyManager(f.KeyPath, f.RegistryPath, f.Directory)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(f.Manager.Close)
		d, err := db.OpenCommunity(path, db.RewardStorageOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		outer, native := testsupport.Cert(t, "gateway.test"), testsupport.Cert(t, "native.test")
		cfg := ServerConfig{GatewayOnly: true, Mode: access.Community, Identity: f.Directory, AccessPolicy: access.CommunityPolicy{Directory: f.Directory}, CertFile: native.CertPath, KeyFile: native.KeyPath, BindAddress: "127.0.0.1", EmptyUnknownUserAreas: true}
		g := startTestGateway(t, f, outer, native, cfg, d, d, path)
		cc := authClaimClient(t, g.connector(t, token).Addr().String(), native.Roots, "0200000000000003", true)
		full, _ := readTarget(t, cc, queuedTarget)
		if full.Revision != 2 || full.Slots[0].User != automaticA || full.Slots[0].ItemsCount != 2 || full.Slots[0].Items[1] != 7 || full.Slots[1].User != automaticB || full.Slots[1].ItemsCount != 1 {
			t.Fatal("queued slots lost")
		}
		sendQueue(t, cc, queuedTarget, NewUserArea(), true)
		after, _ := readTarget(t, cc, queuedTarget)
		if *after != *NewUserArea() {
			t.Fatal("consume failed")
		}
	})
}

func TestQueueIsolation(t *testing.T) {
	g := communityFixture(t)
	a := g.connector(t, g.auth.TokenA)
	client := func() *ClientConn {
		return authClaimClient(t, a.Addr().String(), g.native.Roots, "0200000000000001", true)
	}
	sendQueue(t, client(), queuedTarget, automaticArea(), false)
	c := client()
	readTarget(t, c, queuedTarget)
	sendQueue(t, c, queuedTarget, automaticArea(), true)
	for _, attack := range []string{"spoof", "extra_slot", "overwrite", "clear", "change_header", "replay"} {
		c := client()
		v, _ := readTarget(t, c, queuedTarget)
		switch attack {
		case "spoof":
			v.Slots[0].User = automaticB
		case "extra_slot":
			v.Slots[1] = v.Slots[0]
		case "overwrite":
			v.Slots[0].Items[0] = 1
		case "clear":
			v = NewUserArea()
		case "change_header":
			v.Unknown = 2
		case "replay":
			v.Slots[0].ItemsCount = 2
			v.Slots[0].Items[1] = 0
		}
		sendQueue(t, c, queuedTarget, v, false)
		s, e := g.data.GetRewardSnapshot(queuedTarget)
		if e != nil || s.Generation != 1 {
			t.Fatal(attack, e)
		}
	}
}

func TestQueueConcurrentStaleAndRefresh(t *testing.T) {
	g := communityFixture(t)
	a := g.connector(t, g.auth.TokenA)
	b := g.connector(t, g.auth.TokenB)
	ca := authClaimClient(t, a.Addr().String(), g.native.Roots, "0200000000000001", true)
	cb := authClaimClient(t, b.Addr().String(), g.native.Roots, "0200000000000002", true)
	readTarget(t, ca, queuedTarget)
	readTarget(t, cb, queuedTarget)
	sendQueue(t, ca, queuedTarget, automaticArea(), true)
	v := automaticArea()
	v.Slots[0].User = automaticB
	sendQueue(t, cb, queuedTarget, v, false)
	cb = authClaimClient(t, b.Addr().String(), g.native.Roots, "0200000000000002", true)
	readTarget(t, cb, queuedTarget)
	cb.Close()
	cb = authClaimClient(t, b.Addr().String(), g.native.Roots, "0200000000000002", true)
	sendQueue(t, cb, queuedTarget, v, true)
	snap, e := g.data.GetRewardSnapshot(queuedTarget)
	if e != nil || snap.Generation != 2 || snap.Rewards.Rewards[0].UserID != automaticA || snap.Rewards.Rewards[1].UserID != automaticB {
		t.Fatal("stale send lost data", e)
	}
}
