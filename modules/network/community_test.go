package network

import (
	"github.com/atvaark/dragons-dogma-server/internal/testsupport"
	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/db"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func communityFixture(t *testing.T) gatewayFixture {
	f := testsupport.Keys(t)
	outer, native := testsupport.Cert(t, "gateway.test"), testsupport.Cert(t, "native.test")
	path := filepath.Join(t.TempDir(), "synthetic.community.db")
	d, e := db.OpenCommunity(path, db.RewardStorageOptions{})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { d.Close() })
	cfg := ServerConfig{GatewayOnly: true, Mode: access.Community, Identity: f.Directory, AccessPolicy: access.CommunityPolicy{Directory: f.Directory}, CertFile: native.CertPath, KeyFile: native.KeyPath, BindAddress: "127.0.0.1", EmptyUnknownUserAreas: true}
	return startTestGateway(t, f, outer, native, cfg, d, d, path)
}
func TestCommunitySimultaneousPlayersAndRepeatedExchange(t *testing.T) {
	g := communityFixture(t)
	a, b := g.connector(t, g.auth.TokenA), g.connector(t, g.auth.TokenB)
	ca := authClaimClient(t, a.Addr().String(), g.native.Roots, "0200000000000001", true)
	cb := authClaimClient(t, b.Addr().String(), g.native.Roots, "0200000000000002", true)
	readTarget(t, ca, automaticB+1)
	write := func(c *ClientConn, area *UserArea) {
		submitAutomatic(t, c, area)
		mustReceive(t, c, &TusUserAreaWriteResponseFooter{})
	}
	refs := []UserAreaItem{0, 1, 2, 3, 0}
	for _, ref := range refs {
		readTarget(t, ca, automaticB)
		area := automaticArea()
		area.Slots[0].Items[0] = ref
		write(ca, area)
		write(ca, area)
		r, _ := readTarget(t, cb, automaticB)
		if r.Slots[0] != area.Slots[0] {
			t.Fatal("missing sender reference")
		}
		write(cb, NewUserArea())
		write(cb, NewUserArea())
	}
	snap, e := g.data.GetRewardSnapshot(automaticB)
	if e != nil || snap.Generation != uint64(2*len(refs)) {
		t.Fatalf("generation %v %v", snap.Generation, e)
	}
	authClaimClient(t, a.Addr().String(), g.native.Roots, "0200000000000002", false)
}
func TestCommunityStaleConsumption(t *testing.T) {
	g := communityFixture(t)
	a, b := g.connector(t, g.auth.TokenA), g.connector(t, g.auth.TokenB)
	ca := authClaimClient(t, a.Addr().String(), g.native.Roots, "0200000000000001", true)
	cb := authClaimClient(t, b.Addr().String(), g.native.Roots, "0200000000000002", true)
	readTarget(t, ca, automaticB)
	submitAutomatic(t, ca, automaticArea())
	mustReceive(t, ca, &TusUserAreaWriteResponseFooter{})
	readTarget(t, cb, automaticB)
	area, _ := readTarget(t, ca, automaticB)
	area.Slots[0].ItemsCount = 2
	area.Slots[0].Items[1] = 7
	submitAutomatic(t, ca, area)
	mustReceive(t, ca, &TusUserAreaWriteResponseFooter{})
	// A second connection for the same recipient must not refresh cb's stale base.
	fresh := authClaimClient(t, b.Addr().String(), g.native.Roots, "0200000000000002", true)
	readTarget(t, fresh, automaticB)
	submitAutomatic(t, cb, NewUserArea())
	expectClosed(t, cb)
	s, e := g.data.GetRewardSnapshot(automaticB)
	if e != nil || s.Generation != 2 || s.Rewards.UserArea.Slots[0].ItemsCount != 2 {
		t.Fatal("stale clear accepted")
	}
}

func TestCommunityDelayedConsumptionAfterReferenceReuse(t *testing.T) {
	g := communityFixture(t)
	a, b := g.connector(t, g.auth.TokenA), g.connector(t, g.auth.TokenB)
	sender := authClaimClient(t, a.Addr().String(), g.native.Roots, "0200000000000001", true)
	delayed := authClaimClient(t, b.Addr().String(), g.native.Roots, "0200000000000002", true)
	recipient := authClaimClient(t, b.Addr().String(), g.native.Roots, "0200000000000002", true)
	send := func() {
		readTarget(t, sender, automaticB)
		submitAutomatic(t, sender, automaticArea())
		mustReceive(t, sender, &TusUserAreaWriteResponseFooter{})
	}

	send()
	first, _ := readTarget(t, delayed, automaticB)
	readTarget(t, recipient, automaticB)
	submitAutomatic(t, recipient, NewUserArea())
	mustReceive(t, recipient, &TusUserAreaWriteResponseFooter{})

	send()
	current, _ := readTarget(t, recipient, automaticB)
	if *current != *first {
		t.Fatal("test requires identical wire snapshots in different storage generations")
	}
	submitAutomatic(t, delayed, NewUserArea())
	expectClosed(t, delayed)
	s, err := g.data.GetRewardSnapshot(automaticB)
	if err != nil || s.Generation != 3 || s.Rewards.UserArea.Slots[0].ItemsCount != 1 {
		t.Fatalf("delayed consume removed the reused reference: generation %d, error %v", s.Generation, err)
	}
	submitAutomatic(t, recipient, NewUserArea())
	mustReceive(t, recipient, &TusUserAreaWriteResponseFooter{})
	if after, _ := readTarget(t, recipient, automaticB); *after != *NewUserArea() {
		t.Fatal("consume based on the current generation failed")
	}
}

func TestCommunityReverseDirectionAndRevocation(t *testing.T) {
	g := communityFixture(t)
	b := g.connector(t, g.auth.TokenB)
	client := func() *ClientConn {
		return authClaimClient(t, b.Addr().String(), g.native.Roots, "0200000000000002", true)
	}
	c := client()
	mustSend(t, c, &TusUserAreaWriteRequestHeader{User: "0200000000000000", DataLength: 2048})
	expectClosed(t, c)
	c = client()
	readTarget(t, c, automaticA)
	area := automaticArea()
	area.Slots[0].User = automaticB
	data, e := WriteUserArea(area)
	if e != nil {
		t.Fatal(e)
	}
	mustSend(t, c, &TusUserAreaWriteRequestHeader{User: "0200000000000001", DataLength: uint32(len(data))})
	mustReceive(t, c, &TusUserAreaWriteResponseHeader{})
	sendChunk(t, c, 0, data)
	mustSend(t, c, &TusUserAreaWriteRequestFooter{})
	mustReceive(t, c, &TusUserAreaWriteResponseFooter{})
	s, e := g.data.GetRewardSnapshot(automaticA)
	if e != nil || s.Generation != 1 {
		t.Fatal(e)
	}
	if _, _, e := access.EditKeys(g.auth.KeyPath, "", "", strings.Split(g.auth.TokenB, ".")[1], time.Time{}); e != nil {
		t.Fatal(e)
	}
	expectClosed(t, c)
}

func TestCommunitySplitNativeStreams(t *testing.T) {
	g := communityFixture(t)
	a := g.connector(t, g.auth.TokenA)
	stream := func() *ClientConn {
		return authClaimClient(t, a.Addr().String(), g.native.Roots, "0200000000000001", true)
	}
	c := stream()
	readTarget(t, c, automaticA)
	c.Close()
	c = stream()
	readTarget(t, c, automaticB)
	c.Close()
	c = stream()
	submitAutomatic(t, c, automaticArea())
	mustReceive(t, c, &TusUserAreaWriteResponseFooter{})
	c.Close()
	r, _ := readTarget(t, stream(), automaticB)
	if *r != *automaticArea() {
		t.Fatal("cross-stream reference lost")
	}
}
