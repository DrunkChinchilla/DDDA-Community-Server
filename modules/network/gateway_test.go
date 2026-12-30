package network

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/internal/testsupport"
	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/connector"
	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/atvaark/dragons-dogma-server/modules/game"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"github.com/atvaark/dragons-dogma-server/modules/tunnel"
)

type noHosts struct{}

func (noHosts) Apply(context.Context, string) error   { return nil }
func (noHosts) Restore(context.Context, string) error { return nil }

type gatewayFixture struct {
	s             *Server
	data          db.RewardDatabase
	auth          testsupport.AccessFixture
	outer, native testsupport.Certificate
	client        tunnel.ClientConfig
	dataPath      string
}

func newGatewayFixture(t *testing.T, experimental bool) gatewayFixture {
	return newGatewayFixtureOptions(t, experimental, nil)
}
func newGatewayFixtureOptions(t *testing.T, experimental bool, configure func(*ServerConfig, db.RewardDatabase) game.Database) gatewayFixture {
	t.Helper()
	f := testsupport.Keys(t)
	outer, native := testsupport.Cert(t, "gateway.test"), testsupport.Cert(t, "native.test")
	dataPath := filepath.Join(t.TempDir(), "synthetic.phase4a.db")
	data, e := db.NewDatabaseWithOptions(dataPath, db.RewardStorageOptions{})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { data.Close() })
	cfg := ServerConfig{GatewayOnly: true, Mode: access.Closed, Identity: f.Directory, AccessPolicy: access.ReadOnlyGroupPolicy{Directory: f.Directory}, CertFile: native.CertPath, KeyFile: native.KeyPath, BindAddress: "127.0.0.1"}
	if experimental {
		now := time.Now().UTC()
		p := rewardtest.Plan{Schema: 1, RunID: "gateway", WindowID: "send", Phase: "send", Sender: "0200000000000001", Recipient: "0200000000000002", Opens: now.Add(-time.Second), Expires: now.Add(time.Minute), Approval: rewardtest.Automatic, MaxWrites: 4}
		c, e := rewardtest.NewController(p, f.Directory, data.(rewardtest.Store), "")
		if e != nil {
			t.Fatal(e)
		}
		cfg.Mode = access.Experimental
		cfg.Trial = c
		cfg.AccessPolicy = c
	}
	var database game.Database = data
	if configure != nil {
		database = configure(&cfg, data)
	}
	return startTestGateway(t, f, outer, native, cfg, database, data, dataPath)
}

func startTestGateway(t *testing.T, f testsupport.AccessFixture, outer, native testsupport.Certificate, cfg ServerConfig, database game.Database, data db.RewardDatabase, dataPath string) gatewayFixture {
	s, e := NewServer(cfg, database)
	if e != nil {
		t.Fatal(e)
	}
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() {
		done <- s.ServeGateway(l, GatewayConfig{TLS: &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{tunnel.ALPN}, Certificates: []tls.Certificate{outer.TLS}}, Keys: f.Manager, AuthTimeout: time.Second})
	}()
	t.Cleanup(func() {
		ctx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		if e := s.Shutdown(ctx); e != nil {
			t.Error(e)
		}
		if e := <-done; e != nil {
			t.Error(e)
		}
	})
	return gatewayFixture{s: s, data: data, auth: f, outer: outer, native: native, client: tunnel.ClientConfig{Address: l.Addr().String(), ServerName: "gateway.test", TrustRoot: outer.RootPath}, dataPath: dataPath}
}
func (g gatewayFixture) connector(t *testing.T, token string) *connector.Engine {
	t.Helper()
	e, err := connector.Start(context.Background(), g.client, []byte(token), "127.0.0.1:0", "synthetic", noHosts{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Stop(context.Background()) })
	return e
}
func TestGatewayNativeTLSSequentialIdentityAssociation(t *testing.T) {
	g := newGatewayFixture(t, false)
	a, b := g.connector(t, g.auth.TokenA), g.connector(t, g.auth.TokenB)
	for _, tc := range []struct {
		e     *connector.Engine
		claim string
	}{{a, "0200000000000001"}, {b, "0200000000000002"}, {a, "0200000000000001"}} {
		c := authClaimClient(t, tc.e.Addr().String(), g.native.Roots, tc.claim, true)
		mustSend(t, c, &TusUserAreaReadRequestHeader{User: tc.claim})
		mustReceive(t, c, &TusUserAreaReadResponseHeader{})
		c.Close()
	}
}
func TestGatewayConcurrentTransportsCannotImpersonate(t *testing.T) {
	g := newGatewayFixture(t, false)
	a, b := g.connector(t, g.auth.TokenA), g.connector(t, g.auth.TokenB)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			e, claim := a, "0200000000000001"
			if i%2 == 1 {
				e, claim = b, "0200000000000002"
			}
			c := authClaimClient(t, e.Addr().String(), g.native.Roots, claim, true)
			c.Close()
		}(i)
	}
	wg.Wait()
	c := authClaimClient(t, a.Addr().String(), g.native.Roots, "0200000000000002", false)
	expectClosed(t, c)
}
func TestGatewayDirectBackendAndForwardingBypassRejected(t *testing.T) {
	g := newGatewayFixture(t, false)
	if l, e := g.s.Bind(); e == nil {
		l.Close()
		t.Fatal("raw backend exposed")
	}
	if _, e := g.auth.Directory.Authenticate(context.Background(), access.Evidence{ClaimedUser: "0200000000000001", Proof: []byte("X-Participant: a")}); e == nil {
		t.Fatal("unsigned forwarding trusted")
	}
	if _, e := g.client.Dial(context.Background(), []byte(strings.Repeat("0", 87)), tunnel.Stream); e == nil {
		t.Fatal("invalid key reached backend")
	}
	started := atomic.LoadInt64(&g.s.nativeStarts)
	if started != 0 {
		t.Fatal("unauthenticated traffic reached native handler")
	}
}

func TestGatewayCredentialRevokedBeforeAtomicCommit(t *testing.T) {
	g := newGatewayFixture(t, true)
	session, e := g.auth.Manager.Authenticate(context.Background(), []byte(g.auth.TokenA))
	if e != nil {
		t.Fatal(e)
	}
	defer session.Release()
	p, e := session.Bind(context.Background(), "0200000000000001")
	if e != nil {
		t.Fatal(e)
	}
	ctx := access.WithParticipant(context.Background(), p)
	r, e := userAreaToPawnRewards(automaticB, automaticArea())
	if e != nil {
		t.Fatal(e)
	}
	id := strings.Split(g.auth.TokenA, ".")[1]
	_, e = g.s.config.Trial.WriteObserved(ctx, automaticA, automaticB, r, func(kind string, _ rewardtest.Request) {
		if kind == "trial_candidate_captured" {
			if _, _, err := access.EditKeys(g.auth.KeyPath, "", "", id, time.Time{}); err != nil {
				t.Error(err)
			}
		}
	})
	if e == nil {
		t.Fatal("revoked credential committed")
	}
	snapshot, e := g.data.GetRewardSnapshot(automaticB)
	if e != nil || snapshot.Exists {
		t.Fatal("revoked write mutated head")
	}
}
func TestGatewayRevocationTerminatesAuthenticatedConnection(t *testing.T) {
	g := newGatewayFixture(t, false)
	engine := g.connector(t, g.auth.TokenA)
	c := authClaimClient(t, engine.Addr().String(), g.native.Roots, "0200000000000001", true)
	id := strings.Split(g.auth.TokenA, ".")[1]
	if _, _, e := access.EditKeys(g.auth.KeyPath, "", "", id, time.Time{}); e != nil {
		t.Fatal(e)
	}
	expectClosed(t, c)
	if _, e := g.client.Dial(context.Background(), []byte(g.auth.TokenA), tunnel.Stream); e == nil {
		t.Fatal("revoked key reconnected")
	}
}
func TestGatewayPreservesAutomaticTrialAndReadOnlyRestrictions(t *testing.T) {
	t.Run("automatic", func(t *testing.T) {
		g := newGatewayFixture(t, true)
		e := g.connector(t, g.auth.TokenA)
		c := authClaimClient(t, e.Addr().String(), g.native.Roots, "0200000000000001", true)
		submitAutomatic(t, c, automaticArea())
		mustReceive(t, c, &TusUserAreaWriteResponseFooter{})
		s, err := g.data.GetRewardSnapshot(automaticB)
		if err != nil || s.Generation != 1 {
			t.Fatal("automatic commit missing", err)
		}
		bad := automaticArea()
		bad.Slots[9].Items[0] = 42
		submitAutomatic(t, c, bad)
		expectClosed(t, c)
		s, err = g.data.GetRewardSnapshot(automaticB)
		if err != nil || s.Generation != 1 {
			t.Fatal("unexpected write bypassed policy")
		}
	})
	t.Run("readonly", func(t *testing.T) {
		g := newGatewayFixture(t, false)
		e := g.connector(t, g.auth.TokenA)
		c := authClaimClient(t, e.Addr().String(), g.native.Roots, "0200000000000001", true)
		mustSend(t, c, &TusUserAreaWriteRequestHeader{User: "0200000000000002", DataLength: 1})
		expectClosed(t, c)
		s, _ := g.data.GetRewardSnapshot(automaticB)
		if s.Exists {
			t.Fatal("closed wrote rewards")
		}
	})
}
func TestGatewayAuthenticationRateAndMemoryBounds(t *testing.T) {
	r := &authRate{peers: map[string]ratePeer{}, maxAttempts: 600, maxPeerFailure: 5}
	for i := 0; i < 100; i++ {
		if !r.allow("same-peer") {
			t.Fatal("successful clients behind a shared address hit the failure limit")
		}
	}
	for i := 0; i < 5; i++ {
		if !r.allow("same-peer") {
			t.Fatal("early reject")
		}
		r.failed("same-peer")
	}
	if r.allow("same-peer") {
		t.Fatal("failed-auth limit missing")
	}
	for i := 0; i < 300; i++ {
		peer := fmt.Sprint(i)
		if r.allow(peer) {
			r.failed(peer)
		}
	}
	if len(r.peers) > 256 {
		t.Fatal("unbounded peer map")
	}
	if !r.allow("different-peer") {
		t.Fatal("one source's failures or a full peer table blocked other clients")
	}
	for r.attempts < r.maxAttempts {
		if !r.allow("different-peer") {
			t.Fatal("global limit rejected attempts early")
		}
	}
	if r.allow("different-peer") {
		t.Fatal("missing global admission limit")
	}
	g := newGatewayFixture(t, false)
	raw, e := net.Dial("tcp", g.client.Address)
	if e != nil {
		t.Fatal(e)
	}
	defer raw.Close()
	raw.SetReadDeadline(time.Now().Add(3 * time.Second))
	var one [1]byte
	start := time.Now()
	_, e = raw.Read(one[:])
	if e == nil || time.Since(start) > 2500*time.Millisecond {
		t.Fatal("idle unauthenticated connection unbounded")
	}
}

func TestCommunityGatewayCapacityBehindSharedIP(t *testing.T) {
	const members = 50
	dir := t.TempDir()
	path := filepath.Join(dir, "synthetic.community.db")
	registryPath := filepath.Join(dir, "participants.json")
	keysPath := filepath.Join(dir, "keys.json")
	registry := access.Registry{Schema: 1, Transport: access.TransportGateway}
	tokens := make([]string, members)
	for i := range tokens {
		id := i + 1
		label := fmt.Sprintf("player-%d", id)
		registry.Participants = append(registry.Participants, access.Enrollment{
			Participant: label, GalaxyUser: fmt.Sprintf("02%014x", id),
			GOGUserID: fmt.Sprint(id), IDSource: access.ProfileUserSource,
		})
		token, _, err := access.EditKeys(keysPath, label, "", "", time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		tokens[i] = token
	}
	raw, err := json.Marshal(registry)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(registryPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	directory, err := access.NewGatewayDirectory(registry.Participants)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := access.NewKeyManagerWithLimits(keysPath, registryPath, directory, 64, 16)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)
	data, err := db.OpenCommunity(path, db.RewardStorageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { data.Close() })
	outer, native := testsupport.Cert(t, "gateway.test"), testsupport.Cert(t, "native.test")
	cfg := ServerConfig{
		BindAddress: "127.0.0.1", GatewayOnly: true, Mode: access.Community,
		Identity: directory, AccessPolicy: access.CommunityPolicy{Directory: directory},
		CertFile: native.CertPath, KeyFile: native.KeyPath,
	}
	g := startTestGateway(t, testsupport.AccessFixture{Directory: directory, Manager: manager}, outer, native, cfg, data, data, path)
	clients := make([]*ClientConn, 0, members)
	for _, count := range []int{5, 10, 20, members} {
		start := time.Now()
		for i := len(clients); i < count; i++ {
			connector := g.connector(t, tokens[i])
			id := registry.Participants[i].GalaxyUser
			client := authClaimClient(t, connector.Addr().String(), native.Roots, id, true)
			clients = append(clients, client)
			t.Cleanup(func() { client.Close() })
		}
		var readers sync.WaitGroup
		for i, client := range clients {
			readers.Go(func() {
				if err := client.Send(&TusUserAreaReadRequestHeader{User: registry.Participants[i].GalaxyUser}); err != nil {
					t.Errorf("player %d read header: %v", i+1, err)
					return
				}
				packet, err := client.Recv()
				if _, ok := packet.(*TusUserAreaReadResponseHeader); !ok || err != nil {
					t.Errorf("player %d read response: %T, %v", i+1, packet, err)
					return
				}
				if err := client.Send(&TusUserAreaReadRequestFooter{}); err != nil {
					t.Errorf("player %d read footer: %v", i+1, err)
					return
				}
				packet, err = client.Recv()
				if _, ok := packet.(*TusUserAreaReadResponseFooter); !ok || err != nil {
					t.Errorf("player %d read footer response: %T, %v", i+1, packet, err)
				}
			})
		}
		readers.Wait()
		t.Logf("%d live players behind one address, connected and read in %s", count, time.Since(start))
		if t.Failed() {
			return
		}
	}
}
