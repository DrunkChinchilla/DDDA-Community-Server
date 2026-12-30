package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/internal/testsupport"
	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/atvaark/dragons-dogma-server/modules/game"
	"github.com/atvaark/dragons-dogma-server/modules/tunnel"
)

const unknownPawn uint64 = 0x0200000000000099

func revokeGatewayTarget(t *testing.T, g gatewayFixture) {
	t.Helper()
	r, e := access.ReadRegistry(g.auth.RegistryPath)
	if e != nil {
		t.Fatal(e)
	}
	for i := range r.Participants {
		if r.Participants[i].Participant == "b" {
			r.Participants[i].Revoked = true
		}
	}
	raw, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(g.auth.RegistryPath, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = g.auth.Manager.Reload(); e != nil {
		t.Fatal(e)
	}
}

type compatCountingDB struct {
	game.Database
	reads, writes atomic.Int64
}

func (d *compatCountingDB) GetPawnRewards(id uint64) (*game.PawnRewards, error) {
	d.reads.Add(1)
	return d.Database.GetPawnRewards(id)
}
func (d *compatCountingDB) PutPawnRewards(r *game.PawnRewards) error {
	d.writes.Add(1)
	return d.Database.PutPawnRewards(r)
}
func readTarget(t *testing.T, c *ClientConn, target uint64) (*UserArea, []byte) {
	t.Helper()
	mustSend(t, c, &TusUserAreaReadRequestHeader{User: fmt.Sprintf("%016X", target)})
	h := mustReceive(t, c, &TusUserAreaReadResponseHeader{}).(*TusUserAreaReadResponseHeader)
	if h.DataLength != 2048 {
		t.Fatalf("unexpected wire length %d", h.DataLength)
	}
	var wire []byte
	for offset := uint32(0); offset < h.DataLength; offset += 1024 {
		mustSend(t, c, &TusUserAreaReadRequestData{DataChunkReferencePacket{ChunkOffset: offset, ChunkLength: 1024}})
		p := mustReceive(t, c, &TusUserAreaReadResponseData{}).(*TusUserAreaReadResponseData)
		if p.ChunkOffset != offset || len(p.ChunkData) != 1024 {
			t.Fatal("incorrect read chunk")
		}
		wire = append(wire, p.ChunkData...)
	}
	mustSend(t, c, &TusUserAreaReadRequestFooter{})
	mustReceive(t, c, &TusUserAreaReadResponseFooter{})
	a, e := ReadUserArea(wire)
	if e != nil {
		t.Fatal(e)
	}
	return a, wire
}
func TestGatewayUnknownReadEmptyWithoutStorageAccess(t *testing.T) {
	var spy *compatCountingDB
	g := newGatewayFixtureOptions(t, false, func(cfg *ServerConfig, data db.RewardDatabase) game.Database {
		cfg.EmptyUnknownUserAreas = true
		// A stored unknown target must still return EMPTY, never its stored data.
		for id, revision := range map[uint64]int32{unknownPawn: 123, 0x0200000000000002: 321} {
			if e := data.PutPawnRewards(&game.PawnRewards{PawnUserID: id, Revision: revision}); e != nil {
				t.Fatal(e)
			}
		}
		spy = &compatCountingDB{Database: data}
		return spy
	})
	engine := g.connector(t, g.auth.TokenA)
	c := authClaimClient(t, engine.Addr().String(), g.native.Roots, "0200000000000001", true)
	want, e := WriteUserArea(NewUserArea())
	if e != nil {
		t.Fatal(e)
	}
	for _, target := range []uint64{unknownPawn, unknownPawn + 1, unknownPawn} {
		a, wire := readTarget(t, c, target)
		if !reflect.DeepEqual(a, NewUserArea()) || !bytes.Equal(wire, want) {
			t.Fatal("unknown read leaked data or changed protocol")
		}
	}
	if spy.reads.Load() != 0 || spy.writes.Load() != 0 {
		t.Fatal("unknown reads touched database")
	}
	a, _ := readTarget(t, c, 0x0200000000000002)
	if a.Revision != 321 || spy.reads.Load() != 1 {
		t.Fatal("enrolled read permissions/data changed")
	}
	c.Close()
	if r, e := g.data.GetPawnRewards(unknownPawn + 1); e != nil || r != nil {
		t.Fatal("unknown read created record", e)
	}
	if r, e := g.data.GetPawnRewards(unknownPawn); e != nil || r.Revision != 123 {
		t.Fatal("stored unknown record changed", e)
	}
	if spy.writes.Load() != 0 {
		t.Fatal("read issued a write")
	}
}
func TestGatewayReadCompatibilityRejections(t *testing.T) {
	for _, tc := range []struct {
		name, target          string
		enabled, revokeTarget bool
	}{
		{"default_closed", "0200000000000099", false, false},
		{"revoked_enrolled_target", "0200000000000002", true, true},
		{"zero", "0000000000000000", true, false},
		{"untyped", "0000000000000099", true, false},
		{"wrong_galaxy_type", "0100000000000099", true, false},
		{"invalid_hex", "not-a-user", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var spy *compatCountingDB
			g := newGatewayFixtureOptions(t, false, func(cfg *ServerConfig, d db.RewardDatabase) game.Database {
				cfg.EmptyUnknownUserAreas = tc.enabled
				spy = &compatCountingDB{Database: d}
				return spy
			})
			if tc.revokeTarget {
				revokeGatewayTarget(t, g)
			}
			engine := g.connector(t, g.auth.TokenA)
			c := authClaimClient(t, engine.Addr().String(), g.native.Roots, "0200000000000001", true)
			mustSend(t, c, &TusUserAreaReadRequestHeader{User: tc.target})
			expectClosed(t, c)
			if spy.reads.Load() != 0 || spy.writes.Load() != 0 {
				t.Fatal("rejected read touched storage")
			}
		})
	}
}
func TestGatewayReadCompatibilityDoesNotPermitWritesOrImpersonation(t *testing.T) {
	g := newGatewayFixtureOptions(t, false, func(cfg *ServerConfig, d db.RewardDatabase) game.Database { cfg.EmptyUnknownUserAreas = true; return d })
	engine := g.connector(t, g.auth.TokenA)
	readTarget(t, authClaimClient(t, engine.Addr().String(), g.native.Roots, "0200000000000001", true), unknownPawn)
	for _, packet := range []Packet{
		&TusUserAreaWriteRequestHeader{User: "0200000000000099", DataLength: 2048},
		&TusUserAreaWriteRequestHeader{User: "0200000000000002", DataLength: 2048},
		&TusUserAreaWriteRequestHeader{User: "0200000000000001", DataLength: 2048},
		&TusCommonAreaAddRequest{}, &TusCommonAreaSettingsRequest{},
	} {
		c := authClaimClient(t, engine.Addr().String(), g.native.Roots, "0200000000000001", true)
		mustSend(t, c, packet)
		expectClosed(t, c)
	}
	c := authClaimClient(t, engine.Addr().String(), g.native.Roots, "0200000000000099", false)
	expectClosed(t, c)
	starts := atomic.LoadInt64(&g.s.nativeStarts)
	if _, e := g.client.Dial(context.Background(), []byte(strings.Repeat("x", 87)), tunnel.Stream); e == nil {
		t.Fatal("unauthenticated stream admitted")
	}
	if atomic.LoadInt64(&g.s.nativeStarts) != starts {
		t.Fatal("invalid credential reached native handler")
	}
	if e := engine.Stop(context.Background()); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if e := g.s.Shutdown(ctx); e != nil {
		t.Fatal(e)
	}
	if e := g.data.Close(); e != nil {
		t.Fatal(e)
	}
	report, e := db.VerifyDatabase(g.dataPath)
	if e != nil || report.Rewards != 0 || report.JournalEntries != 0 {
		t.Fatal("read/write refusal created rewards or journal entries", e, report)
	}
}
func TestGatewayEnrolledTargetRevocationDuringRead(t *testing.T) {
	g := newGatewayFixtureOptions(t, false, func(cfg *ServerConfig, d db.RewardDatabase) game.Database { cfg.EmptyUnknownUserAreas = true; return d })
	engine := g.connector(t, g.auth.TokenA)
	c := authClaimClient(t, engine.Addr().String(), g.native.Roots, "0200000000000001", true)
	mustSend(t, c, &TusUserAreaReadRequestHeader{User: "0200000000000002"})
	mustReceive(t, c, &TusUserAreaReadResponseHeader{})
	revokeGatewayTarget(t, g)
	mustSend(t, c, &TusUserAreaReadRequestFooter{})
	expectClosed(t, c)
}
func TestGatewayReadCompatibilityRevocationDuringTransfer(t *testing.T) {
	g := newGatewayFixtureOptions(t, false, func(cfg *ServerConfig, d db.RewardDatabase) game.Database { cfg.EmptyUnknownUserAreas = true; return d })
	engine := g.connector(t, g.auth.TokenA)
	c := authClaimClient(t, engine.Addr().String(), g.native.Roots, "0200000000000001", true)
	mustSend(t, c, &TusUserAreaReadRequestHeader{User: "0200000000000099"})
	mustReceive(t, c, &TusUserAreaReadResponseHeader{})
	if _, _, e := access.EditKeys(g.auth.KeyPath, "", "", strings.Split(g.auth.TokenA, ".")[1], time.Time{}); e != nil {
		t.Fatal(e)
	}
	expectClosed(t, c)
	if _, e := g.client.Dial(context.Background(), []byte(g.auth.TokenA), tunnel.Stream); e == nil {
		t.Fatal("revoked credential admitted")
	}
}
func TestReadCompatibilityConfigurationIsolation(t *testing.T) {
	f := testsupport.Keys(t)
	base := ServerConfig{GatewayOnly: true, Mode: access.Closed, Identity: f.Directory, AccessPolicy: access.ReadOnlyGroupPolicy{Directory: f.Directory}}
	base.EmptyUnknownUserAreas = true
	if _, e := base.withDefaults(); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*ServerConfig){
		func(c *ServerConfig) { c.GatewayOnly = false },
		func(c *ServerConfig) { c.Mode = access.Local },
		func(c *ServerConfig) { c.Mode = access.Experimental },
		func(c *ServerConfig) { c.AccessPolicy = nil },
		func(c *ServerConfig) { c.AccessPolicy = access.ReadOnlyGroupPolicy{} },
	} {
		cfg := base
		change(&cfg)
		if _, e := cfg.withDefaults(); e == nil {
			t.Fatal("compatibility escaped closed gateway policy")
		}
	}
}
func TestAuthorizationReasonCategories(t *testing.T) {
	for err, want := range map[error]string{access.ErrUnknownTarget: "unknown_target", access.ErrTargetRevoked: "target_revoked", access.ErrOperationDenied: "unauthorized_operation", access.ErrClaimMismatch: "identity_mismatch", access.ErrRevoked: "revoked_credentials", access.ErrCredential: "credential_invalid_or_revoked", access.ErrInvalidTarget: "invalid_target", errors.New("synthetic-secret"): "policy_refused"} {
		if got := authorizationReason(err); got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	}
}
