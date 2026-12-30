package network

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/atvaark/dragons-dogma-server/modules/game"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
)

func exchangeFixture(t *testing.T, fail bool) (gatewayFixture, *compatCountingDB) {
	t.Helper()
	var spy *compatCountingDB
	g := newGatewayFixtureOptions(t, true, func(cfg *ServerConfig, d db.RewardDatabase) game.Database {
		cfg.EmptyUnknownUserAreas = true
		if fail {
			cfg.Trial.Store = faultTrialStore{Store: cfg.Trial.Store, commitErr: errors.New("injected")}
		}
		spy = &compatCountingDB{Database: d}
		return spy
	})
	return g, spy
}

func TestConnectorAutomaticExchangeAcrossGatewayRestart(t *testing.T) {
	g, spy := exchangeFixture(t, false)
	a := g.connector(t, g.auth.TokenA)
	c := authClaimClient(t, a.Addr().String(), g.native.Roots, "0200000000000001", true)
	empty, _ := readTarget(t, c, unknownPawn)
	if *empty != *NewUserArea() || spy.reads.Load() != 0 {
		t.Fatal("unknown target touched reward storage")
	}
	submitAutomatic(t, c, automaticArea())
	mustReceive(t, c, &TusUserAreaWriteResponseFooter{})
	raw, err := WriteUserArea(NewUserArea())
	if err != nil {
		t.Fatal(err)
	}
	mustSend(t, c, &TusUserAreaWriteRequestHeader{User: "0200000000000001", DataLength: uint32(len(raw))})
	mustReceive(t, c, &TusUserAreaWriteResponseHeader{})
	sendChunk(t, c, 0, raw)
	mustSend(t, c, &TusUserAreaWriteRequestFooter{})
	mustReceive(t, c, &TusUserAreaWriteResponseFooter{})
	c.Close()
	if err = a.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err = g.s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	o := autoOverview(t, g.data)
	if !o.Sent || o.Consumed || o.Accepted != 2 || o.Uncertain || o.Pending != "" {
		t.Fatal(o)
	}
	if err = g.data.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := db.NewDatabaseWithOptions(g.dataPath, db.RewardStorageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { data.Close() })
	cfg := g.s.config
	plan := cfg.Trial.Plan
	plan.Phase, plan.WindowID = "consume", "receive"
	cfg.Trial, err = rewardtest.NewController(plan, g.auth.Directory, data.(rewardtest.Store), "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.AccessPolicy = cfg.Trial
	next := startTestGateway(t, g.auth, g.outer, g.native, cfg, data, data, g.dataPath)
	b := next.connector(t, g.auth.TokenB)
	recipient := authClaimClient(t, b.Addr().String(), g.native.Roots, "0200000000000002", true)
	readTarget(t, recipient, unknownPawn)
	got, _ := readTarget(t, recipient, automaticB)
	if *got != *automaticArea() {
		t.Fatal("reference lost on restart")
	}
	got.Slots[0].IsFree = 1
	for i := 0; i < 2; i++ {
		submitAutomatic(t, recipient, got)
		mustReceive(t, recipient, &TusUserAreaWriteResponseFooter{})
	}
	readTarget(t, recipient, unknownPawn)
	submitAutomatic(t, recipient, automaticArea())
	expectClosed(t, recipient)
	o = autoOverview(t, data)
	if !o.Sent || !o.Consumed || o.Accepted != 4 || o.Uncertain || o.Pending != "" || o.Stopped == "" {
		t.Fatal(o)
	}
	snap, err := data.GetRewardSnapshot(automaticB)
	if err != nil || rewardtest.ActiveCount(snap.Rewards) != 0 {
		t.Fatal("replayed consumed reference")
	}
	for _, row := range o.Records {
		if row.Status == "committed" && (row.Approval != rewardtest.Automatic || row.Response != "send_completed_not_client_receipt") {
			t.Fatal(row)
		}
	}
}

func TestConnectorTrialIsolation(t *testing.T) {
	for _, kind := range []string{"wrong_actor", "impersonation", "unknown_write", "common_write", "commit_failure", "duplicate_send", "unrelated_change", "stopped", "revoked_target"} {
		t.Run(kind, func(t *testing.T) {
			g, spy := exchangeFixture(t, kind == "commit_failure")
			token, claim := g.auth.TokenA, "0200000000000001"
			if kind == "wrong_actor" {
				token, claim = g.auth.TokenB, "0200000000000002"
			}
			if kind == "impersonation" {
				claim = "0200000000000002"
			}
			engine := g.connector(t, token)
			c := authClaimClient(t, engine.Addr().String(), g.native.Roots, claim, kind != "impersonation")
			switch kind {
			case "impersonation":
			case "wrong_actor", "stopped":
				if kind == "stopped" {
					if err := g.s.config.Trial.Stop("test"); err != nil {
						t.Fatal(err)
					}
				}
				mustSend(t, c, &TusUserAreaReadRequestHeader{User: "0200000000000099"})
			case "revoked_target":
				revokeGatewayTarget(t, g)
				mustSend(t, c, &TusUserAreaReadRequestHeader{User: "0200000000000002"})
			case "unknown_write":
				readTarget(t, c, unknownPawn)
				mustSend(t, c, &TusUserAreaWriteRequestHeader{User: "0200000000000099", DataLength: 2048})
			case "common_write":
				mustSend(t, c, &TusCommonAreaSettingsRequest{})
			case "commit_failure":
				submitAutomatic(t, c, automaticArea())
			default:
				submitAutomatic(t, c, automaticArea())
				mustReceive(t, c, &TusUserAreaWriteResponseFooter{})
				change := automaticArea()
				if kind == "unrelated_change" {
					change.Slots[9].Items[0] = 42
				}
				submitAutomatic(t, c, change)
			}
			expectClosed(t, c)
			if spy.reads.Load() != 0 || spy.writes.Load() != 0 {
				t.Fatal("unexpected direct storage access")
			}
			snap, err := g.data.GetRewardSnapshot(automaticB)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "duplicate_send" || kind == "unrelated_change" {
				area, err := pawnRewardsToUserArea(snap.Rewards)
				if err != nil || snap.Generation != 1 || *area != *automaticArea() {
					t.Fatal("original head changed")
				}
			} else if snap.Exists {
				t.Fatal("unexpected commit")
			}
			if u, err := g.data.GetRewardSnapshot(unknownPawn); err != nil || u.Exists {
				t.Fatal("unknown target materialized")
			}
		})
	}
}
