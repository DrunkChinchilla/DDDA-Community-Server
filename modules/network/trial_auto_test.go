package network

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
)

const automaticA uint64 = 0x0200000000000001
const automaticB uint64 = 0x0200000000000002

func automaticNetwork(t *testing.T) (db.RewardDatabase, *rewardtest.Controller, *access.Directory, ServerConfig) {
	t.Helper()
	database, err := db.NewDatabaseWithOptions(filepath.Join(t.TempDir(), "synthetic.db"), db.RewardStorageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	d := database.(db.RewardDatabase)
	dir, err := access.NewDirectory([]access.Enrollment{{Participant: "a", VPNIP: "127.0.0.1", GalaxyUser: "0200000000000001", GOGUserID: "1", IDSource: access.ProfileUserSource}, {Participant: "b", VPNIP: "127.0.0.2", GalaxyUser: "0200000000000002", GOGUserID: "2", IDSource: access.ProfileUserSource}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p := rewardtest.Plan{Schema: 1, RunID: "auto-net", WindowID: "send", Phase: "send", Sender: "0200000000000001", Recipient: "0200000000000002", Opens: now.Add(-time.Second), Expires: now.Add(2 * time.Minute), MaxWrites: 4, Approval: rewardtest.Automatic}
	c, err := rewardtest.NewController(p, dir, d.(rewardtest.Store), "")
	if err != nil {
		t.Fatal(err)
	}
	return d, c, dir, ServerConfig{Mode: access.Experimental, Identity: dir, AccessPolicy: c, Trial: c}
}
func automaticArea() *UserArea {
	a := NewUserArea()
	a.Revision = 1
	a.Slots[0].IsFree = 0
	a.Slots[0].User = automaticA
	a.Slots[0].ItemsCount = 1
	a.Slots[0].Items[0] = 0
	return a
}
func submitAutomatic(t *testing.T, c *ClientConn, area *UserArea) {
	t.Helper()
	raw, err := WriteUserArea(area)
	if err != nil {
		t.Fatal(err)
	}
	mustSend(t, c, &TusUserAreaWriteRequestHeader{User: fmt.Sprintf("%016X", automaticB), DataLength: uint32(len(raw))})
	mustReceive(t, c, &TusUserAreaWriteResponseHeader{})
	sendChunk(t, c, 0, raw)
	mustSend(t, c, &TusUserAreaWriteRequestFooter{})
}
func autoOverview(t *testing.T, d db.RewardDatabase) db.TrialOverview {
	t.Helper()
	path := filepath.Join(t.TempDir(), "copy.db")
	if err := d.BackupTo(path); err != nil {
		t.Fatal(err)
	}
	o, err := db.ReadTrialOverview(path)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestAutomaticWireSendConsumeAndRepeatWithoutDecisionFiles(t *testing.T) {
	d, send, dir, cfg := automaticNetwork(t)
	s, addr, roots := testServer(t, cfg, d)
	a := authClaimClient(t, addr, roots, "0200000000000001", true)
	a.readTimeout = 2 * time.Second
	submitAutomatic(t, a, automaticArea())
	mustReceive(t, a, &TusUserAreaWriteResponseFooter{})
	a.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	o := autoOverview(t, d)
	if o.Accepted != 1 || !o.Sent || o.Records[0].Response != "send_completed_not_client_receipt" || o.Records[0].Approval != rewardtest.Automatic {
		t.Fatal(o)
	}
	p := send.Plan
	p.WindowID = "consume"
	p.Phase = "consume"
	consume, err := rewardtest.NewController(p, dir, d.(rewardtest.Store), "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Trial = consume
	cfg.AccessPolicy = consume
	_, addr, roots = testServer(t, cfg, d)
	b := authClaimClientFrom(t, addr, roots, "0200000000000002", true, "127.0.0.2")
	b.readTimeout = 2 * time.Second
	cleared := automaticArea()
	cleared.Slots[0].IsFree = 1
	submitAutomatic(t, b, cleared)
	mustReceive(t, b, &TusUserAreaWriteResponseFooter{})
	submitAutomatic(t, b, cleared)
	mustReceive(t, b, &TusUserAreaWriteResponseFooter{}) // Counted own-area no-op, not another consumption.
	submitAutomatic(t, b, automaticArea())
	expectClosed(t, b)
	snapshot, err := d.GetRewardSnapshot(automaticB)
	if err != nil || snapshot.Generation != 3 || rewardtest.ActiveCount(snapshot.Rewards) != 0 {
		t.Fatal(snapshot, err)
	}
	o = autoOverview(t, d)
	if !o.Consumed || o.Accepted != 3 || o.Stopped == "" {
		t.Fatal("replay/limits not isolated", o)
	}
}

func TestAutomaticWireRejectsUnrelatedChanges(t *testing.T) {
	d, _, _, cfg := automaticNetwork(t)
	_, addr, roots := testServer(t, cfg, d)
	c := authClaimClient(t, addr, roots, "0200000000000001", true)
	a := automaticArea()
	a.Slots[1].Items[9] = 42
	submitAutomatic(t, c, a)
	expectClosed(t, c)
	s, err := d.GetRewardSnapshot(automaticB)
	if err != nil || s.Exists {
		t.Fatal("unrelated slot committed", err)
	}
	o := autoOverview(t, d)
	if o.Accepted != 0 || o.Requests != 1 || o.Stopped == "" || o.Records[0].Status != "rejected_transition" {
		t.Fatal(o)
	}
}

func TestAutomaticIdentityMismatchRevocationAndModeBoundaries(t *testing.T) {
	for _, kind := range []string{"mismatch", "revoked"} {
		t.Run(kind, func(t *testing.T) {
			d, _, dir, cfg := automaticNetwork(t)
			if kind == "revoked" {
				dir.Revoke("a")
			}
			_, addr, roots := testServer(t, cfg, d)
			claim := "0200000000000002"
			if kind == "revoked" {
				claim = "0200000000000001"
			}
			c := authClaimClient(t, addr, roots, claim, false)
			expectClosed(t, c)
			if o := autoOverview(t, d); o.Accepted != 0 || o.Stopped == "" {
				t.Fatal(o)
			}
		})
	}
	d, c, dir, cfg := automaticNetwork(t)
	if _, err := NewServer(ServerConfig{Mode: access.Closed, Identity: dir, AccessPolicy: c, Trial: c}, d); err == nil {
		t.Fatal("automatic trial weakened closed")
	}
	cfg.AccessPolicy = access.ReadOnlyGroupPolicy{Directory: dir}
	if _, err := NewServer(cfg, d); err == nil {
		t.Fatal("mismatched experimental policy accepted")
	}
	p := c.Plan
	p.Sender = "1111"
	p.Recipient = "2222"
	if _, err := rewardtest.NewController(p, closedDirectory(t, "127.0.0.1", false), d.(rewardtest.Store), ""); err == nil {
		t.Fatal("legacy numeric allowlist silently enabled automatic trial")
	}
}

func TestAutomaticRevocationBetweenCaptureAndCommit(t *testing.T) {
	d, c, dir, _ := automaticNetwork(t)
	r, err := userAreaToPawnRewards(automaticB, automaticArea())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.WriteObserved(context.Background(), automaticA, automaticB, r, func(kind string, _ rewardtest.Request) {
		if kind == "trial_candidate_captured" {
			dir.Revoke("a")
		}
	})
	if err == nil {
		t.Fatal("revoked actor committed")
	}
	s, err := d.GetRewardSnapshot(automaticB)
	if err != nil || s.Exists {
		t.Fatal("revoked write changed head", err)
	}
}

type faultTrialStore struct {
	rewardtest.Store
	commitErr, responseErr error
	afterCommit            bool
}

func (f faultTrialStore) CommitTrial(q rewardtest.Request, decision rewardtest.Decision) (rewardtest.Commit, error) {
	if f.commitErr != nil {
		if f.afterCommit {
			result, err := f.Store.CommitTrial(q, decision)
			if err != nil {
				return result, err
			}
			return result, f.commitErr
		}
		return rewardtest.Commit{}, f.commitErr
	}
	return f.Store.CommitTrial(q, decision)
}
func (f faultTrialStore) RecordTrialResponse(id string, sent bool) error {
	if f.responseErr != nil {
		return f.responseErr
	}
	return f.Store.RecordTrialResponse(id, sent)
}

func TestAutomaticCommitFailureAndUncertainCommitNeverSendSuccess(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(fmt.Sprint(after), func(t *testing.T) {
			d, c, _, cfg := automaticNetwork(t)
			c.Store = faultTrialStore{Store: c.Store, commitErr: errors.New("synthetic commit failure"), afterCommit: after}
			_, addr, roots := testServer(t, cfg, d)
			client := authClaimClient(t, addr, roots, "0200000000000001", true)
			submitAutomatic(t, client, automaticArea())
			expectClosed(t, client)
			s, err := d.GetRewardSnapshot(automaticB)
			if err != nil || s.Exists != after {
				t.Fatal(s, err)
			}
			o := autoOverview(t, d)
			if !o.Uncertain || o.Stopped == "" {
				t.Fatal("uncertain outcome did not stop run", o)
			}
			p := c.Plan
			p.WindowID = "restart"
			if c.Store.OpenTrial(p) == nil {
				t.Fatal("uncertain run restarted")
			}
		})
	}
}

type responseTransport struct {
	bytes.Buffer
	failure error
}

func (c *responseTransport) Write(b []byte) (int, error) {
	if c.failure != nil {
		return 0, c.failure
	}
	return c.Buffer.Write(b)
}
func (c *responseTransport) Close() error { return nil }

func TestAutomaticFailedResponseAndAuditRemainDurable(t *testing.T) {
	for _, audit := range []bool{false, true} {
		t.Run(fmt.Sprint(audit), func(t *testing.T) {
			d, c, _, cfg := automaticNetwork(t)
			r, err := userAreaToPawnRewards(automaticB, automaticArea())
			if err != nil {
				t.Fatal(err)
			}
			commit, err := c.Write(context.Background(), automaticA, automaticB, r)
			if err != nil {
				t.Fatal(err)
			}
			injected := errors.New("synthetic response failure")
			rw := &responseTransport{}
			if audit {
				c.Store = faultTrialStore{Store: c.Store, responseErr: injected}
			} else {
				rw.failure = injected
			}
			s := &Server{config: cfg}
			if err = s.finishRewardResponse(NewClientConn(rw, 1, true), commit.RequestID); !errors.Is(err, injected) {
				t.Fatal(err)
			}
			o := autoOverview(t, d)
			want := "send_failed"
			if audit {
				want = "not_recorded"
			}
			if !o.Uncertain || o.Records[0].Response != want || o.Accepted != 1 {
				t.Fatal(o)
			}
			if c.Store.CheckTrial(c.Plan) == nil {
				t.Fatal("failed response did not stop")
			}
			p := c.Plan
			p.WindowID = "another"
			if c.Store.OpenTrial(p) == nil {
				t.Fatal("response uncertainty bypassed on new window")
			}
		})
	}
}
