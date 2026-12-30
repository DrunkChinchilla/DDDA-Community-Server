package network

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
)

func trialNetwork(t *testing.T, seconds int) (db.RewardDatabase, *rewardtest.Controller, *access.Directory, string, ServerConfig) {
	t.Helper()
	d, err := db.NewDatabaseWithOptions(filepath.Join(t.TempDir(), "synthetic.db"), db.RewardStorageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	directory := closedDirectory(t, "127.0.0.1", false)
	now := time.Now().UTC()
	p := rewardtest.Plan{Schema: 1, RunID: "net", WindowID: "send", Phase: "send", Sender: "1111", Recipient: "2222", Opens: now.Add(-time.Second), Expires: now.Add(time.Minute), ReviewSeconds: seconds, MaxWrites: 4}
	path := filepath.Join(t.TempDir(), "review")
	controller, err := rewardtest.NewController(p, directory, d.(rewardtest.Store), path)
	if err != nil {
		t.Fatal(err)
	}
	return d, controller, directory, path, ServerConfig{Mode: access.Experimental, Identity: directory, AccessPolicy: controller, Trial: controller}
}
func trialArea() *UserArea {
	a := NewUserArea()
	a.Revision = 1
	a.Slots[0].IsFree = 0
	a.Slots[0].User = 0x1111
	a.Slots[0].ItemsCount = 1
	a.Slots[0].Items[0] = 0
	return a
}

func TestExperimentalMalformedTargetStopsWindow(t *testing.T) {
	_, controller, _, _, cfg := trialNetwork(t, 2)
	s := &Server{config: cfg}
	if s.authorizeRequest(&ClientConn{}, &TusUserAreaReadRequestHeader{User: "not-hex"}) == nil {
		t.Fatal("invalid target accepted")
	}
	if controller.Store.CheckTrial(controller.Plan) == nil {
		t.Fatal("malformed request did not latch stop")
	}
}
func sendTrial(t *testing.T, c *ClientConn) {
	t.Helper()
	raw, err := WriteUserArea(trialArea())
	if err != nil {
		t.Fatal(err)
	}
	mustSend(t, c, &TusUserAreaWriteRequestHeader{User: "2222", DataLength: uint32(len(raw))})
	mustReceive(t, c, &TusUserAreaWriteResponseHeader{})
	sendChunk(t, c, 0, raw)
	mustSend(t, c, &TusUserAreaWriteRequestFooter{})
}
func pendingTrial(t *testing.T, path string) rewardtest.Request {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		paths, _ := filepath.Glob(filepath.Join(path, "*.request.json"))
		if len(paths) == 1 {
			var r rewardtest.Request
			if rewardtest.ReadJSON(paths[0], &r) == nil {
				return r
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("review request not published")
	return rewardtest.Request{}
}

func TestExperimentalWireWaitsForExactOperatorReview(t *testing.T) {
	d, _, _, path, cfg := trialNetwork(t, 3)
	_, addr, roots := testServer(t, cfg, d)
	c := authClaimClient(t, addr, roots, "1111", true)
	c.readTimeout = 3 * time.Second
	sendTrial(t, c)
	request := pendingTrial(t, path)
	if !request.Reviewable || request.Kind != "single_test_reference_added" {
		t.Fatal(request.Kind)
	}
	if r, err := d.GetPawnRewards(0x2222); err != nil || r != nil {
		t.Fatal("committed before approval", err)
	}
	response := make(chan Packet, 1)
	failed := make(chan error, 1)
	go func() {
		p, err := c.Recv()
		if err != nil {
			failed <- err
		} else {
			response <- p
		}
	}()
	select {
	case <-response:
		t.Fatal("success before review")
	case err := <-failed:
		t.Fatal(err)
	case <-time.After(60 * time.Millisecond):
	}
	decision := rewardtest.Decision{Schema: 1, RequestID: request.ID, Digest: request.Digest, Approve: true, DisposableAssets: true, OriginUnknownAccepted: true}
	if err := rewardtest.WriteNewJSON(filepath.Join(path, request.ID+".decision.json"), decision); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-response:
		if _, ok := p.(*TusUserAreaWriteResponseFooter); !ok {
			t.Fatalf("unexpected %T", p)
		}
	case err := <-failed:
		state := autoOverview(t, d)
		t.Fatalf("approval failed: %v (stop=%q pending=%t accepted=%d uncertain=%t)", err, state.Stopped, state.Pending != "", state.Accepted, state.Uncertain)
	case <-time.After(time.Second):
		t.Fatal("approved write not completed")
	}
	s, err := d.GetRewardSnapshot(0x2222)
	if err != nil || s.Generation != 1 || s.Rewards.UserArea.Slots[0].Items[0] != 0 {
		t.Fatal("ref zero lost", err)
	}
}

func TestExperimentalTimeoutRejectsAndStopsFurtherReads(t *testing.T) {
	d, controller, _, path, cfg := trialNetwork(t, 1)
	_, addr, roots := testServer(t, cfg, d)
	c := authClaimClient(t, addr, roots, "1111", true)
	c.readTimeout = 3 * time.Second
	sendTrial(t, c)
	pendingTrial(t, path)
	expectClosed(t, c)
	if r, err := d.GetPawnRewards(0x2222); err != nil || r != nil {
		t.Fatal("unapproved candidate saved", err)
	}
	c = authClaimClient(t, addr, roots, "1111", true)
	mustSend(t, c, &TusUserAreaReadRequestHeader{User: "2222"})
	expectClosed(t, c)
	if controller.Store.CheckTrial(controller.Plan) == nil {
		t.Fatal("timeout did not persist stop")
	}
}

func TestExperimentalRevocationAndClosedModeIsolation(t *testing.T) {
	d, controller, directory, path, cfg := trialNetwork(t, 3)
	if _, err := NewServer(ServerConfig{Mode: access.Closed, Identity: directory, AccessPolicy: access.ReadOnlyGroupPolicy{Directory: directory}, Trial: controller}, d); err == nil {
		t.Fatal("trial weakened closed mode")
	}
	_, addr, roots := testServer(t, cfg, d)
	c := authClaimClient(t, addr, roots, "1111", true)
	sendTrial(t, c)
	pendingTrial(t, path)
	directory.Revoke("lab-a")
	expectClosed(t, c)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if controller.Store.CheckTrial(controller.Plan) != nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if r, err := d.GetPawnRewards(0x2222); err != nil || r != nil {
		t.Fatal("revoked actor committed", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if err := controller.Authorize(context.Background(), access.Participant{}, access.ReadArea, 0x2222); err == nil {
		t.Fatal("unregistered caller")
	}
}
