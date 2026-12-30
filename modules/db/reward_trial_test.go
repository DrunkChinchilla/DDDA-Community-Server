package db

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/game"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"github.com/boltdb/bolt"
)

func trialPlan() rewardtest.Plan {
	now := time.Now().UTC()
	return rewardtest.Plan{Schema: 1, RunID: "lab", WindowID: "send1", Phase: "send", Sender: "1", Recipient: "2", Opens: now.Add(-time.Second), Expires: now.Add(time.Minute), ReviewSeconds: 5, MaxWrites: 4}
}
func trialReward() *game.PawnRewards {
	r := rewardtest.Empty(2)
	r.Revision = 1
	s := &r.UserArea.Slots[0]
	s.IsFree = 0
	s.User = 1
	s.ItemsCount = 1
	s.Items[0] = 0
	r.Rewards[0] = &game.PawnReward{UserID: 1, ItemsRefs: []game.ItemRef{0}}
	return r
}
func approve(r rewardtest.Request) rewardtest.Decision {
	return rewardtest.Decision{Schema: 1, RequestID: r.ID, Digest: r.Digest, Approve: true, DisposableAssets: true, OriginUnknownAccepted: true}
}
func capture(t *testing.T, d *boltDB, p rewardtest.Plan, actor, target uint64, r *game.PawnRewards) rewardtest.Request {
	t.Helper()
	q, err := d.CaptureTrial(p, actor, target, r)
	if err != nil {
		t.Fatal(q.Kind, err)
	}
	return q
}

func TestTrialExactApprovalCommitAndDurableNoReplay(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	p := trialPlan()
	if err := d.OpenTrial(p); err != nil {
		t.Fatal(err)
	}
	q := capture(t, d, p, 1, 2, trialReward())
	bad := approve(q)
	bad.Digest = "wrong"
	if _, err := d.CommitTrial(q, bad); err == nil {
		t.Fatal("mismatched operator approval")
	}
	result, err := d.CommitTrial(q, approve(q))
	if err != nil || result.Generation != 1 {
		t.Fatal(result, err)
	}
	if _, err := d.CommitTrial(q, approve(q)); err == nil {
		t.Fatal("same approval replayed")
	}
	if err := d.RecordTrialResponse(q.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordTrialResponse(q.ID, true); err == nil {
		t.Fatal("ACK history overwritten")
	}
	path := d.innerDB.Path()
	d.Close()
	reopened, err := NewDatabaseWithOptions(path, RewardStorageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	next := reopened.(*boltDB)
	if next.OpenTrial(p) == nil {
		t.Fatal("window rearmed after restart")
	}
	if _, err := next.CommitTrial(q, approve(q)); err == nil {
		t.Fatal("restart replay")
	}
	if err := next.PutPawnRewards(trialReward()); !errors.Is(err, rewardtest.ErrStopped) {
		t.Fatal("ordinary Put bypassed trial")
	}
	h := historyTest(t, next)
	if len(h) != 1 || h[0].Result.Origin != OriginOperator || h[0].Result.Classification != "operator_approved_unknown_origin" {
		t.Fatal("provenance falsely confirmed")
	}
}

func TestTrialSingleSendConsumeAndNoResurrection(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	p := trialPlan()
	if err := d.OpenTrial(p); err != nil {
		t.Fatal(err)
	}
	q := capture(t, d, p, 1, 2, trialReward())
	if _, err := d.CommitTrial(q, approve(q)); err != nil {
		t.Fatal(err)
	}
	c := p
	c.WindowID = "consume1"
	c.Phase = "consume"
	if err := d.RecordTrialResponse(q.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.OpenTrial(c); err != nil {
		t.Fatal(err)
	}
	removed := trialReward()
	removed.UserArea.Slots[0].IsFree = 1
	removed.Rewards[0] = nil
	q2 := capture(t, d, c, 2, 2, removed)
	if _, err := d.CommitTrial(q2, approve(q2)); err != nil {
		t.Fatal(err)
	}
	s := p
	s.WindowID = "send-again"
	if err := d.RecordTrialResponse(q2.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.OpenTrial(s); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CaptureTrial(s, 1, 2, trialReward()); err == nil {
		t.Fatal("old send resurrected consumed ref")
	}
	if snapshotTest(t, d, 2).Generation != 2 {
		t.Fatal("replay changed head")
	}
	if err := d.PruneRewardJournal(); err != nil {
		t.Fatal(err)
	}
	if len(historyTest(t, d)) != 2 {
		t.Fatal("trial history silently pruned")
	}
	if err := d.innerDB.View(func(tx *bolt.Tx) error { _, err := verifyRewardTransaction(tx); return err }); err != nil {
		t.Fatal(err)
	}
}

func TestTrialRejectsPopulatedDatabaseAndWrongActors(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	if err := d.PutPawnRewards(physicalReward(1, 0)); err != nil {
		t.Fatal(err)
	}
	if d.OpenTrial(trialPlan()) == nil {
		t.Fatal("existing reward database adopted")
	}
	other := storageTestDB(t, RewardStorageOptions{})
	p := trialPlan()
	if err := other.OpenTrial(p); err != nil {
		t.Fatal(err)
	}
	if _, err := other.CaptureTrial(p, 2, 2, trialReward()); err == nil {
		t.Fatal("inactive actor admitted")
	}
	if other.CheckTrial(p) == nil {
		t.Fatal("stop not latched")
	}
}

func TestTrialConcurrentPendingAndWindowBudgets(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	p := trialPlan()
	p.MaxWrites = 1
	if err := d.OpenTrial(p); err != nil {
		t.Fatal(err)
	}
	q := capture(t, d, p, 1, 1, rewardtest.Empty(1))
	if d.CheckTrial(p) == nil {
		t.Fatal("reads allowed while candidate pending")
	}
	if _, err := d.CaptureTrial(p, 1, 2, trialReward()); err == nil {
		t.Fatal("second pending write")
	}
	if _, err := d.CommitTrial(q, approve(q)); err == nil {
		t.Fatal("stopped pending write committed")
	}
	next := p
	next.WindowID = "new-window"
	if err := d.OpenTrial(next); err != nil {
		t.Fatal(err)
	}
	q = capture(t, d, next, 1, 1, rewardtest.Empty(1))
	if _, err := d.CommitTrial(q, approve(q)); err != nil {
		t.Fatal(err)
	}
	if d.CheckTrial(next) == nil {
		t.Fatal("operation budget not enforced")
	}
}

func TestTrialAtomicAbortAndCompleteBackupEvidence(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	p := trialPlan()
	if err := d.OpenTrial(p); err != nil {
		t.Fatal(err)
	}
	q := capture(t, d, p, 1, 2, trialReward())
	injected := errors.New("synthetic abort")
	d.beforeRewardCommit = func(*bolt.Tx) error { return injected }
	result, err := d.CommitTrial(q, approve(q))
	if !errors.Is(err, injected) || result.Sequence != 0 || snapshotTest(t, d, 2).Exists {
		t.Fatal("partial experimental commit", result, err)
	}
	d.beforeRewardCommit = nil
	if _, err := d.CommitTrial(q, approve(q)); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "checkpoint.db")
	if err := d.BackupTo(backup); err != nil {
		t.Fatal(err)
	}
	report, err := VerifyDatabase(backup)
	if err != nil || report.Schema != string(trialFormat) {
		t.Fatal(report, err)
	}
	status, err := ReadTrialStatus(backup)
	if err != nil || len(status) != 1 || status[0].Response != "not_recorded" {
		t.Fatal(status, err)
	}
}

func TestTrialExpiredApprovalAndOldSchemaFence(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	p := trialPlan()
	if err := d.OpenTrial(p); err != nil {
		t.Fatal(err)
	}
	q := capture(t, d, p, 1, 2, trialReward())
	d.rewardNow = func() time.Time { return q.Deadline.Add(time.Second) }
	if _, err := d.CommitTrial(q, approve(q)); err == nil {
		t.Fatal("expired approval accepted")
	}
	if snapshotTest(t, d, 2).Exists {
		t.Fatal("late approval changed head")
	}
	if err := d.innerDB.View(func(tx *bolt.Tx) error {
		if string(tx.Bucket(rewardControlBucket).Get(rewardFormatKey)) == string(rewardFormat) {
			t.Fatal("old version would accept trial schema")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
