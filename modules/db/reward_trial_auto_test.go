package db

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"github.com/boltdb/bolt"
)

func autoPlan() rewardtest.Plan {
	p := trialPlan()
	p.Approval = rewardtest.Automatic
	p.ReviewSeconds = 0
	return p
}
func autoDecision(q rewardtest.Request) rewardtest.Decision {
	d := approve(q)
	d.Method = rewardtest.Automatic
	return d
}

func TestAutomaticSendConsumeAuditAndDurableNoResurrection(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	p := autoPlan()
	if err := d.OpenTrial(p); err != nil {
		t.Fatal(err)
	}
	q := capture(t, d, p, 1, 2, trialReward())
	if _, err := d.CommitTrial(q, approve(q)); err == nil {
		t.Fatal("manual approval accepted for automatic plan")
	}
	if _, err := d.CommitTrial(q, autoDecision(q)); err != nil {
		t.Fatal(err)
	}
	unknownCopy := filepath.Join(t.TempDir(), "unknown-response.db")
	if err := d.BackupTo(unknownCopy); err != nil {
		t.Fatal(err)
	}
	unknown, err := ReadTrialOverview(unknownCopy)
	if err != nil || !unknown.Uncertain {
		t.Fatal("crash-gap response not marked uncertain", unknown, err)
	}
	c := p
	c.Phase = "consume"
	c.WindowID = "consume-auto"
	if d.OpenTrial(c) == nil {
		t.Fatal("unrecorded response allowed next window")
	}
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
	if _, err := d.CommitTrial(q2, autoDecision(q2)); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordTrialResponse(q2.ID, true); err != nil {
		t.Fatal(err)
	}
	path := d.innerDB.Path()
	d.Close()
	reopened, err := NewDatabaseWithOptions(path, RewardStorageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	next := reopened.(*boltDB)
	if next.OpenTrial(c) == nil {
		t.Fatal("window rearmed after restart")
	}
	p.WindowID = "send-again"
	if err := next.OpenTrial(p); err != nil {
		t.Fatal(err)
	}
	if _, err := next.CaptureTrial(p, 1, 2, trialReward()); err == nil {
		t.Fatal("consumed reward resurrected")
	}
	if snapshotTest(t, next, 2).Generation != 2 {
		t.Fatal("replay changed head")
	}
	h := historyTest(t, next)
	if len(h) != 2 || h[0].Result.TrialApproval != rewardtest.Automatic || h[1].Result.TrialApproval != rewardtest.Automatic || h[0].Result.Origin != OriginOperator {
		t.Fatal("automatic audit/provenance misclassified")
	}
	copy := filepath.Join(t.TempDir(), "audit.db")
	if err = next.BackupTo(copy); err != nil {
		t.Fatal(err)
	}
	o, err := ReadTrialOverview(copy)
	if err != nil || !o.Sent || !o.Consumed || o.Accepted != 2 || o.Records[0].Approval != rewardtest.Automatic {
		t.Fatal(o, err)
	}
}

func TestAutomaticCheckpointConflictAndConcurrentCandidate(t *testing.T) {
	t.Run("pending", func(t *testing.T) {
		d := storageTestDB(t, RewardStorageOptions{})
		p := autoPlan()
		if err := d.OpenTrial(p); err != nil {
			t.Fatal(err)
		}
		q := capture(t, d, p, 1, 2, trialReward())
		if _, err := d.CaptureTrial(p, 1, 1, rewardtest.Empty(1)); err == nil {
			t.Fatal("parallel candidate accepted")
		}
		if _, err := d.CommitTrial(q, autoDecision(q)); err == nil {
			t.Fatal("pending stop ignored")
		}
		if snapshotTest(t, d, 2).Exists {
			t.Fatal("concurrent write committed")
		}
	})
	t.Run("head-changed", func(t *testing.T) {
		d := storageTestDB(t, RewardStorageOptions{})
		p := autoPlan()
		if err := d.OpenTrial(p); err != nil {
			t.Fatal(err)
		}
		q := capture(t, d, p, 1, 2, trialReward())
		// Model a different storage writer between capture and commit, including
		// a consistent sidecar. Production ordinary writes cannot bypass trial.
		other := trialReward()
		other.UserArea.Slots[0].Items[0] = 7
		other.Rewards[0].ItemsRefs[0] = 7
		raw, _ := json.Marshal(other)
		image, err := rewardImage(2, raw)
		if err != nil {
			t.Fatal(err)
		}
		if err = d.innerDB.Update(func(tx *bolt.Tx) error {
			version, _ := json.Marshal(rewardVersion{1, image.RecordSHA256, image.PhysicalSHA256, image.Representation})
			if err := tx.Bucket(pawnRewardBucketName).Put(userIDToKey(2), raw); err != nil {
				return err
			}
			return tx.Bucket(rewardStateBucket).Put(userIDToKey(2), version)
		}); err != nil {
			t.Fatal(err)
		}
		if _, err = d.CommitTrial(q, autoDecision(q)); !errors.Is(err, ErrRewardConflict) {
			t.Fatal("stale checkpoint accepted", err)
		}
		s := snapshotTest(t, d, 2)
		if s.Generation != 1 || s.PhysicalSHA256 != image.PhysicalSHA256 {
			t.Fatal("stale candidate overwrote/merged current head")
		}
	})
}

func TestAutomaticAtomicAbortAndUncertainStopSurviveRestart(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	p := autoPlan()
	if err := d.OpenTrial(p); err != nil {
		t.Fatal(err)
	}
	q := capture(t, d, p, 1, 2, trialReward())
	injected := errors.New("synthetic commit failure")
	d.beforeRewardCommit = func(*bolt.Tx) error { return injected }
	result, err := d.CommitTrial(q, autoDecision(q))
	if !errors.Is(err, injected) || result.Sequence != 0 || snapshotTest(t, d, 2).Exists || len(historyTest(t, d)) != 0 {
		t.Fatal("partial commit", result, err)
	}
	d.beforeRewardCommit = nil
	if err = d.StopTrial(p, "commit_failed_or_uncertain"); err != nil {
		t.Fatal(err)
	}
	path := d.innerDB.Path()
	d.Close()
	reopened, err := NewDatabaseWithOptions(path, RewardStorageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	next := reopened.(*boltDB)
	p.WindowID = "new-auto"
	if next.OpenTrial(p) == nil {
		t.Fatal("uncertain run automatically restarted")
	}
	p.Approval = rewardtest.Manual
	p.ReviewSeconds = 30
	p.WindowID = "manual-bypass"
	if next.OpenTrial(p) == nil {
		t.Fatal("manual mode bypassed uncertain run stop")
	}
	copy := filepath.Join(t.TempDir(), "audit.db")
	if err = next.BackupTo(copy); err != nil {
		t.Fatal(err)
	}
	o, err := ReadTrialOverview(copy)
	if err != nil || !o.Uncertain || o.Accepted != 0 {
		t.Fatal(o, err)
	}
}

func TestAutomaticDurableWriteAndWindowLimits(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	p := autoPlan()
	p.MaxWrites = 1
	for i := 0; i < 8; i++ {
		p.WindowID = string(rune('a' + i))
		if err := d.OpenTrial(p); err != nil {
			t.Fatal(i, err)
		}
		q := capture(t, d, p, 1, 1, rewardtest.Empty(1))
		if _, err := d.CommitTrial(q, autoDecision(q)); err != nil {
			t.Fatal(err)
		}
		if err := d.RecordTrialResponse(q.ID, true); err != nil {
			t.Fatal(err)
		}
		if d.CheckTrial(p) == nil {
			t.Fatal("window write budget ignored")
		}
		if i == 0 {
			path := d.innerDB.Path()
			d.Close()
			reopened, err := NewDatabaseWithOptions(path, RewardStorageOptions{})
			if err != nil {
				t.Fatal(err)
			}
			d = reopened.(*boltDB)
			defer d.Close()
		}
	}
	p.WindowID = "ninth"
	if d.OpenTrial(p) == nil {
		t.Fatal("restart reset durable limits")
	}
}
