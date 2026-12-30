package db

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/game"
	"github.com/boltdb/bolt"
)

func storageTestDB(t *testing.T, options RewardStorageOptions) *boltDB {
	t.Helper()
	d, err := NewDatabaseWithOptions(filepath.Join(t.TempDir(), "synthetic.db"), options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d.(*boltDB)
}

func physicalReward(target uint64, ref int32) *game.PawnRewards {
	r := &game.PawnRewards{PawnUserID: target, Revision: 1, Rewards: make([]*game.PawnReward, 100), UserArea: &game.PawnRewardsUserArea{Unknown: 0x12345678, Slots: make([]game.PawnRewardWireSlot, 100)}}
	for i := range r.UserArea.Slots {
		s := &r.UserArea.Slots[i]
		s.IsFree, s.Items = 1, make([]game.ItemRef, 10)
		for j := range s.Items {
			s.Items[j] = -1
		}
	}
	r.UserArea.Slots[0] = game.PawnRewardWireSlot{IsFree: 0, ItemsCount: 1, User: 0x2222, Items: []game.ItemRef{game.ItemRef(ref), -1, -1, -1, -1, -1, -1, -1, -1, -1}}
	r.Rewards[0] = &game.PawnReward{UserID: 0x2222, ItemsRefs: []game.ItemRef{game.ItemRef(ref)}}
	return r
}

func snapshotTest(t *testing.T, d RewardDatabase, target uint64) RewardSnapshot {
	t.Helper()
	s, err := d.GetRewardSnapshot(target)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func historyTest(t *testing.T, d RewardDatabase) []RewardJournalEntry {
	t.Helper()
	entries, err := d.RewardHistory(RewardHistoryQuery{Limit: 256})
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestRewardConcurrentCASOneWinner(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan RewardWriteResult, 2)
	failures := make(chan error, 2)
	for _, ref := range []int32{0, 7} {
		wg.Add(1)
		go func(ref int32) {
			defer wg.Done()
			<-start
			r, e := d.CompareAndSwapPawnRewards(0x1111, 0, physicalReward(0x1111, ref))
			results <- r
			failures <- e
		}(ref)
	}
	close(start)
	wg.Wait()
	close(results)
	close(failures)
	accepted, conflicts := 0, 0
	for r := range results {
		if r.Accepted {
			accepted++
		}
	}
	for err := range failures {
		if errors.Is(err, ErrRewardConflict) {
			conflicts++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if accepted != 1 || conflicts != 1 {
		t.Fatalf("accepted=%d conflicts=%d", accepted, conflicts)
	}
	s := snapshotTest(t, d, 0x1111)
	if s.Generation != 1 || s.Rewards.Revision != 1 {
		t.Fatal("wrong head")
	}
	h := historyTest(t, d)
	if len(h) != 2 || !h[0].Result.Accepted || h[1].Result.Accepted || h[1].Result.Classification != "confirmed_stale" || !equalRewardImage(h[0].After, h[1].Before) {
		t.Fatal("transaction ordering broken")
	}
}

func TestRewardStaleFutureUnknownAmbiguousAndIdentical(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{Mode: RewardModeGuarded})
	r := physicalReward(1, 0)
	if got, err := d.CompareAndSwapPawnRewards(1, 0, r); err != nil || !got.Accepted {
		t.Fatal(got, err)
	}
	cases := []struct {
		origin RewardOrigin
		gen    uint64
		want   error
		class  string
	}{
		{OriginConfirmed, 0, ErrRewardConflict, "confirmed_stale"}, {OriginConfirmed, 2, ErrRewardConflict, "generation_ahead"}, {OriginUnknown, 0, ErrRewardOriginUnknown, "unknown"}, {OriginAmbiguous, 0, ErrRewardOriginAmbiguous, "ambiguous"},
	}
	for _, c := range cases {
		got, err := d.WriteReward(RewardWrite{Target: 1, Rewards: r, Origin: c.origin, ExpectedGeneration: c.gen})
		if !errors.Is(err, c.want) || got.Accepted || got.Classification != c.class || !got.IdenticalPhysical {
			t.Fatalf("%+v %v", got, err)
		}
	}
	if snapshotTest(t, d, 1).Generation != 1 || len(historyTest(t, d)) != 5 {
		t.Fatal("rejection changed head or lost evidence")
	}
	got, err := d.CompareAndSwapPawnRewards(1, 1, r)
	if err != nil || !got.IdenticalPhysical || !got.Accepted || got.AfterGeneration != 2 {
		t.Fatal(got, err)
	}
	// Identical bytes are not silently promoted to an origin or deduplicated.
}

func TestRewardIndependentTargetsAndConsistentSnapshots(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	var wg sync.WaitGroup
	failures := make(chan error, 8)
	for target := uint64(1); target <= 8; target++ {
		wg.Add(1)
		go func(target uint64) {
			defer wg.Done()
			for generation := uint64(0); generation < 8; generation++ {
				if _, err := d.CompareAndSwapPawnRewards(target, generation, physicalReward(target, int32(generation))); err != nil {
					failures <- err
					return
				}
				s, err := d.GetRewardSnapshot(target)
				if err != nil {
					failures <- err
					return
				}
				if s.Generation != generation+1 || s.Rewards.UserArea.Slots[0].Items[0] != game.ItemRef(generation) {
					failures <- errors.New("torn snapshot")
					return
				}
			}
		}(target)
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Fatal(err)
	}
	if len(historyTest(t, d)) != 64 {
		t.Fatal("independent commits lost")
	}
}

func TestRewardAtomicRollbackOfHeadVersionJournalAndSequence(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	if err := d.PutPawnRewards(physicalReward(1, 0)); err != nil {
		t.Fatal(err)
	}
	before := snapshotTest(t, d, 1)
	history := historyTest(t, d)
	injected := errors.New("synthetic precommit abort")
	d.beforeRewardCommit = func(tx *bolt.Tx) error {
		s, err := loadRewardSnapshot(tx, 1)
		if err != nil || s.Generation != 2 || s.Rewards.UserArea.Slots[0].Items[0] != 9 {
			t.Fatal("head/version not staged")
		}
		if tx.Bucket(rewardJournalBucket).Sequence() != 2 || binary.BigEndian.Uint64(tx.Bucket(rewardControlBucket).Get(rewardCountKey)) != 2 {
			t.Fatal("journal not staged")
		}
		return injected
	}
	got, err := d.CompareAndSwapPawnRewards(1, 1, physicalReward(1, 9))
	if !errors.Is(err, injected) || got.OperationID != "" {
		t.Fatal("uncommitted success returned")
	}
	d.beforeRewardCommit = nil
	if !equalRewardImage(before.RewardImage, snapshotTest(t, d, 1).RewardImage) || len(historyTest(t, d)) != len(history) {
		t.Fatal("partial commit")
	}
	got, err = d.CompareAndSwapPawnRewards(1, 1, physicalReward(1, 9))
	if err != nil || got.Sequence != 2 {
		t.Fatal("aborted sequence leaked")
	}
}

func TestRewardBoltWriteFailureLeavesNoReceipt(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	path := d.innerDB.Path()
	if err := d.PutPawnRewards(physicalReward(1, 0)); err != nil {
		t.Fatal(err)
	}
	before := snapshotTest(t, d, 1)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := d.CompareAndSwapPawnRewards(1, 1, physicalReward(1, 9))
	if !errors.Is(err, bolt.ErrDatabaseNotOpen) || got.OperationID != "" {
		t.Fatal(got, err)
	}
	history, err := ReadRewardHistory(path, RewardHistoryQuery{})
	if err != nil || len(history) != 1 || !equalRewardImage(before.RewardImage, history[0].After) {
		t.Fatal("write failure changed state")
	}
}

func TestRewardLostAckRetryAfterConsumeAndRestart(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	path := d.innerDB.Path()
	sent := physicalReward(1, 0)
	first, err := d.CompareAndSwapPawnRewards(1, 0, sent)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewDatabaseWithOptions(path, RewardStorageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if snapshotTest(t, reopened, 1).Generation != 1 {
		t.Fatal("generation lost on restart")
	}
	retry, err := reopened.CompareAndSwapPawnRewards(1, 0, sent)
	if !errors.Is(err, ErrRewardConflict) || !retry.IdenticalPhysical || retry.OperationID == first.OperationID {
		t.Fatal("retry incorrectly treated as same operation")
	}
	empty := &game.PawnRewards{PawnUserID: 1}
	if _, err := reopened.CompareAndSwapPawnRewards(1, 1, empty); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.CompareAndSwapPawnRewards(1, 0, sent); !errors.Is(err, ErrRewardConflict) {
		t.Fatal("old write resurrected consumed ref")
	}
	if snapshotTest(t, reopened, 1).Generation != 2 || len(snapshotTest(t, reopened, 1).Rewards.Rewards) != 0 {
		t.Fatal("consume replaced by retry")
	}
	if len(historyTest(t, reopened)) != 4 {
		t.Fatal("restart lost journal")
	}
}

func TestRewardCASDoesNotProveWireOrigin(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{Mode: RewardModeGuarded})
	old := physicalReward(1, 0)
	if _, err := d.CompareAndSwapPawnRewards(1, 0, old); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CompareAndSwapPawnRewards(1, 1, &game.PawnRewards{PawnUserID: 1}); err != nil {
		t.Fatal(err)
	}
	fresh := snapshotTest(t, d, 1)
	// A new read does not prove that the old body was based on that read.
	if err := d.PutPawnRewards(old); !errors.Is(err, ErrRewardOriginUnknown) {
		t.Fatal("unknown old wire write admitted")
	}
	if _, err := d.CompareAndSwapPawnRewards(1, fresh.Generation, old); err != nil {
		t.Fatal(err)
	}
	if snapshotTest(t, d, 1).Rewards.UserArea.Slots[0].Items[0] != 0 {
		t.Fatal("counterexample not reproduced")
	}
	t.Log("A caller falsely asserting current provenance can still resurrect data; CAS alone does not solve A03")
}

func TestRewardABAAndConcurrentConsumeSend(t *testing.T) {
	t.Run("ABA", func(t *testing.T) {
		d := storageTestDB(t, RewardStorageOptions{})
		empty := &game.PawnRewards{PawnUserID: 1}
		if _, err := d.CompareAndSwapPawnRewards(1, 0, empty); err != nil {
			t.Fatal(err)
		}
		old := snapshotTest(t, d, 1)
		if _, err := d.CompareAndSwapPawnRewards(1, 1, physicalReward(1, 0)); err != nil {
			t.Fatal(err)
		}
		if _, err := d.CompareAndSwapPawnRewards(1, 2, empty); err != nil {
			t.Fatal(err)
		}
		now := snapshotTest(t, d, 1)
		if now.PhysicalSHA256 != old.PhysicalSHA256 || now.RecordSHA256 != old.RecordSHA256 || now.Generation != 3 {
			t.Fatal("ABA fixture invalid")
		}
		if _, err := d.CompareAndSwapPawnRewards(1, old.Generation, physicalReward(1, 7)); !errors.Is(err, ErrRewardConflict) {
			t.Fatal("hash equality bypassed version check")
		}
	})
	t.Run("consume_send", func(t *testing.T) {
		d := storageTestDB(t, RewardStorageOptions{})
		if err := d.PutPawnRewards(physicalReward(1, 0)); err != nil {
			t.Fatal(err)
		}
		candidates := []*game.PawnRewards{{PawnUserID: 1}, physicalReward(1, 7)}
		start := make(chan struct{})
		results := make(chan error, 2)
		for _, candidate := range candidates {
			go func(r *game.PawnRewards) { <-start; _, err := d.CompareAndSwapPawnRewards(1, 1, r); results <- err }(candidate)
		}
		close(start)
		accepted, conflicts := 0, 0
		for i := 0; i < 2; i++ {
			err := <-results
			if err == nil {
				accepted++
			} else if errors.Is(err, ErrRewardConflict) {
				conflicts++
			} else {
				t.Fatal(err)
			}
		}
		if accepted != 1 || conflicts != 1 || snapshotTest(t, d, 1).Generation != 2 {
			t.Fatal("consume/send conflict not explicit")
		}
	})
}

func TestRewardNormalModeKeepsFullSnapshotOverwriteAndDistinctAttempts(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	a, b := physicalReward(1, 0), physicalReward(1, 7)
	for _, r := range []*game.PawnRewards{a, b, b, a} {
		if err := d.PutPawnRewards(r); err != nil {
			t.Fatal(err)
		}
	}
	s := snapshotTest(t, d, 1)
	if s.Generation != 4 || s.Rewards.UserArea.Slots[0].Items[0] != 0 {
		t.Fatal("normal mode unexpectedly merged/blocked")
	}
	h := historyTest(t, d)
	if len(h) != 4 || !h[2].Result.IdenticalPhysical || h[2].Result.OperationID == h[1].Result.OperationID || h[3].Result.Classification != "unknown_accepted_normal" {
		t.Fatal("incorrect retry/origin evidence")
	}
}

func TestRewardAllPhysicalFieldsAndProjectionIntegrity(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	r := physicalReward(1, 0)
	r.Revision = -1
	for i := range r.UserArea.Slots {
		s := &r.UserArea.Slots[i]
		s.ItemsCount = math.MaxUint32
		s.User = uint64(i) + 100
		s.IsFree = byte(i % 3)
		for j := range s.Items {
			// Phase 3B requires accepted heads to fit the original wire envelope.
			// A separate test checks rejection/retention of dense unique refs.
			s.Items[j] = game.ItemRef(int32(j) - 5)
		}
		s.Items[0] = 0
		if s.IsFree == 1 {
			r.Rewards[i] = nil
		} else {
			r.Rewards[i] = &game.PawnReward{UserID: s.User, ItemsRefs: append([]game.ItemRef(nil), s.Items...)}
		}
	}
	if err := d.PutPawnRewards(r); err != nil {
		t.Fatal(err)
	}
	got := snapshotTest(t, d, 1)
	want, _ := game.PawnRewardsPhysical(r)
	if !bytes.Equal(want, got.Physical) || got.Rewards.Revision != -1 || got.Rewards.UserArea.Slots[99].ItemsCount != math.MaxUint32 {
		t.Fatal("physical fields changed")
	}
	got.Rewards.UserArea.Slots[0].Items[0] = 999
	if bytes.Equal(got.Physical, snapshotTest(t, d, 1).Physical) == false {
		t.Fatal("caller mutated committed bytes")
	}
	r.Rewards[0].ItemsRefs[0] = 777
	if err := d.PutPawnRewards(r); err == nil {
		t.Fatal("inconsistent legacy projection accepted")
	}
	if len(historyTest(t, d)) != 1 {
		t.Fatal("malformed candidate treated as committed")
	}
}

func TestRewardLegacyJSONReadDoesNotMigrateAndJournalKeepsExactBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	inner, err := bolt.Open(path, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	original := []byte(" { \"PawnUserID\": 1, \"Revision\": -7, \"Rewards\": [{\"UserID\":2,\"ItemsRefs\":[0,3]}] } \n")
	err = inner.Update(func(tx *bolt.Tx) error {
		if err := initDragonBucket(tx); err != nil {
			return err
		}
		if err := initSessionBucket(tx); err != nil {
			return err
		}
		if err := initPawnRewardBucket(tx); err != nil {
			return err
		}
		return tx.Bucket(pawnRewardBucketName).Put(userIDToKey(1), original)
	})
	if err != nil {
		t.Fatal(err)
	}
	inner.Close()
	if report, err := VerifyDatabase(path); err != nil || report.Schema != "legacy" || report.LegacyProjections != 1 {
		t.Fatal(report, err)
	}
	db, err := NewDatabaseWithOptions(path, RewardStorageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	d := db.(*boltDB)
	s := snapshotTest(t, d, 1)
	if s.Generation != 0 || s.Versioned || s.Representation != "legacy_projection" || s.Rewards.UserArea != nil || !bytes.Equal(s.RecordJSON, original) {
		t.Fatal("legacy fields invented/migrated")
	}
	if err := d.innerDB.View(func(tx *bolt.Tx) error {
		if tx.Bucket(rewardStateBucket).Stats().KeyN != 0 || !bytes.Equal(tx.Bucket(pawnRewardBucketName).Get(userIDToKey(1)), original) {
			t.Fatal("read/init migrated records")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CompareAndSwapPawnRewards(1, 0, s.Rewards); err != nil {
		t.Fatal(err)
	}
	h := historyTest(t, d)
	if !bytes.Equal(h[0].Before.RecordJSON, original) || h[0].After.Representation != "legacy_projection" {
		t.Fatal("original JSON or uncertainty lost")
	}
	if err := d.innerDB.View(func(tx *bolt.Tx) error { _, err := verifyRewardTransaction(tx); return err }); err != nil {
		t.Fatal(err)
	}
}

func TestRewardJournalCountBytesTTLAndCapacityRollback(t *testing.T) {
	t.Run("count_and_ttl", func(t *testing.T) {
		d := storageTestDB(t, RewardStorageOptions{JournalMaxEntries: 3, JournalTTL: time.Minute})
		now := time.Unix(10000, 0)
		d.rewardNow = func() time.Time { return now }
		for i := 0; i < 10; i++ {
			if err := d.PutPawnRewards(physicalReward(1, int32(i))); err != nil {
				t.Fatal(err)
			}
		}
		h := historyTest(t, d)
		if len(h) != 3 || h[0].Result.Sequence != 8 {
			t.Fatal("count retention failed")
		}
		head := snapshotTest(t, d, 1)
		now = now.Add(2 * time.Minute)
		if err := d.PruneRewardJournal(); err != nil {
			t.Fatal(err)
		}
		if len(historyTest(t, d)) != 0 || !equalRewardImage(head.RewardImage, snapshotTest(t, d, 1).RewardImage) {
			t.Fatal("history pruning removed active rewards")
		}
		if err := d.PutPawnRewards(physicalReward(1, 99)); err != nil {
			t.Fatal(err)
		}
		if historyTest(t, d)[0].Result.Sequence != 11 {
			t.Fatal("prune reused operation ID")
		}
	})
	t.Run("bytes", func(t *testing.T) {
		d := storageTestDB(t, RewardStorageOptions{JournalMaxEntries: 4096, JournalMaxBytes: 128 << 10})
		for i := 0; i < 15; i++ {
			if err := d.PutPawnRewards(physicalReward(1, int32(i))); err != nil {
				t.Fatal(err)
			}
		}
		if err := d.innerDB.View(func(tx *bolt.Tx) error {
			report, err := verifyRewardTransaction(tx)
			if err == nil && (report.JournalBytes > 128<<10 || report.JournalEntries >= 15) {
				t.Fatal("byte bound not applied")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("entry_too_large", func(t *testing.T) {
		d := storageTestDB(t, RewardStorageOptions{JournalMaxBytes: 4096})
		if err := d.PutPawnRewards(physicalReward(1, 0)); !errors.Is(err, ErrRewardJournalCapacity) {
			t.Fatal(err)
		}
		if snapshotTest(t, d, 1).Exists || len(historyTest(t, d)) != 0 {
			t.Fatal("capacity error committed state")
		}
	})
}

func TestRewardGenerationExhaustionAndInvalidOptions(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	if err := d.PutPawnRewards(physicalReward(1, 0)); err != nil {
		t.Fatal(err)
	}
	if err := d.innerDB.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(rewardStateBucket)
		var v rewardVersion
		if err := json.Unmarshal(b.Get(userIDToKey(1)), &v); err != nil {
			return err
		}
		v.Generation = math.MaxUint64
		raw, _ := json.Marshal(v)
		return b.Put(userIDToKey(1), raw)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CompareAndSwapPawnRewards(1, math.MaxUint64, physicalReward(1, 2)); !errors.Is(err, ErrRewardGenerationExhausted) {
		t.Fatal(err)
	}
	if snapshotTest(t, d, 1).Generation != math.MaxUint64 || len(historyTest(t, d)) != 1 {
		t.Fatal("generation wrapped")
	}
	for _, o := range []RewardStorageOptions{{Mode: "typo"}, {JournalTTL: -time.Second}, {JournalMaxBytes: 1}, {JournalMaxEntries: 5000}} {
		path := filepath.Join(t.TempDir(), "not-created.db")
		if _, err := NewDatabaseWithOptions(path, o); err == nil {
			t.Fatal("invalid options accepted")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("invalid config opened DB")
		}
	}
}

func TestRewardBackupRestoreConcurrentAndNoOverwrite(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	if err := d.PutPawnRewards(physicalReward(1, 0)); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "backup.db")
	restore := filepath.Join(t.TempDir(), "restored.db")
	done := make(chan error, 1)
	go func() {
		for i := 1; i < 20; i++ {
			if err := d.PutPawnRewards(physicalReward(1, int32(i))); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	if err := d.BackupTo(backup); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	report, err := VerifyDatabase(backup)
	if err != nil || report.VersionedRecords != 1 || report.JournalEntries == 0 {
		t.Fatal(report, err)
	}
	if err := RestoreDatabase(backup, restore); err != nil {
		t.Fatal(err)
	}
	restored, err := VerifyDatabase(restore)
	if err != nil || restored != report {
		t.Fatal("restored checkpoint changed", restored, report, err)
	}
	h1, err := ReadRewardHistory(backup, RewardHistoryQuery{Limit: 256})
	if err != nil {
		t.Fatal(err)
	}
	h2, err := ReadRewardHistory(restore, RewardHistoryQuery{Limit: 256})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(h1)
	b, _ := json.Marshal(h2)
	if !bytes.Equal(a, b) {
		t.Fatal("history changed in restore")
	}
	before, err := os.ReadFile(restore)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{backup, restore}, {backup, backup}, {restore, d.innerDB.Path()}} {
		if err := RestoreDatabase(pair[0], pair[1]); err == nil {
			t.Fatal("existing destination overwritten")
		}
	}
	after, _ := os.ReadFile(restore)
	if !bytes.Equal(before, after) {
		t.Fatal("refusal changed destination")
	}
	if snapshotTest(t, d, 1).Generation != 20 {
		t.Fatal("backup/restore changed active database")
	}
}

func TestRewardMaintenanceRespectsWriterLockAndHistoryPagination(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	source := d.innerDB.Path()
	destination := filepath.Join(t.TempDir(), "new-copy.db")
	if err := BackupDatabase(source, destination); err == nil {
		t.Fatal("offline copy bypassed active writer lock")
	}
	if _, err := os.Stat(destination); !os.IsNotExist(err) {
		t.Fatal("failed source lock created destination")
	}
	for i := uint64(1); i <= 4; i++ {
		if err := d.PutPawnRewards(physicalReward(i%2+1, int32(i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	target := uint64(1)
	h, err := ReadRewardHistory(source, RewardHistoryQuery{Target: &target, AfterSequence: 1, Limit: 1})
	if err != nil || len(h) != 1 || h[0].Result.Sequence != 2 {
		t.Fatal(h, err)
	}
	h, err = ReadRewardHistory(source, RewardHistoryQuery{Target: &target, AfterSequence: 2, Limit: 1})
	if err != nil || len(h) != 1 || h[0].Result.Sequence != 4 {
		t.Fatal(h, err)
	}
	if _, err := ReadRewardHistory(source, RewardHistoryQuery{Limit: 257}); err == nil {
		t.Fatal("unbounded history query accepted")
	}
	if _, err := VerifyDatabase(source); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(source)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("read-only maintenance changed source")
	}
	if _, err := VerifyDatabase(filepath.Join(t.TempDir(), "missing.db")); err == nil {
		t.Fatal("missing source created")
	}
}

func TestRewardIntegrityRejectsCorruptStateJournalAndUnknownJSON(t *testing.T) {
	for _, kind := range []string{"version", "journal_hash", "journal_count", "unknown_json", "projection"} {
		t.Run(kind, func(t *testing.T) {
			d := storageTestDB(t, RewardStorageOptions{})
			if err := d.PutPawnRewards(physicalReward(1, 0)); err != nil {
				t.Fatal(err)
			}
			err := d.innerDB.Update(func(tx *bolt.Tx) error {
				switch kind {
				case "version":
					return tx.Bucket(rewardStateBucket).Put(userIDToKey(1), []byte(`{"Generation":2}`))
				case "journal_count":
					return tx.Bucket(rewardControlBucket).Put(rewardCountKey, userIDToKey(123))
				case "journal_hash":
					b := tx.Bucket(rewardJournalBucket)
					var e RewardJournalEntry
					if err := json.Unmarshal(b.Get(userIDToKey(1)), &e); err != nil {
						return err
					}
					e.After.Physical[0] ^= 1
					raw, _ := json.Marshal(e)
					return b.Put(userIDToKey(1), raw)
				case "unknown_json":
					return tx.Bucket(pawnRewardBucketName).Put(userIDToKey(1), []byte(`{"PawnUserID":1,"access_token":"synthetic-do-not-export"}`))
				case "projection":
					r := physicalReward(1, 0)
					r.Rewards[0].ItemsRefs[0] = 9
					raw, _ := json.Marshal(r)
					return tx.Bucket(pawnRewardBucketName).Put(userIDToKey(1), raw)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			path := d.innerDB.Path()
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(path)
			if _, err := VerifyDatabase(path); err == nil {
				t.Fatal("corruption accepted")
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Fatal("read-only verifier repaired/modified source")
			}
		})
	}
}
