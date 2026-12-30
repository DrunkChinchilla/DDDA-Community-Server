package db

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand"
	"testing"

	"github.com/atvaark/dragons-dogma-server/modules/game"
	"github.com/atvaark/dragons-dogma-server/modules/userareawire"
	"github.com/boltdb/bolt"
)

func TestOldWriterSidecarMismatchFailsReadAndWriteWithoutRepair(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	if err := d.PutPawnRewards(physicalReward(1, 0)); err != nil {
		t.Fatal(err)
	}
	oldWriter := physicalReward(1, 9)
	oldWriter.Revision = 2
	encoded, _ := json.Marshal(oldWriter)
	if err := d.innerDB.Update(func(tx *bolt.Tx) error { return tx.Bucket(pawnRewardBucketName).Put(userIDToKey(1), encoded) }); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetPawnRewards(1); !errors.Is(err, ErrRewardCorrupt) {
		t.Fatal("old writer not detected", err)
	}
	if err := d.PutPawnRewards(physicalReward(1, 7)); !errors.Is(err, ErrRewardCorrupt) {
		t.Fatal("mismatch overwritten", err)
	}
	if err := d.innerDB.View(func(tx *bolt.Tx) error {
		if !bytes.Equal(tx.Bucket(pawnRewardBucketName).Get(userIDToKey(1)), encoded) || tx.Bucket(rewardJournalBucket).Sequence() != 1 {
			t.Fatal("automatic repair or misleading journal")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestUnpackableCandidateRejectedAndPreservedWithoutRewardDeletion(t *testing.T) {
	d := storageTestDB(t, RewardStorageOptions{})
	if err := d.PutPawnRewards(physicalReward(1, 0)); err != nil {
		t.Fatal(err)
	}
	before := snapshotTest(t, d, 1)
	r := physicalReward(1, 0)
	rng := rand.New(rand.NewSource(42))
	for i := range r.UserArea.Slots {
		s := &r.UserArea.Slots[i]
		s.IsFree = 0
		s.ItemsCount = 10
		s.User = rng.Uint64()
		for j := range s.Items {
			s.Items[j] = game.ItemRef(rng.Uint32())
		}
		r.Rewards[i] = &game.PawnReward{UserID: s.User, ItemsRefs: append([]game.ItemRef(nil), s.Items...)}
	}
	physical, err := game.PawnRewardsPhysical(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := userareawire.Pack(physical); err == nil {
		t.Fatal("fixture unexpectedly packable")
	}
	if err := d.PutPawnRewards(r); !errors.Is(err, ErrRewardUnpackable) {
		t.Fatal("wire-incompatible candidate saved", err)
	}
	if !equalRewardImage(before.RewardImage, snapshotTest(t, d, 1).RewardImage) {
		t.Fatal("active rewards changed")
	}
	h := historyTest(t, d)
	if len(h) != 2 || h[1].Result.Accepted || h[1].Candidate == nil || !bytes.Equal(h[1].Candidate.Physical, physical) {
		t.Fatal("rejected image lost or normalized")
	}
	if err := d.innerDB.View(func(tx *bolt.Tx) error { _, err := verifyRewardTransaction(tx); return err }); err != nil {
		t.Fatal(err)
	}
}
