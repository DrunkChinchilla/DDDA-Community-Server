package db

import (
	"encoding/binary"
	"errors"
	"path/filepath"
	"testing"

	"github.com/atvaark/dragons-dogma-server/modules/game"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"github.com/boltdb/bolt"
)

func TestCommunityRestartAndRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.community.db")
	open := func() *boltDB {
		d, e := OpenCommunity(path, RewardStorageOptions{})
		if e != nil {
			t.Fatal(e)
		}
		return d.(*boltDB)
	}
	d := open()
	defer func() { d.Close() }()
	const actor = 0x2222
	const target = 0x3333
	send := physicalReward(target, 0)
	send.UserArea.Unknown = 0
	allow := func() error { return nil }
	reject := func() error { return errors.New("revoked") }
	if _, err := d.CommunityWrite(actor, send, 0, true, reject); err == nil {
		t.Fatal("revocation ignored")
	}
	if err := d.PutPawnRewards(send); err == nil {
		t.Fatal("generic write")
	}
	d.beforeRewardCommit = func(*bolt.Tx) error { return errors.New("commit failure") }
	if _, e := d.CommunityWrite(actor, send, 0, true, allow); e == nil {
		t.Fatal("unexpected success")
	}
	if snapshotTest(t, d, target).Exists || len(historyTest(t, d)) != 0 {
		t.Fatal("partial commit")
	}
	d.beforeRewardCommit = nil
	if _, e := d.CommunityWrite(actor, send, 0, true, allow); e != nil {
		t.Fatal(e)
	}
	if e := d.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := VerifyDatabase(path); e != nil {
		t.Fatal(e)
	}
	if x, e := NewDatabase(path); e == nil {
		x.Close()
		t.Fatal("normal mode opened community")
	}
	d = open()
	if s := snapshotTest(t, d, target); s.Generation != 1 || s.Rewards.Rewards[0].ItemsRefs[0] != 0 {
		t.Fatal("lost reference")
	}
	if _, e := d.CommunityWrite(actor, send, 0, false, allow); e != nil {
		t.Fatal(e)
	}
	empty := rewardtest.Empty(target)
	if _, e := d.CommunityWrite(target, empty, 1, false, allow); e == nil {
		t.Fatal("unobserved clear")
	}
	if _, e := d.CommunityWrite(target, empty, 1, true, allow); e != nil {
		t.Fatal(e)
	}
	if e := d.Close(); e != nil {
		t.Fatal(e)
	}
	d = open()
	if action, err := d.CommunityWrite(actor, send, 2, true, allow); err != nil || action != "references_added" {
		t.Fatalf("reuse of consumed ref: %s, %v", action, err)
	}
	if s := snapshotTest(t, d, target); s.Generation != 3 || s.Rewards.Rewards[0].ItemsRefs[0] != 0 {
		t.Fatal("reused reference was not queued")
	}
	if err := d.innerDB.View(func(tx *bolt.Tx) error {
		ledger := tx.Bucket(communityBucket)
		marker := ledger.Get(communityRef(actor, target, 0))
		if ledger.Sequence() != 1 || len(marker) != 8 || binary.BigEndian.Uint64(marker) != 1 {
			t.Errorf("reference reuse changed the v1 marker or ledger sequence")
		}
		_, err := verifyRewardTransaction(tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(historyTest(t, d)) != 3 {
		t.Fatal("wrong journal size after reusing reference")
	}
}

func TestCommunityRejectsDuplicateActiveReferences(t *testing.T) {
	const actor, target = 0x2222, 0x3333
	for _, tt := range []struct {
		name string
		ref  game.ItemRef
	}{
		{name: "already_active", ref: 7},
		{name: "repeated_in_request", ref: 9},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d, err := OpenCommunity(filepath.Join(t.TempDir(), "synthetic.community.db"), RewardStorageOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { d.Close() })
			store := d.(*boltDB)
			allow := func() error { return nil }
			send := physicalReward(target, 7)
			send.UserArea.Unknown = 0
			if _, err := store.CommunityWrite(actor, send, 0, true, allow); err != nil {
				t.Fatal(err)
			}
			slot := &send.UserArea.Slots[0]
			slot.ItemsCount = 3
			slot.Items[1], slot.Items[2] = 9, tt.ref
			send.Rewards[0].ItemsRefs = slot.Items[:slot.ItemsCount]
			if action, err := store.CommunityWrite(actor, send, 1, true, allow); !errors.Is(err, ErrRewardConflict) || action != "duplicate_active_reference" {
				t.Fatalf("duplicate reference: %s, %v", action, err)
			}
			if s := snapshotTest(t, d, target); s.Generation != 1 || s.Rewards.UserArea.Slots[0].ItemsCount != 1 {
				t.Fatal("duplicate request changed the persisted snapshot")
			}
			if len(historyTest(t, d)) != 1 {
				t.Fatal("duplicate request changed the journal")
			}
			if err := store.innerDB.View(func(tx *bolt.Tx) error {
				ledger := tx.Bucket(communityBucket)
				if ledger.Sequence() != 1 || ledger.Get(communityRef(actor, target, 9)) != nil {
					t.Errorf("duplicate request marked an uncommitted reference")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			slot.ItemsCount = 2
			slot.Items[2] = -1
			send.Rewards[0].ItemsRefs = slot.Items[:slot.ItemsCount]
			if _, err := store.CommunityWrite(actor, send, 1, true, allow); err != nil {
				t.Fatalf("valid append after rejection: %v", err)
			}
		})
	}
}
func TestCommunityConcurrentSenders(t *testing.T) {
	d, e := OpenCommunity(filepath.Join(t.TempDir(), "concurrent.community.db"), RewardStorageOptions{})
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	store := d.(CommunityStore)
	allow := func() error { return nil }
	add := func(r *game.PawnRewards, id uint64) {
		i := r.Revision
		r.Revision++
		s := &r.UserArea.Slots[i]
		s.IsFree = 0
		s.User = id
		s.ItemsCount = 1
		s.Items[0] = 4
		r.Rewards[i] = &game.PawnReward{UserID: id, ItemsRefs: []game.ItemRef{4}}
	}
	results := make(chan error, 2)
	for _, id := range []uint64{1, 2} {
		go func(id uint64) {
			r := rewardtest.Empty(3)
			add(r, id)
			_, err := store.CommunityWrite(id, r, 0, true, allow)
			results <- err
		}(id)
	}
	if (<-results == nil) == (<-results == nil) {
		t.Fatal("expected exactly one winner")
	}
	r := snapshotTest(t, d, 3).Rewards
	second := 3 - r.Rewards[0].UserID
	add(r, second)
	if _, e := store.CommunityWrite(second, r, 1, true, allow); e != nil {
		t.Fatal(e)
	}
	stale := rewardtest.Empty(3)
	add(stale, second)
	if _, e := store.CommunityWrite(second, stale, 2, true, allow); e == nil {
		t.Fatal("unrelated reward erased")
	}
	if rewardtest.ActiveCount(snapshotTest(t, d, 3).Rewards) != 2 {
		t.Fatal("missing unrelated sender")
	}
}
func TestCommunityRejectsExistingNonCommunity(t *testing.T) {
	p := filepath.Join(t.TempDir(), "other.community.db")
	d, e := NewDatabase(p)
	if e != nil {
		t.Fatal(e)
	}
	d.Close()
	if x, e := OpenCommunity(p, RewardStorageOptions{}); e == nil {
		x.Close()
		t.Fatal("adopted existing store")
	}
}

func TestCommunityMissingLedgerRecordAfterConsumption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.community.db")
	d, e := OpenCommunity(path, RewardStorageOptions{})
	if e != nil {
		t.Fatal(e)
	}
	b := d.(*boltDB)
	r := physicalReward(3, 7)
	r.UserArea.Unknown = 0
	allow := func() error { return nil }
	if _, e := b.CommunityWrite(0x2222, r, 0, true, allow); e != nil {
		t.Fatal(e)
	}
	if _, e := b.CommunityWrite(3, rewardtest.Empty(3), 1, true, allow); e != nil {
		t.Fatal(e)
	}
	backup := filepath.Join(t.TempDir(), "copy.community.db")
	if e := d.BackupTo(backup); e != nil {
		t.Fatal(e)
	}
	if e := b.innerDB.Update(func(tx *bolt.Tx) error { return tx.Bucket(communityBucket).Delete(communityRef(0x2222, 3, 7)) }); e != nil {
		t.Fatal(e)
	}
	if e := b.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := VerifyDatabase(path); e == nil {
		t.Fatal("missing ledger record accepted")
	}
	if x, e := OpenCommunity(path, RewardStorageOptions{}); e == nil {
		x.Close()
		t.Fatal("corrupt store accepted")
	}
	restored, e := OpenCommunity(backup, RewardStorageOptions{})
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	if _, e := restored.(CommunityStore).CommunityWrite(0x2222, r, 2, true, allow); e != nil {
		t.Fatalf("reuse of consumed reference on restored v1 backup: %v", e)
	}
}
