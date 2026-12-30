package db

import (
	"encoding/binary"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"

	"github.com/atvaark/dragons-dogma-server/modules/game"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"github.com/boltdb/bolt"
)

var communityBucket = []byte("community_refs_v1")

// Never adopt an existing unmarked file. The same transaction that creates
// the schema initializes the reference ledger.
func OpenCommunity(path string, options RewardStorageOptions) (RewardDatabase, error) {
	if options.Mode != "" && options.Mode != RewardModeNormal {
		return nil, ErrRewardConflict
	}
	if !strings.HasSuffix(strings.ToLower(path), ".community.db") {
		return nil, ErrRewardConflict
	}
	if st, err := os.Lstat(path); err == nil {
		if !st.Mode().IsRegular() || st.Size() == 0 {
			return nil, ErrRewardConflict
		}
		// Inspect a locked read-only copy before opening any existing file writable.
		copy, err := openRewardReadOnly(path)
		if err != nil {
			return nil, err
		}
		err = copy.View(func(tx *bolt.Tx) error {
			if tx.Bucket(communityBucket) == nil || tx.Bucket(trialBucket) != nil {
				return ErrRewardConflict
			}
			_, err := verifyRewardTransaction(tx)
			return err
		})
		closeErr := copy.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
	}
	return openDatabase(path, options, true)
}

type CommunityStore interface {
	RewardDatabase
	CommunityWrite(actor uint64, candidate *game.PawnRewards, generation uint64, observed bool, authorize func() error) (string, error)
}
type communityCheck struct {
	actor, generation uint64
	observed          bool
	authorize         func() error
	action            string
}

func (d *boltDB) CommunityWrite(actor uint64, candidate *game.PawnRewards, generation uint64, observed bool, authorize func() error) (string, error) {
	if candidate == nil || authorize == nil || actor == 0 {
		return "invalid_request", ErrRewardConflict
	}
	c := communityCheck{actor, generation, observed, authorize, ""}
	_, err := d.checkedReward(RewardWrite{Target: candidate.PawnUserID, Rewards: candidate, Origin: OriginUnknown}, nil, &c)
	if err != nil && (c.action == "" || c.action == "references_removed" || c.action == "references_added") {
		return "transaction_failed", err
	}
	return c.action, err
}

func (c *communityCheck) validate(tx *bolt.Tx, head, next RewardSnapshot, same bool) error {
	deny := func(reason string) error { c.action = reason; return ErrRewardConflict }
	if err := c.authorize(); err != nil {
		c.action = "authorization_changed"
		return err
	}
	a, b := head.Rewards, next.Rewards
	if a == nil {
		a = rewardtest.Empty(head.Target)
	}
	if a.UserArea == nil || b.UserArea == nil || a.UserArea.Unknown != b.UserArea.Unknown || b.Revision < 0 {
		return deny("invalid_snapshot")
	}
	own := c.actor == head.Target
	if same {
		if own {
			c.action = "own_area_noop_not_intent"
			return nil
		}
		for _, s := range a.UserArea.Slots {
			if s.IsFree == 0 && s.User == c.actor && s.ItemsCount > 0 {
				c.action = "unchanged_sender_snapshot"
				return nil
			}
		}
		return deny("foreign_noop_without_refs")
	}
	// Observations fence intervening commits. Native packets have no base
	// generation or operation nonce, so this is not evidence of origin.
	if !c.observed || head.Generation != c.generation {
		return deny("missing_or_stale_read")
	}
	changes := 0
	existing := -1
	for i, s := range a.UserArea.Slots {
		if s.IsFree == 0 && s.User == c.actor {
			existing = i
		}
	}
	for i, old := range a.UserArea.Slots {
		n := b.UserArea.Slots[i]
		if reflect.DeepEqual(n, old) {
			continue
		}
		changes++
		if own {
			if old.IsFree != 0 || old.ItemsCount == 0 || n.ItemsCount != 0 ||
				!(n.IsFree == 1 && (n.User == 0 || n.User == old.User) || n.IsFree == 0 && n.User == old.User) {
				return deny("unsafe_removal")
			}
			for j, x := range n.Items {
				if x != old.Items[j] && x != -1 && x != 0 {
					return deny("consume_injected_reference")
				}
			}
			continue
		}
		if changes != 1 || n.IsFree != 0 || n.User != c.actor || n.ItemsCount > 10 || n.ItemsCount <= old.ItemsCount {
			return deny("unrelated_or_destructive_change")
		}
		if old.IsFree == 1 {
			if existing != -1 || i != int(a.Revision%100) || b.Revision != a.Revision+1 {
				return deny("allocation_conflict")
			}
		} else {
			if existing != i || a.Revision != b.Revision {
				return deny("sender_conflict")
			}
			for j, x := range old.Items {
				if (uint32(j) < old.ItemsCount || uint32(j) >= n.ItemsCount) && x != n.Items[j] {
					return deny("existing_reference_changed")
				}
			}
		}
		ledger := tx.Bucket(communityBucket)
		for i := old.ItemsCount; i < n.ItemsCount; i++ {
			ref := n.Items[i]
			if ref < 0 {
				return deny("negative_reference")
			}
			// The prefix includes pending refs and earlier additions in this write.
			if slices.Contains(n.Items[:i], ref) {
				return deny("duplicate_active_reference")
			}
			k := communityRef(c.actor, head.Target, ref)
			// Keep the v1 first-seen marker for integrity checks after consumption.
			if ledger.Get(k) != nil {
				continue
			}
			if _, err := ledger.NextSequence(); err != nil {
				return err
			}
			if err := ledger.Put(k, userIDToKey(head.Generation+1)); err != nil {
				return err
			}
		}
	}
	if changes == 0 {
		return deny("header_only")
	}
	if own {
		if b.Revision != a.Revision && !(b.Revision == 0 && rewardtest.ActiveCount(b) == 0) {
			return deny("consume_revision")
		}
		c.action = "references_removed"
	} else {
		c.action = "references_added"
	}
	return nil
}

func communityRef(actor, target uint64, ref game.ItemRef) []byte {
	return []byte(fmt.Sprintf("%016x/%016x/%08x", actor, target, ref))
}

// Counters include consumed entries whose journal images may have expired.
func verifyLedger(b *bolt.Bucket) error {
	var count uint64
	err := b.ForEach(func(k, v []byte) error {
		if len(k) != 42 || len(v) != 8 || binary.BigEndian.Uint64(v) == 0 {
			return ErrRewardCorrupt
		}
		count++
		return nil
	})
	if err != nil || count != b.Sequence() {
		return ErrRewardCorrupt
	}
	return nil
}

func verifyActiveRefs(b *bolt.Bucket, s RewardSnapshot) error {
	if !s.Versioned || s.Rewards.UserArea == nil {
		return ErrRewardCorrupt
	}
	for _, slot := range s.Rewards.UserArea.Slots {
		if slot.ItemsCount > 10 || slot.IsFree > 1 || slot.IsFree == 1 && slot.ItemsCount != 0 {
			return ErrRewardCorrupt
		}
		for _, ref := range slot.Items[:slot.ItemsCount] {
			marker := b.Get(communityRef(slot.User, s.Target, ref))
			if ref < 0 || len(marker) != 8 || binary.BigEndian.Uint64(marker) > s.Generation {
				return ErrRewardCorrupt
			}
		}
	}
	return nil
}
