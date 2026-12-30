package rewardtest

import (
	"bytes"
	"math"
	"reflect"

	"github.com/atvaark/dragons-dogma-server/modules/game"
)

// Transition is structural risk isolation, not proof of intent or delivery.
// Only the first single-reference send and a subsequent one-slot removal fit.
func Transition(p Plan, target uint64, before, after *game.PawnRewards) (string, error) {
	deny := func(reason string) (string, error) { return reason, ErrReview }
	a, b, err := p.IDs()
	if err != nil {
		return deny("invalid_plan")
	}
	if after.ValidateStorageBounds() != nil || after.UserArea == nil || after.PawnUserID != target {
		return deny("invalid_candidate")
	}
	if before == nil {
		before = Empty(target)
	}
	if before.ValidateStorageBounds() != nil || before.UserArea == nil || before.PawnUserID != target {
		return deny("legacy_checkpoint_not_lossless")
	}
	oldRaw, _ := game.PawnRewardsPhysical(before)
	newRaw, _ := game.PawnRewardsPhysical(after)
	if bytes.Equal(oldRaw, newRaw) {
		if target == p.Actor() {
			return "own_area_noop_not_intent", nil
		}
		return deny("unexpected_foreign_noop")
	}
	if target != b {
		return deny("unexpected_changed_target")
	}
	if before.UserArea.Unknown != after.UserArea.Unknown || before.Revision < 0 || after.Revision < 0 {
		return deny("unexpected_header_or_signed_boundary")
	}
	indices := []int{}
	for i, slot := range before.UserArea.Slots {
		if !reflect.DeepEqual(slot, after.UserArea.Slots[i]) {
			indices = append(indices, i)
		}
	}
	if len(indices) != 1 {
		return deny("unrelated_slots_or_cyclic_cleanup")
	}
	i := indices[0]
	old, next := before.UserArea.Slots[i], after.UserArea.Slots[i]
	if p.Phase == "send" {
		if ActiveCount(before) != 0 || ActiveCount(after) != 1 {
			return deny("previous_queue_or_multiple_refs")
		}
		if next.IsFree != 0 || next.User != a || next.ItemsCount != 1 || next.Items[0] < 0 {
			return deny("unexpected_sender_or_reference")
		}
		if old.IsFree == 1 {
			if before.Revision == math.MaxInt32 || i != int(uint32(before.Revision)%100) || after.Revision != before.Revision+1 {
				return deny("new_sender_allocation_mismatch")
			}
			// The unused tail is preserved and reviewed exactly, never read as
			// nine extra rewards or forced to -1. ref 0 is an ordinary first ref.
		} else {
			if old.IsFree != 0 || old.User != a || old.ItemsCount != 0 || before.Revision != after.Revision {
				return deny("foreign_sender_or_existing_queue")
			}
			for j := 1; j < 10; j++ {
				if old.Items[j] != next.Items[j] {
					return deny("unused_positions_changed_existing_slot")
				}
			}
			for _, ref := range old.Items {
				if ref == next.Items[0] {
					return deny("static_duplicate_path_ambiguous")
				}
			}
		}
		var sum uint64
		for _, slot := range after.UserArea.Slots {
			if slot.ItemsCount > math.MaxInt32 {
				return deny("signed_counter_unproven")
			}
			n := slot.ItemsCount
			if n > 10 {
				n = 10
			}
			sum += uint64(n)
		}
		if sum > 300 {
			return deny("global_cleanup_boundary")
		}
		return "single_test_reference_added", nil
	}
	if ActiveCount(before) != 1 || ActiveCount(after) != 0 || old.IsFree != 0 || old.User != a || old.ItemsCount != 1 {
		return deny("consume_not_single_test_reference")
	}
	if next.IsFree != 1 && (next.IsFree != 0 || next.ItemsCount != 0 || next.User != old.User) {
		return deny("consume_transition_ambiguous")
	}
	if after.Revision != before.Revision && after.Revision != 0 {
		return deny("consume_revision_ambiguous")
	}
	return "test_reference_removed_not_delivery_proof", nil
}

func ActiveCount(r *game.PawnRewards) int {
	if r == nil || r.UserArea == nil {
		return 0
	}
	n := 0
	for _, slot := range r.UserArea.Slots {
		if slot.IsFree != 1 {
			count := slot.ItemsCount
			if count > 10 {
				count = 10
			}
			n += int(count)
		}
	}
	return n
}
func Empty(target uint64) *game.PawnRewards {
	r := &game.PawnRewards{PawnUserID: target, Rewards: make([]*game.PawnReward, 100), UserArea: &game.PawnRewardsUserArea{Slots: make([]game.PawnRewardWireSlot, 100)}}
	for i := range r.UserArea.Slots {
		s := &r.UserArea.Slots[i]
		s.IsFree = 1
		s.Items = make([]game.ItemRef, 10)
		for j := range s.Items {
			s.Items[j] = -1
		}
	}
	return r
}
