package game

import "errors"

const PawnRewardsMax = 100

type PawnRewards struct {
	PawnUserID uint64
	Revision   int32
	Rewards    []*PawnReward
	// Optional lossless wire fields. Absent in legacy JSON; no migration is run.
	UserArea *PawnRewardsUserArea `json:",omitempty"`
}

type PawnRewardsUserArea struct {
	Unknown uint32
	Slots   []PawnRewardWireSlot
}

type PawnRewardWireSlot struct {
	IsFree     byte
	Items      []ItemRef
	ItemsCount uint32
	User       uint64
}

// ValidateStorageBounds checks physical storage sizes, not wire ItemsCount.
func (r *PawnRewards) ValidateStorageBounds() error {
	if r == nil {
		return errors.New("nil pawn rewards")
	}
	if len(r.Rewards) > PawnRewardsMax {
		return errors.New("too many pawn reward slots")
	}
	for _, slot := range r.Rewards {
		if slot != nil && len(slot.ItemsRefs) > PawnRewardItemRefsMax {
			return errors.New("too many pawn reward references")
		}
	}
	if r.UserArea != nil {
		if len(r.UserArea.Slots) != PawnRewardsMax {
			return errors.New("invalid wire slot metadata length")
		}
		for i, wire := range r.UserArea.Slots {
			if len(wire.Items) != PawnRewardItemRefsMax {
				return errors.New("invalid wire reference metadata length")
			}
			var slot *PawnReward
			if i < len(r.Rewards) {
				slot = r.Rewards[i]
			}
			if wire.IsFree == 1 {
				if slot != nil {
					return errors.New("wire and reward slot mismatch")
				}
				continue
			}
			// Check the legacy projection for consistency; this does not assign
			// meaning to the counter or discard any of the physical wire refs.
			count := wire.ItemsCount
			if count > PawnRewardItemRefsMax {
				count = PawnRewardItemRefsMax
			}
			if slot == nil || slot.UserID != wire.User || len(slot.ItemsRefs) != int(count) {
				return errors.New("wire and reward slot mismatch")
			}
			for j, ref := range slot.ItemsRefs {
				if ref != wire.Items[j] {
					return errors.New("wire and reward reference mismatch")
				}
			}
		}
	}
	return nil
}

const PawnRewardItemRefsMax = 10

type PawnReward struct {
	ItemsRefs []ItemRef
	UserID    uint64
}

type ItemRef int32

type PawnRewardsDatabase interface {
	GetPawnRewards(userID uint64) (*PawnRewards, error)
	PutPawnRewards(*PawnRewards) error
}
