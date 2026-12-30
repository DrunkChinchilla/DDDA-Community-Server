package network

import (
	"errors"

	"github.com/atvaark/dragons-dogma-server/modules/game"
)

func networkToDragonProperties(networkProps []Property) []game.DragonProperty {
	props := make([]game.DragonProperty, len(networkProps))
	for i := 0; i < len(networkProps); i++ {
		props[i] = game.DragonProperty(networkProps[i])
	}
	return props
}

func dragonToNetworkProperties(dragonProps []game.DragonProperty) []Property {
	props := make([]Property, len(dragonProps))
	for i := 0; i < len(dragonProps); i++ {
		props[i] = Property(dragonProps[i])
	}
	return props
}

func userAreaToPawnRewards(userID uint64, area *UserArea) (*game.PawnRewards, error) {
	if area == nil {
		return nil, errors.New("nil user area")
	}

	var r game.PawnRewards
	r.PawnUserID = userID
	r.Rewards = make([]*game.PawnReward, game.PawnRewardsMax)
	r.Revision = int32(area.Revision)
	r.UserArea = &game.PawnRewardsUserArea{Unknown: area.Unknown, Slots: make([]game.PawnRewardWireSlot, SlotsMax)}

	for i, slot := range area.Slots {
		wire := &r.UserArea.Slots[i]
		wire.IsFree, wire.ItemsCount, wire.User = slot.IsFree, slot.ItemsCount, slot.User
		wire.Items = make([]game.ItemRef, ItemsMax)
		for j, ref := range slot.Items {
			wire.Items[j] = game.ItemRef(ref)
		}
		var reward *game.PawnReward
		if slot.IsFree == 1 {
			reward = nil
		} else {
			reward = &game.PawnReward{}
			reward.UserID = slot.User
			reward.ItemsRefs = make([]game.ItemRef, 0)
			// Retain the old JSON projection for old readers; the original counter
			// and all physical refs are preserved separately in UserArea metadata.
			for j := 0; j < game.PawnRewardItemRefsMax && uint32(j) < slot.ItemsCount; j++ {
				reward.ItemsRefs = append(reward.ItemsRefs, game.ItemRef(slot.Items[j]))
			}
		}
		r.Rewards[i] = reward
	}

	return &r, nil
}

func pawnRewardsToUserArea(rewards *game.PawnRewards) (*UserArea, error) {
	if rewards == nil {
		return nil, nil
	}
	if err := rewards.ValidateStorageBounds(); err != nil {
		return nil, err
	}
	a := NewUserArea()
	a.Revision = uint32(rewards.Revision)
	if rewards.UserArea != nil {
		a.Unknown = rewards.UserArea.Unknown
		for i, wire := range rewards.UserArea.Slots {
			slot := &a.Slots[i]
			slot.IsFree, slot.ItemsCount, slot.User = wire.IsFree, wire.ItemsCount, wire.User
			for j, ref := range wire.Items {
				slot.Items[j] = UserAreaItem(ref)
			}
		}
		return a, nil
	}

	for i, r := range rewards.Rewards {
		slot := &a.Slots[i]
		slot.IsFree = 1
		for j := 0; j < len(slot.Items); j++ {
			slot.Items[j] = NoUserAreaItem
		}

		if r != nil {
			slot.IsFree = 0
			slot.User = r.UserID

			for j, ref := range r.ItemsRefs {
				slot.Items[j] = UserAreaItem(ref)
			}
			slot.ItemsCount = uint32(len(r.ItemsRefs))
		}
	}

	return a, nil
}
