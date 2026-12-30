package network

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/atvaark/dragons-dogma-server/modules/game"
)

func TestAdapterPhysicalBounds(t *testing.T) {
	if _, err := userAreaToPawnRewards(0x1111, nil); err == nil {
		t.Fatal("nil area accepted")
	}
	if a, err := pawnRewardsToUserArea(nil); err != nil || a != nil {
		t.Fatal("missing rewards handling changed")
	}
	a, err := pawnRewardsToUserArea(&game.PawnRewards{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range a.Slots {
		if s.IsFree != 1 || s.ItemsCount != 0 {
			t.Fatal("short Rewards produced used slot")
		}
		for _, ref := range s.Items {
			if ref != NoUserAreaItem {
				t.Fatal("free ref not initialized")
			}
		}
	}
	for _, r := range []*game.PawnRewards{{Rewards: make([]*game.PawnReward, 101)}, {Rewards: []*game.PawnReward{{ItemsRefs: make([]game.ItemRef, 11)}}}} {
		if _, err := pawnRewardsToUserArea(r); err == nil {
			t.Fatal("oversized physical slice accepted")
		}
	}
	// This is a physical bound, never a claim about a wire counter's meaning.
	a = NewUserArea()
	a.Slots[0].IsFree = 0
	a.Slots[0].ItemsCount = ^uint32(0)
	a.Slots[0].Items[0] = 0
	if _, err := userAreaToPawnRewards(0x1111, a); err != nil {
		t.Fatal("large wire counter rejected")
	}
}

func TestLosslessMetadataAndLegacyJSON(t *testing.T) {
	a := NewUserArea()
	a.Unknown, a.Revision = 123, ^uint32(0)
	a.Slots[0].IsFree, a.Slots[0].User, a.Slots[0].ItemsCount = 0, 0x2222, ^uint32(0)
	a.Slots[0].Items[0], a.Slots[0].Items[1], a.Slots[0].Items[9] = 0, 0, 42
	a.Slots[1].IsFree, a.Slots[1].ItemsCount = 2, 12
	a.Slots[5].User, a.Slots[5].ItemsCount, a.Slots[5].Items[3] = 0x3333, 99, 0
	r, err := userAreaToPawnRewards(0x1111, a)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var stored game.PawnRewards
	if err := json.Unmarshal(b, &stored); err != nil {
		t.Fatal(err)
	}
	got, err := pawnRewardsToUserArea(&stored)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, got) {
		t.Fatal("raw counter/unknown/physical refs changed")
	}
	stored.UserArea.Slots[0].Items = append(stored.UserArea.Slots[0].Items, 1)
	if _, err := pawnRewardsToUserArea(&stored); err == nil {
		t.Fatal("oversized metadata accepted")
	}
	// Unmarshal into a fresh value, as GetPawnRewards does (no in-place merge).
	var legacy game.PawnRewards
	if err := json.Unmarshal([]byte(`{"PawnUserID":4369,"Revision":-1,"Rewards":[{"ItemsRefs":[0,7,7],"UserID":8738}]}`), &legacy); err != nil {
		t.Fatal(err)
	}
	got, err = pawnRewardsToUserArea(&legacy)
	if err != nil {
		t.Fatal(err)
	}
	if got.Slots[0].Items[0] != 0 || got.Slots[0].ItemsCount != 3 || got.Slots[1].IsFree != 1 || got.Revision != ^uint32(0) {
		t.Fatal("legacy JSON changed")
	}
}
