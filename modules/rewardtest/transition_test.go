package rewardtest

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/game"
)

func testPlan() Plan {
	return Plan{Schema: 1, RunID: "synthetic", WindowID: "send-1", Phase: "send", Sender: "1", Recipient: "2", Opens: time.Now().UTC().Add(-time.Second), Expires: time.Now().UTC().Add(time.Minute), ReviewSeconds: 2, MaxWrites: 4}
}
func copyRewards(r *game.PawnRewards) *game.PawnRewards {
	b, _ := json.Marshal(r)
	var c game.PawnRewards
	json.Unmarshal(b, &c)
	return &c
}
func firstReference(target, sender uint64) *game.PawnRewards {
	r := Empty(target)
	r.Revision = 1
	s := &r.UserArea.Slots[0]
	s.IsFree = 0
	s.User = sender
	s.ItemsCount = 1
	for j := range s.Items {
		s.Items[j] = 0
	}
	r.Rewards[0] = &game.PawnReward{UserID: sender, ItemsRefs: []game.ItemRef{0}}
	return r
}

func TestTrialRefZeroNewAllocationAndUnusedPositions(t *testing.T) {
	p := testPlan()
	r := firstReference(2, 1)
	kind, err := Transition(p, 2, nil, r)
	if err != nil || kind != "single_test_reference_added" || ActiveCount(r) != 1 {
		t.Fatal(kind, err)
	}
	r.UserArea.Slots[0].Items[9] = 77
	if _, err := Transition(p, 2, nil, r); err != nil {
		t.Fatal("unused tail mistaken for nine more rewards", err)
	}
	r.UserArea.Slots[0].ItemsCount = 2
	r.Rewards[0].ItemsRefs = append(r.Rewards[0].ItemsRefs, 0)
	if _, err := Transition(p, 2, nil, r); err == nil {
		t.Fatal("queued/multiple rewards admitted")
	}
}

func TestTrialRejectsUnrelatedSlotsAllocationAndCyclicCleanup(t *testing.T) {
	p := testPlan()
	base := Empty(2)
	r := firstReference(2, 1)
	r.UserArea.Slots[1].Items[0] = 15
	if _, err := Transition(p, 2, base, r); err == nil {
		t.Fatal("unrelated free-slot bytes changed")
	}
	r = firstReference(2, 3)
	if _, err := Transition(p, 2, base, r); err == nil {
		t.Fatal("foreign sender")
	}
	r = firstReference(2, 1)
	r.Revision = 2
	if _, err := Transition(p, 2, base, r); err == nil {
		t.Fatal("wrong new-sender Revision")
	}
	base = firstReference(2, 3)
	r = firstReference(2, 1)
	if _, err := Transition(p, 2, base, r); err == nil {
		t.Fatal("slot replacement/cleanup admitted")
	}
}

func TestTrialConsumeIsRemovalObservationNotDelivery(t *testing.T) {
	p := testPlan()
	p.Phase = "consume"
	before := firstReference(2, 1)
	after := copyRewards(before)
	after.UserArea.Slots[0].IsFree = 1
	after.Rewards[0] = nil
	if kind, err := Transition(p, 2, before, after); err != nil || kind != "test_reference_removed_not_delivery_proof" {
		t.Fatal(kind, err)
	}
	after = copyRewards(before)
	after.UserArea.Slots[0].ItemsCount = 0
	after.Rewards[0].ItemsRefs = []game.ItemRef{}
	if _, err := Transition(p, 2, before, after); err != nil {
		t.Fatal("empty retained sender slot rejected", err)
	}
	after = copyRewards(before)
	after.UserArea.Slots[0].Items[0] = 7
	after.Rewards[0].ItemsRefs[0] = 7
	if _, err := Transition(p, 2, before, after); err == nil {
		t.Fatal("consume introduced reference")
	}
}

func TestTrialNoopAndPlanIsolation(t *testing.T) {
	p := testPlan()
	if kind, err := Transition(p, 1, nil, Empty(1)); err != nil || kind != "own_area_noop_not_intent" {
		t.Fatal(kind, err)
	}
	if _, err := Transition(p, 2, nil, Empty(2)); err == nil {
		t.Fatal("foreign no-op accepted")
	}
	for _, bad := range []Plan{{}, func() Plan { q := p; q.ReviewSeconds = 61; return q }(), func() Plan { q := p; q.Expires = q.Opens.Add(6 * time.Minute); return q }(), func() Plan { q := p; q.MaxWrites = 100; return q }()} {
		if bad.Validate() == nil {
			t.Fatal("unbounded plan accepted")
		}
	}
}
