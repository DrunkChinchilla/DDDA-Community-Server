package network

import (
	"sync"

	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/atvaark/dragons-dogma-server/modules/game"
)

// Unknown searches can enumerate arbitrarily many targets. Eviction requires
// another complete read before a changed write can be admitted.
type readHistory struct {
	mu      sync.Mutex
	entries map[uint64]uint64
	order   [256]uint64
	next    int
}

func (s *Server) actorReads(actor uint64) *readHistory {
	if h, ok := s.observations.Load(actor); ok {
		return h.(*readHistory)
	}
	h, _ := s.observations.LoadOrStore(actor, new(readHistory))
	return h.(*readHistory)
}
func (h *readHistory) record(target, generation uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.entries == nil {
		h.entries = make(map[uint64]uint64)
	}
	if _, ok := h.entries[target]; !ok {
		delete(h.entries, h.order[h.next])
		h.order[h.next] = target
		h.next = (h.next + 1) % len(h.order)
	}
	h.entries[target] = generation
}
func (h *readHistory) lookup(target uint64) (uint64, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.entries[target]
	return n, ok
}

// The sender's view has its own slot numbering. Never return another sender,
// the actual revision, or the recipient's header before enrollment.
func senderView(full *UserArea, actor uint64) (*UserArea, int) {
	view := NewUserArea()
	for i, slot := range full.Slots {
		if slot.IsFree == 0 && slot.User == actor {
			view.Slots[0] = slot
			view.Revision = 1
			return view, i
		}
	}
	return view, -1
}

// Translate exactly one virtual sender slot to the physical slot. The existing
// Bolt write path rechecks the observed generation, actor, delta, ledger and
// wire capacity against its transactional head before acknowledging anything.
func queueCandidate(store db.CommunityStore, actor, target uint64, in *UserArea, generation uint64, seen bool) (*game.PawnRewards, string, error) {
	slot := in.Slots[0]
	allowed := NewUserArea()
	allowed.Revision = 1
	allowed.Slots[0] = slot
	if *in != *allowed || slot.IsFree != 0 || slot.User != actor || slot.ItemsCount == 0 || slot.ItemsCount > ItemsMax {
		return nil, "invalid_sender_view", db.ErrRewardConflict
	}
	snap, err := store.GetRewardSnapshot(target)
	if err != nil {
		return nil, "storage_read_failed", err
	}
	full, err := pawnRewardsToUserArea(snap.Rewards)
	if err != nil {
		return nil, "storage_shape_invalid", err
	}
	if full == nil {
		full = NewUserArea()
	}
	view, index := senderView(full, actor)
	if *view != *in && (!seen || generation != snap.Generation) {
		return nil, "missing_or_stale_read", db.ErrRewardConflict
	}
	if index < 0 {
		index = int(full.Revision % SlotsMax)
		if full.Slots[index].IsFree != 1 {
			return nil, "allocation_conflict", db.ErrRewardConflict
		}
		full.Revision++
	}
	full.Slots[index] = slot
	r, err := userAreaToPawnRewards(target, full)
	if err != nil {
		return nil, "write_conversion_failed", err
	}
	return r, "", nil
}
