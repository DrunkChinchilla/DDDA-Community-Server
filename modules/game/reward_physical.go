package game

import "encoding/binary"

// RewardPhysicalSize is the physical UserArea layout, before compression/encryption.
const RewardPhysicalSize = 8 + PawnRewardsMax*(1+4*PawnRewardItemRefsMax+4+8)

// PawnRewardsPhysical preserves metadata verbatim. Without metadata it reproduces
// the existing legacy wire projection; unknown original fields are not recovered.
// nil denotes the same empty area returned by the network for an absent record.
func PawnRewardsPhysical(r *PawnRewards) ([]byte, error) {
	raw := make([]byte, RewardPhysicalSize)
	if r != nil {
		if err := r.ValidateStorageBounds(); err != nil {
			return nil, err
		}
		binary.BigEndian.PutUint32(raw[4:8], uint32(r.Revision))
		if r.UserArea != nil {
			binary.BigEndian.PutUint32(raw[:4], r.UserArea.Unknown)
		}
	}
	for i := 0; i < PawnRewardsMax; i++ {
		p := raw[8+i*53 : 8+(i+1)*53]
		p[0] = 1
		for j := 0; j < PawnRewardItemRefsMax; j++ {
			binary.BigEndian.PutUint32(p[1+j*4:], ^uint32(0))
		}
		if r == nil {
			continue
		}
		if r.UserArea != nil {
			s := r.UserArea.Slots[i]
			p[0] = s.IsFree
			for j, ref := range s.Items {
				binary.BigEndian.PutUint32(p[1+j*4:], uint32(ref))
			}
			binary.BigEndian.PutUint32(p[41:45], s.ItemsCount)
			binary.BigEndian.PutUint64(p[45:53], s.User)
		} else if i < len(r.Rewards) && r.Rewards[i] != nil {
			s := r.Rewards[i]
			p[0] = 0
			for j, ref := range s.ItemsRefs {
				binary.BigEndian.PutUint32(p[1+j*4:], uint32(ref))
			}
			binary.BigEndian.PutUint32(p[41:45], uint32(len(s.ItemsRefs)))
			binary.BigEndian.PutUint64(p[45:53], s.UserID)
		}
	}
	return raw, nil
}
