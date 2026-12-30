package network

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"testing"

	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/atvaark/dragons-dogma-server/modules/game"
)

func TestRewardStoragePhysicalCodecMatchesNetwork(t *testing.T) {
	a := NewUserArea()
	a.Unknown = 0xdeadbeef
	a.Revision = 0xffffffff
	for i := range a.Slots {
		s := &a.Slots[i]
		s.IsFree = byte(i % 3)
		s.User = uint64(i) + 17
		s.ItemsCount = 0xffffffff
		for j := range s.Items {
			s.Items[j] = UserAreaItem(i*10 + j - 500)
		}
		s.Items[0] = 0
	}
	lossless, err := userAreaToPawnRewards(0x1111, a)
	if err != nil {
		t.Fatal(err)
	}
	legacy := &game.PawnRewards{PawnUserID: 0x1111, Revision: -2, Rewards: []*game.PawnReward{nil, {UserID: 7, ItemsRefs: []game.ItemRef{0, -1, 5}}}}
	for _, r := range []*game.PawnRewards{nil, legacy, lossless} {
		expected := NewUserArea()
		if r != nil {
			expected, err = pawnRewardsToUserArea(r)
			if err != nil {
				t.Fatal(err)
			}
		}
		var wire bytes.Buffer
		if err := binary.Write(&wire, binary.BigEndian, expected); err != nil {
			t.Fatal(err)
		}
		physical, err := game.PawnRewardsPhysical(r)
		if err != nil {
			t.Fatal(err)
		}
		if len(physical) != 5308 || !bytes.Equal(physical, wire.Bytes()) {
			t.Fatal("database physical codec diverges from original adapter")
		}
	}
}

func TestRewardStorageModesCommitOrCloseWithoutSuccessFooter(t *testing.T) {
	for _, mode := range []db.RewardStorageMode{db.RewardModeNormal, db.RewardModeGuarded} {
		t.Run(string(mode), func(t *testing.T) {
			d, err := db.NewDatabaseWithOptions(filepath.Join(t.TempDir(), "synthetic.db"), db.RewardStorageOptions{Mode: mode})
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			_, addr, roots := testServer(t, ServerConfig{}, d)
			client := testClient(t, addr, roots)
			a := readArea(t, client)
			a.Unknown = 7
			a.Revision = 1
			a.Slots[0].IsFree = 0
			a.Slots[0].User = 0x2222
			a.Slots[0].ItemsCount = 1
			a.Slots[0].Items[0] = 0
			raw, err := WriteUserArea(a)
			if err != nil {
				t.Fatal(err)
			}
			beginWrite(t, client, len(raw))
			sendChunk(t, client, 0, raw)
			mustSend(t, client, &TusUserAreaWriteRequestFooter{})
			if mode == db.RewardModeGuarded {
				expectClosed(t, client)
			} else {
				mustReceive(t, client, &TusUserAreaWriteResponseFooter{})
				got := readArea(t, client)
				if *got != *a {
					t.Fatal("normal mode altered area/wire")
				}
			}
			s, err := d.GetRewardSnapshot(0x1111)
			if err != nil {
				t.Fatal(err)
			}
			h, err := d.RewardHistory(db.RewardHistoryQuery{})
			if err != nil || len(h) != 1 {
				t.Fatal(h, err)
			}
			if mode == db.RewardModeGuarded {
				if s.Exists || s.Generation != 0 || h[0].Result.Accepted || h[0].Result.Reason != "unknown_origin_guarded" || h[0].Candidate == nil {
					t.Fatal("rejected wire write changed head")
				}
			} else {
				if !s.Exists || s.Generation != 1 || !h[0].Result.Accepted || h[0].Result.Origin != db.OriginUnknown {
					t.Fatal("normal behavior changed")
				}
			}
			// Even a successful prior read must never be attached as write provenance.
		})
	}
}
