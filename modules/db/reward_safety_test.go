package db

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/atvaark/dragons-dogma-server/modules/game"
	"github.com/boltdb/bolt"
)

func TestRewardStorageValidation(t *testing.T) {
	database, err := NewDatabase(filepath.Join(t.TempDir(), "synthetic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	d := database.(*boltDB)
	if r, err := d.GetPawnRewards(0x1111); err != nil || r != nil {
		t.Fatal("missing reward handling changed")
	}
	valid := &game.PawnRewards{PawnUserID: 0x1111, Rewards: make([]*game.PawnReward, 100)}
	if err := d.PutPawnRewards(valid); err != nil {
		t.Fatal(err)
	}
	before, err := d.GetPawnRewards(0x1111)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*game.PawnRewards{nil, {PawnUserID: 0x1111, Rewards: make([]*game.PawnReward, 101)},
		{PawnUserID: 0x1111, Rewards: []*game.PawnReward{{ItemsRefs: make([]game.ItemRef, 11)}}}} {
		if err := d.PutPawnRewards(bad); err == nil {
			t.Fatal("invalid rewards accepted")
		}
	}
	after, err := d.GetPawnRewards(0x1111)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(before)
	b, _ := json.Marshal(after)
	if !bytes.Equal(a, b) {
		t.Fatal("invalid put changed data")
	}
	wrongOwner, _ := json.Marshal(&game.PawnRewards{PawnUserID: 0x3333})
	tooLong, _ := json.Marshal(&game.PawnRewards{PawnUserID: 0x2222, Rewards: make([]*game.PawnReward, 101)})
	for _, raw := range [][]byte{[]byte("null"), []byte("{"), wrongOwner, tooLong} {
		if err := d.innerDB.Update(func(tx *bolt.Tx) error { return tx.Bucket(pawnRewardBucketName).Put(userIDToKey(0x2222), raw) }); err != nil {
			t.Fatal(err)
		}
		if _, err := d.GetPawnRewards(0x2222); err == nil {
			t.Fatal("invalid storage read accepted")
		}
		if err := d.innerDB.View(func(tx *bolt.Tx) error {
			if !bytes.Equal(raw, tx.Bucket(pawnRewardBucketName).Get(userIDToKey(0x2222))) {
				t.Error("read modified corrupt record")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}
