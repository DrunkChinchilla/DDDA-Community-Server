package network

import (
	"encoding/binary"
	"testing"
)

// syntheticUserAreaWire exercises both supported compression layouts using
// invented participant and reference values.
func syntheticUserAreaWire(t *testing.T, aligned bool) ([]byte, *UserArea) {
	t.Helper()
	area := NewUserArea()
	area.Revision = 7
	area.Slots[5].IsFree = 0
	area.Slots[5].User = 0x0200000000000001
	area.Slots[5].ItemsCount = 1
	area.Slots[5].Items[0] = 23
	raw, err := serializeUserArea(area)
	if err != nil {
		t.Fatal(err)
	}
	compressed, err := compressUserArea(raw)
	if err != nil {
		t.Fatal(err)
	}
	if aligned {
		length := binary.LittleEndian.Uint32(compressed[4:8])
		padding := requiredPadding(len(compressed), 8)
		if padding == 0 {
			t.Fatal("synthetic aligned profile has no padding")
		}
		compressed = append(compressed, make([]byte, padding)...)
		fixCompressedHash(compressed)
		binary.LittleEndian.PutUint32(compressed[4:8], length)
	}
	wire, err := encryptUserArea(compressed)
	if err != nil {
		t.Fatal(err)
	}
	wire, err = padUserArea(wire)
	if err != nil {
		t.Fatal(err)
	}
	return wire, area
}

func TestRoundtrip(t *testing.T) {
	input, expected := syntheticUserAreaWire(t, false)
	decoded, err := ReadUserArea(input)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := WriteUserArea(decoded)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := ReadUserArea(encoded)
	if err != nil {
		t.Fatal(err)
	}
	compareArea(t, actual, expected)
}

func TestWriteUserArea(t *testing.T) {
	var area1 UserArea
	area1.Unknown = 1
	area1.Revision = 2
	slot1 := &area1.Slots[1]
	slot1.IsFree = 0
	for i := 0; i < len(slot1.Items); i++ {
		slot1.Items[i] = NoUserAreaItem
	}
	slot1.Items[0] = 10
	slot1.ItemsCount = 1
	slot1.User = 123456789123456789

	data, err := WriteUserArea(&area1)
	if err != nil {
		t.Errorf("failed to write user area: %v", err)
		return
	}

	readArea, err := ReadUserArea(data)
	if err != nil {
		t.Errorf("failed to read user area: %v", err)
		return
	}

	compareArea(t, readArea, &area1)
}

func TestReadUserArea(t *testing.T) {
	wire, expected := syntheticUserAreaWire(t, true)
	actual, err := ReadUserArea(wire)
	if err != nil {
		t.Fatal(err)
	}
	compareArea(t, actual, expected)
}

func compareArea(t *testing.T, actual, expected *UserArea) {
	if actual.Unknown != expected.Unknown {
		t.Errorf("got IsFree %v expected %v", actual.Unknown, expected.Unknown)
	}

	if actual.Revision != expected.Revision {
		t.Errorf("got Revision %v expected %v", actual.Revision, expected.Revision)
	}

	for i := 0; i < len(actual.Slots); i++ {
		compareSlot(t, &actual.Slots[i], &expected.Slots[i], i)
	}
}

func compareSlot(t *testing.T, slot, testSlot *UserAreaSlot, i int) {
	if slot.IsFree != testSlot.IsFree {
		t.Errorf("got Slot[%d].IsFree %v expected %v", i, slot.IsFree, testSlot.IsFree)
	}

	if slot.ItemsCount != testSlot.ItemsCount {
		t.Errorf("got Slot[%d].ItemsCount %v expected %v", i, slot.ItemsCount, testSlot.ItemsCount)
	}

	if slot.User != testSlot.User {
		t.Errorf("got Slot[%d].User %v expected %v", i, slot.User, testSlot.User)
	}

	for j := 0; j < len(slot.Items); j++ {
		if slot.Items[j] != testSlot.Items[j] {
			t.Errorf("got Slot[%d].Items[%d] %v expected %v", i, j, slot.Items[j], testSlot.Items[j])
		}
	}
}
