package network

import "errors"

// Duplicate/out-of-order chunks and identical overlaps are allowed. A byte
// already received may not be changed before the footer commits the snapshot.
type userAreaTransfer struct {
	data     []byte
	received []bool
	count    int
}

func newUserAreaTransfer(length uint32) (*userAreaTransfer, error) {
	if length == 0 || length > maxDataLength {
		return nil, errors.New("invalid user area transfer size")
	}
	return &userAreaTransfer{data: make([]byte, int(length)), received: make([]bool, int(length))}, nil
}

func (t *userAreaTransfer) add(offset uint32, data []byte) error {
	if offset > uint32(len(t.data)) || len(data) == 0 || len(data) > maxChunkLength || len(data) > len(t.data)-int(offset) {
		return errors.New("invalid user area chunk range")
	}
	start := int(offset)
	for i, b := range data {
		if t.received[start+i] && t.data[start+i] != b {
			return errors.New("conflicting user area chunk")
		}
	}
	for i, b := range data {
		if !t.received[start+i] {
			t.received[start+i] = true
			t.count++
		}
		t.data[start+i] = b
	}
	return nil
}

func (t *userAreaTransfer) complete() bool { return t.count == len(t.data) }
