package network

import (
	"crypto/sha1"
	"encoding/binary"
	"reflect"
	"strconv"
	"testing"
)

func fixCompressedHash(b []byte) {
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(b)-32))
	h := sha1.Sum(b[32:])
	swapUint32Endianess(h[:])
	copy(b[12:32], h[:])
}

func TestBoundedUserAreaDecoder(t *testing.T) {
	raw, err := serializeUserArea(NewUserArea())
	if err != nil {
		t.Fatal(err)
	}
	compressed, err := compressUserArea(raw)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{}
	for name, mutate := range map[string]func([]byte){
		"type":              func(b []byte) { binary.LittleEndian.PutUint32(b[:4], 0x11090800) },
		"compressed length": func(b []byte) { binary.LittleEndian.PutUint32(b[4:8], 1) },
		"zero output":       func(b []byte) { binary.LittleEndian.PutUint32(b[8:12], 0) },
		"huge output":       func(b []byte) { binary.LittleEndian.PutUint32(b[8:12], ^uint32(0)) },
		"short output":      func(b []byte) { binary.LittleEndian.PutUint32(b[8:12], userAreaLen-1) },
		"long output":       func(b []byte) { binary.LittleEndian.PutUint32(b[8:12], userAreaLen+1) },
		"sha1":              func(b []byte) { b[12] ^= 1 },
		"zlib":              func(b []byte) { b[32] ^= 0xFF; fixCompressedHash(b) },
		"zlib checksum":     func(b []byte) { b[len(b)-1] ^= 1; fixCompressedHash(b) },
	} {
		b := append([]byte(nil), compressed...)
		mutate(b)
		cases[name] = b
	}
	truncated := append([]byte(nil), compressed[:len(compressed)-1]...)
	fixCompressedHash(truncated)
	cases["truncated zlib"] = truncated
	for _, n := range []int{userAreaLen - 1, userAreaLen + 1, 100000} {
		b, err := compressUserArea(make([]byte, n))
		if err != nil {
			t.Fatal(err)
		}
		binary.LittleEndian.PutUint32(b[8:12], userAreaLen)
		cases["actual expansion "+strconv.Itoa(n)] = b
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := decompressUserArea(b); err == nil {
				t.Fatal("invalid envelope accepted")
			}
			wire, err := encryptUserArea(b)
			if err != nil {
				t.Fatal(err)
			}
			wire, err = padUserArea(wire)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ReadUserArea(wire); err == nil {
				t.Fatal("invalid wire accepted")
			}
		})
	}
	for n := 0; n < 32; n++ {
		if _, err := decompressUserArea(make([]byte, n)); err == nil {
			t.Fatalf("header %d accepted", n)
		}
	}
}

func TestUserAreaOuterEnvelope(t *testing.T) {
	valid, err := WriteUserArea(NewUserArea())
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 7, 8, 15, 31, 2049} {
		if _, err := ReadUserArea(make([]byte, n)); err == nil {
			t.Fatalf("length %d accepted", n)
		}
	}
	for _, field := range []int{0, 4} {
		b := append([]byte(nil), valid...)
		binary.LittleEndian.PutUint32(b[field:field+4], ^uint32(0))
		if _, err := ReadUserArea(b); err == nil {
			t.Fatal("invalid outer header accepted")
		}
	}
	n := int(binary.LittleEndian.Uint32(valid[4:8]))
	n += requiredPadding(n, 8)
	if _, err := ReadUserArea(valid[:8+n-1]); err == nil {
		t.Fatal("partial encrypted block accepted")
	}
	if _, err := WriteUserArea(nil); err == nil {
		t.Fatal("nil write accepted")
	}
	if _, err := serializeUserArea(nil); err == nil {
		t.Fatal("nil serialization accepted")
	}
	for _, n := range []int{userAreaLen - 1, userAreaLen + 1} {
		if _, err := parseUserArea(make([]byte, n)); err == nil {
			t.Fatal("wrong raw length accepted")
		}
	}
}

func TestUserAreaWireFixtureCompatibility(t *testing.T) {
	b, _ := syntheticUserAreaWire(t, true)
	inner, err := decryptUserArea(b)
	if err != nil {
		t.Fatal(err)
	}
	length := binary.LittleEndian.Uint32(inner[4:8])
	if len(inner)-32-int(length) == 0 || inner[len(inner)-1] != 0 {
		t.Fatal("expected a zero-padded compressed payload")
	}
	bad := append([]byte(nil), inner...)
	bad[len(bad)-1] = 1
	fixCompressedHash(bad)
	binary.LittleEndian.PutUint32(bad[4:8], length)
	if _, err := decompressUserArea(bad); err == nil {
		t.Fatal("nonzero alignment padding accepted")
	}
	a, err := ReadUserArea(b)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := WriteUserArea(a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadUserArea(wire)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, got) || len(wire) != 2048 {
		t.Fatal("fixture changed")
	}
	empty := NewUserArea()
	empty.Revision = ^uint32(0)
	empty.Unknown = 123
	empty.Slots[0].IsFree = 0
	empty.Slots[0].ItemsCount = ^uint32(0)
	empty.Slots[0].Items[0] = 0
	wire, err = WriteUserArea(empty)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ReadUserArea(wire)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(empty, got) {
		t.Fatal("wire fields normalized")
	}
}

func FuzzReadUserArea(f *testing.F) {
	b, err := WriteUserArea(NewUserArea())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Add([]byte{})
	f.Add([]byte{1, 2, 3})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ReadUserArea(b) })
}

func FuzzDecompressUserArea(f *testing.F) {
	raw, err := serializeUserArea(NewUserArea())
	if err != nil {
		f.Fatal(err)
	}
	b, err := compressUserArea(raw)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Add([]byte{})
	f.Add(make([]byte, 32))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = decompressUserArea(b) })
}
