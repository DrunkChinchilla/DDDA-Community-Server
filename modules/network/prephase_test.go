package network

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
)

type parityTap struct {
	net.Conn
	raw bytes.Buffer
}

func (p *parityTap) Read(dst []byte) (int, error) {
	n, e := p.Conn.Read(dst)
	p.raw.Write(dst[:n])
	return n, e
}
func (p *parityTap) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	return p.Conn.Write(b)
}

func TestPrePhaseOneTranscript(t *testing.T) {
	t.Run("community", func(t *testing.T) { checkTranscript(t, communityFixture(t), true) })
	t.Run("automatic_4C", func(t *testing.T) { checkTranscript(t, newGatewayFixture(t, true), false) })
}
func checkTranscript(t *testing.T, g gatewayFixture, appendSecond bool) {
	engine := g.connector(t, g.auth.TokenA)
	c := authClaimClient(t, engine.Addr().String(), g.native.Roots, "0200000000000001", true)
	tap := &parityTap{Conn: c.ReadWriteCloser.(net.Conn)}
	c.ReadWriteCloser = tap
	exchange := func(p Packet) Packet {
		t.Helper()
		if e := c.Send(p); e != nil {
			t.Fatal(e)
		}
		r, e := c.Recv()
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	const self = "0200000000000001"
	const other = "0200000000000002"
	read := func(user string) *UserArea {
		h := exchange(&TusUserAreaReadRequestHeader{User: user}).(*TusUserAreaReadResponseHeader)
		if h.DataLength != 2048 {
			t.Fatal(h.DataLength)
		}
		var data []byte
		for _, offset := range []uint32{0, 1024} {
			r := exchange(&TusUserAreaReadRequestData{DataChunkReferencePacket{ChunkOffset: offset, ChunkLength: 1024}}).(*TusUserAreaReadResponseData)
			data = append(data, r.ChunkData...)
		}
		exchange(&TusUserAreaReadRequestFooter{})
		a, e := ReadUserArea(data)
		if e != nil {
			t.Fatal(e)
		}
		t.Logf("read revision %d wire SHA256 %x", a.Revision, sha256.Sum256(data))
		return a
	}
	write := func(user string, a *UserArea) {
		data, e := WriteUserArea(a)
		if e != nil {
			t.Fatal(e)
		}
		h := exchange(&TusUserAreaWriteRequestHeader{User: user, DataLength: uint32(len(data))}).(*TusUserAreaWriteResponseHeader)
		if h.ChunkLength != 1024 {
			t.Fatal(h.ChunkLength)
		}
		for _, offset := range []uint32{0, 1024} {
			exchange(&TusUserAreaWriteRequestData{DataChunkPacket{ChunkOffset: offset, ChunkData: data[offset : offset+1024]}})
		}
		if _, ok := exchange(&TusUserAreaWriteRequestFooter{}).(*TusUserAreaWriteResponseFooter); !ok {
			t.Fatal("missing footer")
		}
	}
	a := read(other)
	if *a != *NewUserArea() {
		t.Fatal("wrong empty area")
	}
	write(self, NewUserArea())
	a.Revision = 1
	a.Slots[0].IsFree = 0
	a.Slots[0].ItemsCount = 1
	a.Slots[0].User = 0x0200000000000001
	a.Slots[0].Items[0] = 0
	write(other, a)
	if *read(other) != *a {
		t.Fatal("reference changed")
	}
	if appendSecond {
		a.Revision = 1
		a.Slots[0].ItemsCount = 2
		a.Slots[0].Items[1] = 2
		write(other, a)
		if *read(other) != *a {
			t.Fatal("append changed")
		}
	}
	// Compare all application frame bytes relative to the first sequence number.
	var normalized bytes.Buffer
	var base uint16
	frames := 0
	for tap.raw.Len() > 0 {
		var h PacketHeader
		if e := binary.Read(&tap.raw, binary.BigEndian, &h); e != nil {
			t.Fatal(e)
		}
		if frames == 0 {
			base = h.SequenceID
		}
		h.SequenceID -= base
		if h.SequenceID != uint16(frames) {
			t.Fatalf("frame %d sequence %d", frames, h.SequenceID)
		}
		if e := binary.Write(&normalized, binary.BigEndian, h); e != nil {
			t.Fatal(e)
		}
		normalized.Write(tap.raw.Next(int(h.Length)))
		frames++
		if frames == 8 && fmt.Sprintf("%x", sha256.Sum256(normalized.Bytes())) != "ab660fbbafe294d675bef7dcac0f689de526156653c70e4b6b2114e5ad9c6a35" {
			t.Fatal("mismatch at own no-op")
		}
		if frames == 16 && fmt.Sprintf("%x", sha256.Sum256(normalized.Bytes())) != "75f3ecaf7160b7f2819a0d508e302dc3b3d07e3f4cf2ffa7504bfd62e6aec3be" {
			t.Fatal("mismatch at first send/read-back")
		}
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(normalized.Bytes()))
	t.Logf("frames %d bytes %d SHA256 %s", frames, normalized.Len(), digest)
	// Captured from the pre-Phase 1 local handler using an isolated Bolt database.
	if frames < 16 || appendSecond && digest != "eebddc5d9e08314e9d675f5493c20f3088b2f74b3b306d0b0d1ff9bf85b64d5a" {
		t.Fatal("pre-Phase 1 response mismatch")
	}
}
