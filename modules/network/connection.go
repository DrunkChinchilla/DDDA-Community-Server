package network

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand"
	"net"
	"sync"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/access"
)

var localSequenceIDRand = rand.New(rand.NewSource(time.Now().UTC().UnixNano()))
var localSequenceIDMutex sync.Mutex

func newLocalSequenceID() uint16 {
	localSequenceIDMutex.Lock()
	defer localSequenceIDMutex.Unlock()
	return uint16(localSequenceIDRand.Uint32())
}

type ClientConn struct {
	io.ReadWriteCloser
	ID               int64
	User             string
	LocalSequenceID  uint16
	RemoteSequenceID uint16
	ToRemoteClient   bool
	readTimeout      time.Duration
	writeTimeout     time.Duration
	idleTimeout      time.Duration
	lastActivity     time.Time
	transferDeadline time.Time
	diag             *diagnosticConnection
	participant      access.Participant
	operationContext context.Context
}

func NewClientConn(rw io.ReadWriteCloser, ID int64, toRemoteClient bool) *ClientConn {
	return &ClientConn{
		ReadWriteCloser: rw,
		ID:              ID,
		LocalSequenceID: newLocalSequenceID(),
		ToRemoteClient:  toRemoteClient,
		lastActivity:    time.Now(),
	}
}

func (conn *ClientConn) String() string {
	// User is untrusted until a future authentication stage; never log it.
	return fmt.Sprintf("[%d]", conn.ID)
}

func (conn *ClientConn) setTimeouts(cfg ServerConfig) {
	conn.readTimeout, conn.writeTimeout, conn.idleTimeout = cfg.ReadTimeout, cfg.WriteTimeout, cfg.IdleTimeout
}

func earlierDeadline(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func (conn *ClientConn) ioDeadline(timeout time.Duration) time.Time {
	d := conn.transferDeadline
	if timeout > 0 {
		d = earlierDeadline(d, time.Now().Add(timeout))
	}
	if conn.idleTimeout > 0 {
		d = earlierDeadline(d, conn.lastActivity.Add(conn.idleTimeout))
	}
	return d
}

func (conn *ClientConn) startTransfer(timeout time.Duration) {
	if timeout > 0 {
		conn.transferDeadline = time.Now().Add(timeout)
	}
}

func (conn *ClientConn) finishTransfer() { conn.transferDeadline = time.Time{} }

func (conn *ClientConn) Send(packet Packet) error {
	if transport, ok := conn.ReadWriteCloser.(net.Conn); ok {
		if err := transport.SetWriteDeadline(conn.ioDeadline(conn.writeTimeout)); err != nil {
			return err
		}
	}
	payload, err := packet.Payload()
	if err != nil {
		return err
	}

	packetLength := len(payload)
	if packetLength > maxPacketLength {
		return NewPayloadError(packetLength, maxPacketLength)
	}

	var header PacketHeader
	header.Length = uint16(packetLength)
	header.PacketType = GetPacketType(packet)

	if conn.ToRemoteClient && header.PacketType.TypeID == responseID || !conn.ToRemoteClient && header.PacketType.TypeID != responseID {
		conn.LocalSequenceID++
		header.SequenceID = conn.LocalSequenceID
	} else {
		header.SequenceID = conn.RemoteSequenceID
	}

	packet.SetHeader(header)
	conn.diag.packet("packet_send_begin", header, "")

	printf("%v sending %v\n", conn, &header)

	err = binary.Write(conn, binary.BigEndian, header)
	if err != nil {
		conn.diag.packet("packet_send_failed", header, diagnosticReason(err))
		return err
	}

	if len(payload) > 0 {
		if err = binary.Write(conn, binary.BigEndian, payload); err != nil {
			conn.diag.packet("packet_send_failed", header, diagnosticReason(err))
			return err
		}
	}
	conn.lastActivity = time.Now()
	conn.diag.packet("packet_sent", header, "")
	return nil
}

func (conn *ClientConn) Recv() (Packet, error) {
	if transport, ok := conn.ReadWriteCloser.(net.Conn); ok {
		if err := transport.SetReadDeadline(conn.ioDeadline(conn.readTimeout)); err != nil {
			return nil, err
		}
	}
	var header PacketHeader
	err := binary.Read(conn, binary.BigEndian, &header)
	if err != nil {
		conn.diag.event("packet_receive_failed", diagnosticReason(err))
		return nil, err
	}
	conn.diag.packet("packet_header_received", header, "")

	printf("%v receiving %v\n", conn, &header)

	packet, err := NewPacketFromHeader(header)
	if err != nil {
		conn.diag.packet("packet_receive_failed", header, "packet_type_unknown")
		return nil, err
	}

	var payloadBuffer bytes.Buffer
	payloadLength := int64(header.Length)
	n, err := io.CopyN(&payloadBuffer, conn, payloadLength)
	if err != nil {
		conn.diag.packet("packet_receive_failed", header, diagnosticReason(err))
		return nil, err
	}

	if n != payloadLength {
		return nil, NewPayloadError(int(n), int(payloadLength))
	}

	err = packet.SetPayload(payloadBuffer.Bytes())
	if err != nil {
		conn.diag.packet("packet_receive_failed", header, "payload_invalid")
		return nil, err
	}

	conn.RemoteSequenceID = header.SequenceID
	conn.lastActivity = time.Now()
	conn.diag.packet("packet_received", header, "")

	return packet, nil
}
