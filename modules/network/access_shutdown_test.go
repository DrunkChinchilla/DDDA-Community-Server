package network

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/game"
)

func closedDirectory(t *testing.T, first string, revoked bool) *access.Directory {
	t.Helper()
	d, err := access.NewDirectory([]access.Enrollment{{Participant: "lab-a", VPNIP: first, GalaxyUser: "1111", Revoked: revoked}, {Participant: "lab-b", VPNIP: "127.0.0.2", GalaxyUser: "2222"}})
	if err != nil {
		t.Fatal(err)
	}
	return d
}
func authClaimClient(t *testing.T, addr string, roots *x509.CertPool, claim string, want bool) *ClientConn {
	return authClaimClientFrom(t, addr, roots, claim, want, "")
}
func authClaimClientFrom(t *testing.T, addr string, roots *x509.CertPool, claim string, want bool, source string) *ClientConn {
	t.Helper()
	dialer := &net.Dialer{Timeout: time.Second}
	if source != "" {
		dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(source)}
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	c := NewClientConn(conn, 0, false)
	c.setTimeouts(ServerConfig{ReadTimeout: time.Second, WriteTimeout: time.Second})
	mustReceive(t, c, &FastDataRequest{})
	mustSend(t, c, &FastDataResponse{User: claim})
	mustReceive(t, c, &ConnectionSummaryNotification{})
	proof := []byte("synthetic-opaque-auth-proof")
	mustSend(t, c, &AuthenticationInformationRequestHeader{DataLength: uint32(len(proof))})
	mustReceive(t, c, &AuthenticationInformationResponseHeader{})
	mustSend(t, c, &AuthenticationInformationRequestData{DataChunkPacket{ChunkData: proof}})
	mustReceive(t, c, &AuthenticationInformationResponseData{})
	mustSend(t, c, &AuthenticationInformationRequestFooter{})
	footer := mustReceive(t, c, &AuthenticationInformationResponseFooter{}).(*AuthenticationInformationResponseFooter)
	if footer.Value != want {
		t.Fatal("wrong admission result")
	}
	return c
}

func TestClosedIdentityRejectsUnknownRevokedAndMismatch(t *testing.T) {
	for _, kind := range []string{"unknown", "revoked", "mismatch", "forwarded_claim"} {
		t.Run(kind, func(t *testing.T) {
			first, revoked, claim := "127.0.0.1", false, "1111"
			if kind == "unknown" {
				first = "127.0.0.3"
			}
			if kind == "revoked" {
				revoked = true
			}
			if kind == "mismatch" {
				claim = "2222"
			}
			if kind == "forwarded_claim" {
				claim = "1111\r\nX-Forwarded-For: 127.0.0.2"
			}
			d := closedDirectory(t, first, revoked)
			database := testDatabase(t)
			_, addr, roots := testServer(t, ServerConfig{Mode: access.Closed, Identity: d, AccessPolicy: access.ReadOnlyGroupPolicy{Directory: d}}, database)
			c := authClaimClient(t, addr, roots, claim, false)
			expectClosed(t, c)
			if r, err := database.GetPawnRewards(0x1111); err != nil || r != nil {
				t.Fatal("rejected auth accessed rewards", err)
			}
		})
	}
}

func TestClosedCrossTargetReadAndNoUnprovenWrites(t *testing.T) {
	d := closedDirectory(t, "127.0.0.1", false)
	_, addr, roots := testServer(t, ServerConfig{Mode: access.Closed, Identity: d, AccessPolicy: access.ReadOnlyGroupPolicy{Directory: d}}, testDatabase(t))
	c := authClaimClient(t, addr, roots, "1111", true)
	mustSend(t, c, &TusUserAreaReadRequestHeader{User: "2222"})
	h := mustReceive(t, c, &TusUserAreaReadResponseHeader{}).(*TusUserAreaReadResponseHeader)
	if h.DataLength != 2048 {
		t.Fatal("cross-target read broken")
	}
	mustSend(t, c, &TusUserAreaReadRequestFooter{})
	mustReceive(t, c, &TusUserAreaReadResponseFooter{})
	mustSend(t, c, &TusUserAreaWriteRequestHeader{User: "2222", DataLength: 2048})
	expectClosed(t, c)
	c = authClaimClient(t, addr, roots, "1111", true)
	mustSend(t, c, &TusCommonAreaSettingsRequest{})
	expectClosed(t, c)
	c = authClaimClient(t, addr, roots, "1111", true)
	mustSend(t, c, &TusUserAreaReadRequestHeader{User: "3333"})
	expectClosed(t, c)
}

func TestClosedLiveRevocationClosesAllParticipantConnections(t *testing.T) {
	d := closedDirectory(t, "127.0.0.1", false)
	_, addr, roots := testServer(t, ServerConfig{Mode: access.Closed, Identity: d, AccessPolicy: access.ReadOnlyGroupPolicy{Directory: d}}, testDatabase(t))
	a := authClaimClient(t, addr, roots, "1111", true)
	b := authClaimClient(t, addr, roots, "1111", true)
	c := authClaimClient(t, addr, roots, "2222", false)
	expectClosed(t, c)
	if err := d.Revoke("lab-a"); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, a)
	expectClosed(t, b)
}

func TestClosedNoForwardingOrUnprotectedBackend(t *testing.T) {
	if _, err := NewServer(ServerConfig{Mode: access.Closed}, testDatabase(t)); err == nil {
		t.Fatal("closed backend without provider/policy")
	}
	_, addr, _ := testServer(t, ServerConfig{HandshakeTimeout: time.Second}, testDatabase(t))
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	conn.Write([]byte("PROXY TCP4 127.0.0.2 127.0.0.1 1 2\r\n"))
	_, readErr := io.ReadAll(io.LimitReader(conn, 1024))
	var transportErr net.Error
	if errors.As(readErr, &transportErr) && transportErr.Timeout() {
		t.Fatal("plaintext forwarding connection was not closed")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{config: ServerConfig{BindAddress: "::1"}}
	if err := s.Serve(l); err == nil {
		t.Fatal("injected listener bypassed configured bind")
	}
}

func TestLocalCrossTargetSendRetainsLegacyBehavior(t *testing.T) {
	d := testDatabase(t)
	_, addr, roots := testServer(t, ServerConfig{}, d)
	c := testClient(t, addr, roots)
	area := NewUserArea()
	area.Revision = 1
	area.Slots[0].IsFree = 0
	area.Slots[0].User = 0x1111
	area.Slots[0].ItemsCount = 1
	area.Slots[0].Items[0] = 0
	raw, err := WriteUserArea(area)
	if err != nil {
		t.Fatal(err)
	}
	mustSend(t, c, &TusUserAreaWriteRequestHeader{User: "2222", DataLength: uint32(len(raw))})
	mustReceive(t, c, &TusUserAreaWriteResponseHeader{})
	sendChunk(t, c, 0, raw)
	mustSend(t, c, &TusUserAreaWriteRequestFooter{})
	mustReceive(t, c, &TusUserAreaWriteResponseFooter{})
	r, err := d.GetPawnRewards(0x2222)
	if err != nil || r == nil || r.UserArea.Slots[0].Items[0] != 0 || r.UserArea.Slots[0].User != 0x1111 {
		t.Fatal("local cross-target behavior changed", err)
	}
}

func TestShutdownInterruptsHandshakeAuthReadAndWrite(t *testing.T) {
	for _, stage := range []string{"tls", "auth", "read", "write"} {
		t.Run(stage, func(t *testing.T) {
			d := testDatabase(t)
			s, addr, roots := testServer(t, ServerConfig{}, d)
			var conn net.Conn
			if stage == "tls" {
				var err error
				conn, err = net.DialTimeout("tcp", addr, time.Second)
				if err != nil {
					t.Fatal(err)
				}
			} else if stage == "auth" {
				var err error
				conn, err = tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
				if err != nil {
					t.Fatal(err)
				}
			} else {
				c := testClient(t, addr, roots)
				conn = c.ReadWriteCloser.(net.Conn)
				if stage == "read" {
					mustSend(t, c, &TusUserAreaReadRequestHeader{User: "1111"})
					mustReceive(t, c, &TusUserAreaReadResponseHeader{})
				} else {
					beginWrite(t, c, 2048)
					sendChunk(t, c, 0, make([]byte, 1024))
				}
			}
			defer conn.Close()
			deadline := time.Now().Add(time.Second)
			for {
				s.mutex.Lock()
				active := len(s.connections) > 0
				s.mutex.Unlock()
				if active {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("connection not admitted")
				}
				time.Sleep(time.Millisecond)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := s.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal("Close not idempotent", err)
			}
			if r, err := d.GetPawnRewards(0x1111); err != nil || r != nil {
				t.Fatal("partial transfer committed", err)
			}
			if c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond); err == nil {
				c.Close()
				t.Fatal("admitted after shutdown")
			}
		})
	}
}

type heldCommitDB struct {
	game.Database
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (d *heldCommitDB) PutPawnRewards(r *game.PawnRewards) error {
	d.once.Do(func() { close(d.entered) })
	<-d.release
	return d.Database.PutPawnRewards(r)
}

func TestShutdownDeadlineDuringCommitDoesNotPretendToCancelBolt(t *testing.T) {
	underlying := testDatabase(t)
	d := &heldCommitDB{Database: underlying, entered: make(chan struct{}), release: make(chan struct{})}
	s, addr, roots := testServer(t, ServerConfig{}, d)
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(d.release) }) })
	c := testClient(t, addr, roots)
	raw, err := WriteUserArea(NewUserArea())
	if err != nil {
		t.Fatal(err)
	}
	beginWrite(t, c, len(raw))
	sendChunk(t, c, 0, raw)
	mustSend(t, c, &TusUserAreaWriteRequestFooter{})
	select {
	case <-d.entered:
	case <-time.After(time.Second):
		t.Fatal("commit not reached")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := s.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("blocked commit did not bound shutdown", err)
	}
	expectClosed(t, c)
	releaseOnce.Do(func() { close(d.release) })
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	if err := s.Shutdown(ctx2); err != nil {
		t.Fatal(err)
	}
	if r, err := underlying.GetPawnRewards(0x1111); err != nil || r == nil {
		t.Fatal("in-flight commit semantics obscured", err)
	}
	if s.Shutdown(nil) == nil {
		t.Fatal("nil shutdown context accepted")
	}
}

func TestSharedWirePackMatchesOriginalPackingPath(t *testing.T) {
	for _, count := range []uint32{0, 1, 11, 1000} {
		area := NewUserArea()
		area.Unknown = 9
		area.Revision = count
		area.Slots[0].IsFree = 0
		area.Slots[0].User = 7
		area.Slots[0].ItemsCount = count
		raw, err := serializeUserArea(area)
		if err != nil {
			t.Fatal(err)
		}
		legacy, err := compressUserArea(raw)
		if err != nil {
			t.Fatal(err)
		}
		legacy, err = encryptUserArea(legacy)
		if err != nil {
			t.Fatal(err)
		}
		legacy, err = padUserArea(legacy)
		if err != nil {
			t.Fatal(err)
		}
		current, err := WriteUserArea(area)
		if err != nil {
			t.Fatal(err)
		}
		if string(legacy) != string(current) {
			t.Fatal("wire bytes changed", strconv.FormatUint(uint64(count), 10))
		}
	}
}
