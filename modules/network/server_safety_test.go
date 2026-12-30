package network

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/atvaark/dragons-dogma-server/modules/game"
)

func testDatabase(t *testing.T) db.Database {
	t.Helper()
	d, err := db.NewDatabase(filepath.Join(t.TempDir(), "synthetic.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	return d
}

func testServer(t *testing.T, cfg ServerConfig, database game.Database) (*Server, string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg.CertFile = filepath.Join(dir, "test.crt")
	cfg.KeyFile = filepath.Join(dir, "test.key")
	if err := os.WriteFile(cfg.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(cfg, database)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.serve(tls.NewListener(l, s.config.tlsConfig)) }()
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
	pool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(parsed)
	return s, l.Addr().String(), pool
}

func testClient(t *testing.T, addr string, roots *x509.CertPool) *ClientConn {
	t.Helper()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	client := NewClientConn(c, 0, false)
	client.setTimeouts(ServerConfig{ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second})
	// This exercises the unchanged legacy handshake using only a synthetic token.
	mustReceive(t, client, &FastDataRequest{})
	mustSend(t, client, &FastDataResponse{User: "1111"})
	mustReceive(t, client, &ConnectionSummaryNotification{})
	token := []byte("synthetic-auth-secret")
	mustSend(t, client, &AuthenticationInformationRequestHeader{DataLength: uint32(len(token))})
	mustReceive(t, client, &AuthenticationInformationResponseHeader{})
	mustSend(t, client, &AuthenticationInformationRequestData{DataChunkPacket{ChunkData: token}})
	mustReceive(t, client, &AuthenticationInformationResponseData{})
	mustSend(t, client, &AuthenticationInformationRequestFooter{})
	mustReceive(t, client, &AuthenticationInformationResponseFooter{})
	return client
}

func mustSend(t *testing.T, c *ClientConn, p Packet) {
	t.Helper()
	if err := c.Send(p); err != nil {
		t.Fatal(err)
	}
}
func mustReceive(t *testing.T, c *ClientConn, want Packet) Packet {
	t.Helper()
	p, err := c.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if reflect.TypeOf(p) != reflect.TypeOf(want) {
		t.Fatalf("received %T, want %T", p, want)
	}
	return p
}
func beginWrite(t *testing.T, c *ClientConn, length int) {
	t.Helper()
	mustSend(t, c, &TusUserAreaWriteRequestHeader{User: "1111", DataLength: uint32(length)})
	mustReceive(t, c, &TusUserAreaWriteResponseHeader{})
}
func sendChunk(t *testing.T, c *ClientConn, offset int, b []byte) {
	t.Helper()
	mustSend(t, c, &TusUserAreaWriteRequestData{DataChunkPacket{ChunkOffset: uint32(offset), ChunkData: b}})
	mustReceive(t, c, &TusUserAreaWriteResponseData{})
}
func expectClosed(t *testing.T, c *ClientConn) {
	t.Helper()
	if p, err := c.Recv(); err == nil {
		t.Fatalf("expected close, got %T", p)
	}
}

func readArea(t *testing.T, c *ClientConn) *UserArea {
	t.Helper()
	mustSend(t, c, &TusUserAreaReadRequestHeader{User: "1111"})
	h := mustReceive(t, c, &TusUserAreaReadResponseHeader{}).(*TusUserAreaReadResponseHeader)
	if h.DataLength != 2048 {
		t.Fatalf("area length %d", h.DataLength)
	}
	mustSend(t, c, &TusUserAreaReadRequestData{DataChunkReferencePacket{ChunkLength: uint16(h.DataLength)}})
	b := mustReceive(t, c, &TusUserAreaReadResponseData{}).(*TusUserAreaReadResponseData).ChunkData
	mustSend(t, c, &TusUserAreaReadRequestFooter{})
	mustReceive(t, c, &TusUserAreaReadResponseFooter{})
	a, err := ReadUserArea(b)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestTLSRewardRoundtrip(t *testing.T) {
	d := testDatabase(t)
	_, addr, roots := testServer(t, ServerConfig{}, d)
	c := testClient(t, addr, roots)
	if a := readArea(t, c); !reflect.DeepEqual(a, NewUserArea()) {
		t.Fatal("missing owner was not empty")
	}
	if r, err := d.GetPawnRewards(0x1111); err != nil || r != nil {
		t.Fatal("read initialized database")
	}
	a := NewUserArea()
	a.Unknown = 123
	a.Revision = ^uint32(0)
	a.Slots[0].IsFree = 0
	a.Slots[0].User = 0x2222
	a.Slots[0].ItemsCount = 3
	a.Slots[0].Items[0] = 0
	a.Slots[0].Items[1] = 7
	a.Slots[0].Items[2] = 7
	a.Slots[1].IsFree = 2 // Preserve an uninterpreted flag, never normalize it.
	a.Slots[1].User = 0x3333
	a.Slots[1].ItemsCount = ^uint32(0)
	a.Slots[1].Items[0] = 0
	a.Slots[5].User = 0x4444 // Even unused-slot metadata must round-trip.
	a.Slots[5].ItemsCount = 42
	wire, err := WriteUserArea(a)
	if err != nil {
		t.Fatal(err)
	}
	beginWrite(t, c, len(wire))
	// Out-of-order chunks, duplicate chunks, and identical partial overlaps.
	sendChunk(t, c, 1024, wire[1024:])
	sendChunk(t, c, 1024, wire[1024:])
	sendChunk(t, c, 512, wire[512:1536])
	sendChunk(t, c, 0, wire[:1024])
	mustSend(t, c, &TusUserAreaWriteRequestFooter{})
	mustReceive(t, c, &TusUserAreaWriteResponseFooter{})
	if got := readArea(t, c); !reflect.DeepEqual(a, got) {
		t.Fatal("normal reward fields/order/ref zero changed")
	}
	mustSend(t, c, &DisconnectionRequest{})
	mustReceive(t, c, &DisconnectionResponse{})
}

func TestInvalidTransferDoesNotChangeDatabase(t *testing.T) {
	d := testDatabase(t)
	a := NewUserArea()
	a.Slots[0].IsFree = 0
	a.Slots[0].User = 0x2222
	a.Slots[0].ItemsCount = 1
	a.Slots[0].Items[0] = 5
	r, err := userAreaToPawnRewards(0x1111, a)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.PutPawnRewards(r); err != nil {
		t.Fatal(err)
	}
	before, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	_, addr, roots := testServer(t, ServerConfig{}, d)
	valid, err := WriteUserArea(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"zero", "oversize", "early footer", "partial", "corrupt", "conflict", "range", "two lengths", "truncated packet"} {
		t.Run(kind, func(t *testing.T) {
			c := testClient(t, addr, roots)
			switch kind {
			case "zero", "oversize":
				n := 0
				if kind == "oversize" {
					n = 2049
				}
				mustSend(t, c, &TusUserAreaWriteRequestHeader{User: "1111", DataLength: uint32(n)})
				expectClosed(t, c)
			default:
				beginWrite(t, c, len(valid))
				switch kind {
				case "partial":
					sendChunk(t, c, 0, valid[:1024])
					mustSend(t, c, &TusUserAreaWriteRequestFooter{})
					expectClosed(t, c)
				case "early footer":
					mustSend(t, c, &TusUserAreaWriteRequestFooter{})
					expectClosed(t, c)
				case "corrupt":
					b := append([]byte(nil), valid...)
					b[0] ^= 1
					sendChunk(t, c, 0, b)
					mustSend(t, c, &TusUserAreaWriteRequestFooter{})
					expectClosed(t, c)
				case "conflict":
					sendChunk(t, c, 0, valid[:1024])
					b := append([]byte(nil), valid[:1024]...)
					b[0] ^= 1
					mustSend(t, c, &TusUserAreaWriteRequestData{DataChunkPacket{ChunkData: b}})
					expectClosed(t, c)
				case "range":
					mustSend(t, c, &TusUserAreaWriteRequestData{DataChunkPacket{ChunkOffset: ^uint32(0), ChunkData: []byte{1}}})
					expectClosed(t, c)
				case "two lengths", "truncated packet":
					p := &TusUserAreaWriteRequestData{DataChunkPacket{ChunkData: []byte{1}}}
					payload, err := p.Payload()
					if err != nil {
						t.Fatal(err)
					}
					if kind == "two lengths" {
						payload[5] = 2
					}
					h := PacketHeader{Length: uint16(len(payload)), PacketType: GetPacketType(p)}
					if err := binary.Write(c, binary.BigEndian, h); err != nil {
						t.Fatal(err)
					}
					if kind == "truncated packet" {
						c.Close()
					} else {
						if _, err := c.Write(payload); err != nil {
							t.Fatal(err)
						}
						expectClosed(t, c)
					}
				}
			}
			c.Close()
			got, err := d.GetPawnRewards(0x1111)
			if err != nil {
				t.Fatal(err)
			}
			after, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("invalid request changed rewards")
			}
		})
	}
	// The same process continues serving valid clients after all malformed input.
	if got := readArea(t, testClient(t, addr, roots)); !reflect.DeepEqual(a, got) {
		t.Fatal("server did not survive")
	}
}

func waitConnections(t *testing.T, s *Server, want int) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		s.mutex.Lock()
		n := len(s.connections)
		s.mutex.Unlock()
		if n == want {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("connections=%d want %d", n, want)
		case <-tick.C:
		}
	}
}

func TestAdmissionAndHandshakeTimeout(t *testing.T) {
	d := testDatabase(t)
	s, addr, roots := testServer(t, ServerConfig{MaxConnections: 1, HandshakeTimeout: 500 * time.Millisecond}, d)
	first, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	waitConnections(t, s, 1)
	second, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	second.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := second.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection over limit admitted")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("over-limit connection was not closed promptly")
	}
	first.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := first.Read(make([]byte, 1)); err == nil {
		t.Fatal("stalled handshake survived")
	}
	waitConnections(t, s, 0)
	c := testClient(t, addr, roots)
	readArea(t, c)
	c.Close()
	waitConnections(t, s, 0)
}

func TestConnectionDeadlines(t *testing.T) {
	for _, kind := range []string{"read", "write", "idle", "transfer"} {
		t.Run(kind, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			c := NewClientConn(a, 1, true)
			cfg := ServerConfig{ReadTimeout: time.Second, WriteTimeout: time.Second}
			switch kind {
			case "read":
				cfg.ReadTimeout = 25 * time.Millisecond
			case "write":
				cfg.WriteTimeout = 25 * time.Millisecond
			case "idle":
				cfg.IdleTimeout = 25 * time.Millisecond
			case "transfer":
				c.startTransfer(25 * time.Millisecond)
			}
			c.setTimeouts(cfg)
			start := time.Now()
			var err error
			if kind == "write" {
				err = c.Send(&FastDataRequest{})
			} else {
				_, err = c.Recv()
			}
			if e, ok := err.(net.Error); !ok || !e.Timeout() {
				t.Fatalf("expected timeout, got %v", err)
			}
			if time.Since(start) > time.Second {
				t.Fatal("timeout not bounded")
			}
		})
	}
}

func TestPartialPacketReadTimeout(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := NewClientConn(a, 1, true)
	c.setTimeouts(ServerConfig{ReadTimeout: 40 * time.Millisecond})
	done := make(chan error, 1)
	go func() {
		err := binary.Write(b, binary.BigEndian, PacketHeader{Length: 10, PacketType: GetPacketType(&FastDataResponse{})})
		if err == nil {
			_, err = b.Write([]byte{1})
		}
		done <- err
	}()
	if _, err := c.Recv(); err == nil {
		t.Fatal("partial payload accepted")
	} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatalf("expected timeout, got %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTransferTimeoutDoesNotCommit(t *testing.T) {
	d := testDatabase(t)
	_, addr, roots := testServer(t, ServerConfig{UserAreaTimeout: 250 * time.Millisecond}, d)
	c := testClient(t, addr, roots)
	wire, err := WriteUserArea(NewUserArea())
	if err != nil {
		t.Fatal(err)
	}
	beginWrite(t, c, len(wire))
	sendChunk(t, c, 0, wire)
	// Waiting for an omitted footer expires the overall transfer, even though
	// the complete valid bytes have arrived and each I/O timeout is longer.
	expectClosed(t, c)
	if r, err := d.GetPawnRewards(0x1111); err != nil || r != nil {
		t.Fatal("timeout committed rewards")
	}
	readArea(t, testClient(t, addr, roots))
}

func TestLimitPreservesEstablishedConnection(t *testing.T) {
	d := testDatabase(t)
	s, addr, roots := testServer(t, ServerConfig{MaxConnections: 2}, d)
	c := testClient(t, addr, roots)
	held, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	waitConnections(t, s, 2)
	extra, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	extra.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil {
		t.Fatal("extra connection admitted")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("admission did not close extra connection")
	}
	readArea(t, c)
}

func TestServerLimitDefaults(t *testing.T) {
	cfg, err := (ServerConfig{}).withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxConnections != 64 || cfg.HandshakeTimeout != 30*time.Second || cfg.ReadTimeout != 2*time.Minute || cfg.WriteTimeout != 2*time.Minute || cfg.IdleTimeout != 10*time.Minute || cfg.UserAreaTimeout != 5*time.Minute {
		t.Fatal("unexpected defaults")
	}
	for _, bad := range []ServerConfig{{MaxConnections: -1}, {Port: -1}, {Port: 65536}, {HandshakeTimeout: -1}, {ReadTimeout: -1}, {WriteTimeout: -1}, {IdleTimeout: -1}, {UserAreaTimeout: -1}} {
		if _, err := bad.withDefaults(); err == nil {
			t.Fatal("invalid setting accepted")
		}
	}
}

type panicDatabase struct {
	game.Database
	once atomic.Bool
}

func (d *panicDatabase) GetPawnRewards(id uint64) (*game.PawnRewards, error) {
	if d.once.CompareAndSwap(false, true) {
		panic("synthetic-panic-secret")
	}
	return d.Database.GetPawnRewards(id)
}

func TestPanicContainedWithoutSecret(t *testing.T) {
	var output bytes.Buffer
	old := log.Writer()
	log.SetOutput(&output)
	previous := debug.Load()
	SetDebug(true)
	defer func() { SetDebug(previous); log.SetOutput(old) }()
	d := testDatabase(t)
	s, addr, roots := testServer(t, ServerConfig{}, &panicDatabase{Database: d})
	c := testClient(t, addr, roots)
	mustSend(t, c, &TusUserAreaReadRequestHeader{User: "1111"})
	expectClosed(t, c)
	c.Close()
	waitConnections(t, s, 0)
	readArea(t, testClient(t, addr, roots))
	// Stop all writers before inspecting a shared log buffer.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "synthetic-panic-secret") || strings.Contains(output.String(), "synthetic-auth-secret") {
		t.Fatal("secret in logs")
	}
	if !strings.Contains(output.String(), "panic contained") {
		t.Fatal("missing containment diagnostic")
	}
}

func TestConcurrentConnectionCreation(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 1000; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c := NewClientConn(nil, int64(id), true)
			if c.ID != int64(id) {
				t.Error("wrong connection ID")
			}
		}(i)
	}
	wg.Wait()
}

type logBuffer struct{ bytes.Buffer }

func (*logBuffer) Close() error { return nil }
func TestSafeDebugLogs(t *testing.T) {
	var output bytes.Buffer
	old := log.Writer()
	log.SetOutput(&output)
	previous := debug.Load()
	defer func() { SetDebug(previous); log.SetOutput(old) }()
	SetDebug(false)
	printf("[AREA READ] target=%016X", uint64(0x1111))
	if output.Len() != 0 {
		t.Fatal("debug disabled but output exists")
	}
	SetDebug(true)
	c := NewClientConn(&logBuffer{}, 1, false)
	c.User = "synthetic-user-secret\nINJECT"
	if err := c.Send(&AuthenticationInformationRequestData{DataChunkPacket{ChunkData: []byte("synthetic-auth-secret")}}); err != nil {
		t.Fatal(err)
	}
	printf("control=%s", "a\n\x1b\u2028b")
	s := output.String()
	if strings.Contains(s, "synthetic-user-secret") || strings.Contains(s, "synthetic-auth-secret") || strings.ContainsRune(s, '\x1b') || strings.ContainsRune(s, '\u2028') {
		t.Fatal("unsafe log")
	}
	if !strings.Contains(s, "a\\n\\x1b\\u2028b") {
		t.Fatalf("control characters not escaped: %q", s)
	}
}

// Diagnostic evidence for A03: this deliberately asserts the remaining defect.
func TestAuditStaleSnapshot(t *testing.T) {
	d := testDatabase(t)
	r, err := userAreaToPawnRewards(0x1111, NewUserArea())
	if err != nil {
		t.Fatal(err)
	}
	if err := d.PutPawnRewards(r); err != nil {
		t.Fatal(err)
	}
	a, err := d.GetPawnRewards(0x1111)
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.GetPawnRewards(0x1111)
	if err != nil {
		t.Fatal(err)
	}
	aa, err := pawnRewardsToUserArea(a)
	if err != nil {
		t.Fatal(err)
	}
	bb, err := pawnRewardsToUserArea(b)
	if err != nil {
		t.Fatal(err)
	}
	aa.Slots[0].IsFree, aa.Slots[0].User, aa.Slots[0].ItemsCount, aa.Slots[0].Items[0] = 0, 0x2222, 1, 10
	bb.Slots[1].IsFree, bb.Slots[1].User, bb.Slots[1].ItemsCount, bb.Slots[1].Items[0] = 0, 0x3333, 1, 20
	a, err = userAreaToPawnRewards(0x1111, aa)
	if err != nil {
		t.Fatal(err)
	}
	b, err = userAreaToPawnRewards(0x1111, bb)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.PutPawnRewards(a); err != nil {
		t.Fatal(err)
	}
	if err := d.PutPawnRewards(b); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetPawnRewards(0x1111)
	if err != nil {
		t.Fatal(err)
	}
	if got.Rewards[0] != nil || got.Rewards[1] == nil {
		t.Fatal("A03 diagnostic changed; review storage semantics")
	}
	t.Log("A03 remains: first reward lost after two successful stale snapshot writes")
}

var _ io.ReadWriteCloser = (*logBuffer)(nil)
