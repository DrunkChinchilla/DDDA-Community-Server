package tunnel_test

import (
	"context"
	"errors"
	"github.com/atvaark/dragons-dogma-server/internal/testsupport"
	"github.com/atvaark/dragons-dogma-server/modules/tunnel"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestTunnelValidatedTLSWrongIdentityAndTrust(t *testing.T) {
	cfg, key := testsupport.Echo(t)
	c, e := cfg.Dial(context.Background(), []byte(key), tunnel.Probe)
	if e != nil {
		t.Fatal(e)
	}
	c.Close()
	wrong := cfg
	wrong.ServerName = "wrong.test"
	if _, e = wrong.Dial(context.Background(), []byte(key), tunnel.Probe); !errors.Is(e, tunnel.ErrTLS) {
		t.Fatal("wrong gateway identity accepted")
	}
	wrong = cfg
	wrong.TrustRoot = testsupport.Cert(t, "other.test").RootPath
	if _, e = wrong.Dial(context.Background(), []byte(key), tunnel.Probe); !errors.Is(e, tunnel.ErrTLS) {
		t.Fatal("wrong root accepted")
	}
	if _, e = cfg.Dial(context.Background(), []byte(strings.Repeat("x", 87)), tunnel.Probe); !errors.Is(e, tunnel.ErrAuth) {
		t.Fatal("invalid Access Key admitted")
	}
}
func TestTunnelNativeBytesBidirectionalHalfClose(t *testing.T) {
	cfg, key := testsupport.Echo(t)
	c, e := cfg.Dial(context.Background(), []byte(key), tunnel.Stream)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	payload := []byte{0, 1, 2, 255, 42}
	c.Write(payload)
	c.CloseWrite()
	reply, e := io.ReadAll(c)
	if e != nil || string(reply) != "reply:"+string(payload) {
		t.Fatal("opaque bytes/half close changed", e)
	}
}
func TestTunnelRejectsMalformedAndBoundsAuthentication(t *testing.T) {
	for _, raw := range [][]byte{[]byte("GET / HTTP/"), []byte("DDDA-GW1\x01\xff\xff"), []byte("DDDA-GW1\x09\x00\x57")} {
		a, b := net.Pipe()
		done := make(chan error, 1)
		go func() { defer a.Close(); _, key, e := tunnel.ReadAuth(a); clear(key); done <- e }()
		b.Write(raw)
		b.Close()
		if <-done == nil {
			t.Fatal("malformed auth accepted")
		}
	}
	a, b := net.Pipe()
	defer b.Close()
	a.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
	start := time.Now()
	if _, _, e := tunnel.ReadAuth(a); e == nil {
		t.Fatal("auth timeout ignored")
	}
	a.Close()
	if time.Since(start) > time.Second {
		t.Fatal("unbounded auth wait")
	}
}
