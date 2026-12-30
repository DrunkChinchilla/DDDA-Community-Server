package testsupport

import (
	"context"
	"crypto/tls"
	"github.com/atvaark/dragons-dogma-server/modules/tunnel"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// Echo is an authenticated transport fixture, not a game server or receipt test.
func Echo(t *testing.T) (tunnel.ClientConfig, string) {
	t.Helper()
	f := Keys(t)
	cert := Cert(t, "gateway.test")
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	conns := map[net.Conn]bool{}
	var mu sync.Mutex
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			raw, e := l.Accept()
			if e != nil {
				return
			}
			mu.Lock()
			conns[raw] = true
			wg.Add(1)
			mu.Unlock()
			go func() {
				defer wg.Done()
				defer func() { raw.Close(); mu.Lock(); delete(conns, raw); mu.Unlock() }()
				c := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{tunnel.ALPN}, Certificates: []tls.Certificate{cert.TLS}})
				c.SetDeadline(time.Now().Add(5 * time.Second))
				if c.Handshake() != nil {
					return
				}
				mode, key, e := tunnel.ReadAuth(c)
				defer clear(key)
				if e != nil {
					return
				}
				s, e := f.Manager.Authenticate(ctx, key)
				if e != nil {
					return
				}
				defer s.Release()
				if _, e = c.Write([]byte{1}); e != nil {
					return
				}
				if mode == tunnel.Probe {
					return
				}
				body, e := io.ReadAll(io.LimitReader(c, 65537))
				if e != nil || len(body) > 65536 {
					return
				}
				c.Write(append([]byte("reply:"), body...))
				c.CloseWrite()
			}()
		}
	}()
	t.Cleanup(func() {
		cancel()
		l.Close()
		mu.Lock()
		for c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return tunnel.ClientConfig{Address: l.Addr().String(), ServerName: "gateway.test", TrustRoot: cert.RootPath}, f.TokenA
}
