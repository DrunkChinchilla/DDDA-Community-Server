package connector

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/internal/testsupport"
	"github.com/atvaark/dragons-dogma-server/modules/tunnel"
)

type redirects struct {
	mu                sync.Mutex
	applied, restored int
	err               error
}

func (r *redirects) Apply(context.Context, string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.applied++
	return r.err
}
func (r *redirects) Restore(context.Context, string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.restored++
	return nil
}
func TestConnectorAuthenticationBeforeRedirectionAndPortConflict(t *testing.T) {
	cfg, key := testsupport.Echo(t)
	r := &redirects{}
	if e, err := Start(context.Background(), cfg, []byte(strings.Repeat("x", 87)), "127.0.0.1:0", "lease", r, nil); err == nil {
		e.Stop(context.Background())
		t.Fatal("bad key started tunnel")
	}
	if r.applied != 0 {
		t.Fatal("redirected before authentication")
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	if _, e = Start(context.Background(), cfg, []byte(key), listener.Addr().String(), "lease", r, nil); e != ErrPort {
		t.Fatal("port conflict not detected")
	}
	if r.applied != 0 {
		t.Fatal("port conflict modified hosts")
	}
}
func TestConnectorSequentialConcurrentAndCleanup(t *testing.T) {
	cfg, key := testsupport.Echo(t)
	r := &redirects{}
	e, err := Start(context.Background(), cfg, []byte(key), "127.0.0.1:0", "lease", r, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Stop(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 2; j++ {
				raw, err := net.Dial("tcp4", e.Addr().String())
				if err != nil {
					t.Error(err)
					return
				}
				c := raw.(*net.TCPConn)
				c.SetDeadline(time.Now().Add(5 * time.Second))
				c.Write([]byte("opaque-native-bytes"))
				c.CloseWrite()
				reply, err := io.ReadAll(c)
				c.Close()
				if err != nil || string(reply) != "reply:opaque-native-bytes" {
					t.Error("relay/half-close failed")
				}
			}
		}()
	}
	wg.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err = e.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if r.applied != 1 || r.restored != 1 || len(e.copyKey()) != 0 {
		t.Fatal("cleanup/key memory not cleared")
	}
}
func TestConnectorInterruptedConnectionAndBoundedStop(t *testing.T) {
	cfg, key := testsupport.Echo(t)
	r := &redirects{}
	e, err := Start(context.Background(), cfg, []byte(key), "127.0.0.1:0", "lease", r, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp4", e.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err = e.Stop(ctx); err != nil {
		t.Fatal("active streams not drained", err)
	}
	if r.restored != 1 {
		t.Fatal("redirection not restored")
	}
}

func TestConnectorFailedStreamLeavesOtherStreamsAndRetryAvailable(t *testing.T) {
	cfg, key := testsupport.Echo(t)
	upstream := cfg.Address
	proxy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	accepted := make(chan int, 4)
	var workers sync.WaitGroup
	workers.Go(func() {
		for i := 1; ; i++ {
			local, err := proxy.Accept()
			if err != nil {
				return
			}
			accepted <- i
			// First connection is the startup probe. Keep the second game
			// connection open while the next game's connection fails.
			if i == 3 {
				local.Close()
				continue
			}
			workers.Go(func() {
				defer local.Close()
				remote, err := (&net.Dialer{}).DialContext(ctx, "tcp", upstream)
				if err != nil {
					return
				}
				defer remote.Close()
				_ = tunnel.Relay(ctx, local, remote, 5*time.Second)
			})
		}
	})
	t.Cleanup(func() {
		cancel()
		proxy.Close()
		workers.Wait()
	})
	cfg.Address = proxy.Addr().String()
	redirect := &redirects{}
	engine, err := Start(context.Background(), cfg, []byte(key), "127.0.0.1:0", "lease", redirect, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { engine.Stop(context.Background()) })
	waitProxy := func(want int) {
		t.Helper()
		select {
		case got := <-accepted:
			if got != want {
				t.Fatalf("proxy accepted connection %d instead of %d", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("proxy did not receive connection %d", want)
		}
	}
	dial := func() *net.TCPConn {
		conn, err := net.DialTimeout("tcp4", engine.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn.(*net.TCPConn)
	}
	waitProxy(1)
	healthy := dial()
	waitProxy(2)
	failed := dial()
	if reply, err := io.ReadAll(failed); err != nil || len(reply) != 0 {
		t.Fatalf("failed stream did not close: %v", err)
	}

	for _, conn := range []*net.TCPConn{healthy, dial()} {
		if _, err := conn.Write([]byte("still-connected")); err != nil {
			t.Fatal(err)
		}
		if err := conn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		reply, err := io.ReadAll(conn)
		if err != nil || string(reply) != "reply:still-connected" {
			t.Fatalf("connection did not survive or recover: %q, %v", reply, err)
		}
	}
}
