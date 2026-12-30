//go:build diagnostics

package network

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/internal/localfault"
)

func TestLocalFaultProxyRejectsPublicEndpoints(t *testing.T) {
	for _, endpoint := range []string{"0.0.0.0:12501", "localhost:12501", "192.0.2.1:12501"} {
		if _, err := localfault.New(localfault.Config{Listen: endpoint, Backend: "127.0.0.1:12511"}); err == nil {
			t.Fatal("nonliteral loopback accepted")
		}
	}
}
func TestLocalFaultProxyStopsExactlyBeforeCommitThenAllowsRetry(t *testing.T) {
	db := testDatabase(t)
	counted := &diagnosticCountingDB{Database: db}
	s, backend, roots := testServer(t, ServerConfig{}, counted)
	var faults atomic.Int64
	target := uint64(0x1111)
	p, err := localfault.New(localfault.Config{Listen: "127.0.0.1:0", Backend: backend, Certificate: s.config.tlsConfig.Certificates[0], Roots: roots, BackendServerName: "127.0.0.1", AbortWriteFooterOnce: true, TargetFilter: &target, OnFault: func() { faults.Add(1) }})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- p.ListenAndServe() }()
	t.Cleanup(func() {
		p.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	deadline := time.After(3 * time.Second)
	for p.Addr() == nil {
		select {
		case <-deadline:
			t.Fatal("proxy did not start")
		case <-time.After(time.Millisecond):
		}
	}
	c := testClient(t, p.Addr().String(), roots)
	a := readArea(t, c)
	a.Slots[0].IsFree = 0
	a.Slots[0].User = 0x2222
	a.Slots[0].ItemsCount = 1
	a.Slots[0].Items[0] = 0
	wire, err := WriteUserArea(a)
	if err != nil {
		t.Fatal(err)
	}
	beginWrite(t, c, len(wire))
	sendChunk(t, c, 0, wire)
	mustSend(t, c, &TusUserAreaWriteRequestFooter{})
	expectClosed(t, c)
	c.Close()
	waitConnections(t, s, 0)
	if counted.writes.Load() != 0 || faults.Load() != 1 {
		t.Fatal("fault was not before Put")
	}
	if r, err := db.GetPawnRewards(0x1111); err != nil || r != nil {
		t.Fatal("fault changed storage")
	}
	c = testClient(t, p.Addr().String(), roots)
	traceWrite(t, c, a)
	c.Close()
	waitConnections(t, s, 0)
	if counted.writes.Load() != 1 || faults.Load() != 1 {
		t.Fatal("one-shot fault did not permit retry")
	}
	stored, err := db.GetPawnRewards(0x1111)
	if err != nil || stored == nil || stored.Rewards[0].ItemsRefs[0] != 0 {
		t.Fatal("retry reward not stored")
	}
}

func TestLocalFaultProxyHeldAutomaticRetriesNeverCommit(t *testing.T) {
	db := testDatabase(t)
	counted := &diagnosticCountingDB{Database: db}
	s, backend, roots := testServer(t, ServerConfig{}, counted)
	var faults atomic.Int64
	p, err := localfault.New(localfault.Config{Listen: "127.0.0.1:0", Backend: backend, Certificate: s.config.tlsConfig.Certificates[0], Roots: roots, BackendServerName: "127.0.0.1", AbortWriteFooterOnce: true, HoldAfterFault: true, OnFault: func() { faults.Add(1) }})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- p.ListenAndServe() }()
	t.Cleanup(func() {
		p.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	deadline := time.After(3 * time.Second)
	for p.Addr() == nil {
		select {
		case <-deadline:
			t.Fatal("proxy did not start")
		case <-time.After(time.Millisecond):
		}
	}
	wire, err := WriteUserArea(NewUserArea())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		c := testClient(t, p.Addr().String(), roots)
		beginWrite(t, c, len(wire))
		sendChunk(t, c, 0, wire)
		mustSend(t, c, &TusUserAreaWriteRequestFooter{})
		expectClosed(t, c)
		c.Close()
		waitConnections(t, s, 0)
	}
	if counted.writes.Load() != 0 || faults.Load() != 1 {
		t.Fatal("automatic retry escaped held fault gate")
	}
	p.Close()
	c := testClient(t, backend, roots)
	traceWrite(t, c, NewUserArea())
	c.Close()
	waitConnections(t, s, 0)
	if counted.writes.Load() != 1 {
		t.Fatal("backend policy changed after transport fault")
	}
}
