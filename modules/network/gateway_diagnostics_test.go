//go:build diagnostics

package network

import (
	"context"
	"github.com/atvaark/dragons-dogma-server/modules/tunnel"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGatewayCredentialsNeverEnterNativeDiagnostics(t *testing.T) {
	g := newGatewayFixture(t, false)
	path := filepath.Join(t.TempDir(), "trace.jsonl")
	r, e := NewDiagnosticRecorder(DiagnosticConfig{File: path})
	if e != nil {
		t.Fatal(e)
	}
	g.s.config.Diagnostics = r
	if _, e = g.client.Dial(context.Background(), []byte(strings.Repeat("x", 87)), tunnel.Stream); e == nil {
		t.Fatal("bad credential accepted")
	}
	engine := g.connector(t, g.auth.TokenA)
	c := authClaimClient(t, engine.Addr().String(), g.native.Roots, "0200000000000001", true)
	c.Close()
	engine.Stop(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if e = g.s.Shutdown(ctx); e != nil {
		t.Fatal(e)
	}
	if e = r.Close(); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	for _, token := range []string{g.auth.TokenA, g.auth.TokenB, strings.Split(g.auth.TokenA, ".")[2]} {
		if strings.Contains(string(raw), token) {
			t.Fatal("credential leaked into diagnostics")
		}
	}
	if !strings.Contains(string(raw), "credential_bound_game_identity") {
		t.Fatal("missing authenticated transport diagnostic")
	}
}
