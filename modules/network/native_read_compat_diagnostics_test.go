//go:build diagnostics

package network

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/atvaark/dragons-dogma-server/modules/game"
)

type syntheticDenyPolicy struct{}

func (syntheticDenyPolicy) Authorize(context.Context, access.Participant, access.Operation, uint64) error {
	return errors.New("synthetic-policy-secret")
}
func TestNativeReadAuthorizationDiagnostics(t *testing.T) {
	for _, kind := range []string{"unknown_target", "empty_then_write", "identity_mismatch", "target_revoked", "revoked_credentials", "policy_refused"} {
		t.Run(kind, func(t *testing.T) {
			r, path, _ := newTrace(t, false)
			g := newGatewayFixtureOptions(t, false, func(cfg *ServerConfig, d db.RewardDatabase) game.Database {
				cfg.Diagnostics = r
				cfg.EmptyUnknownUserAreas = kind == "empty_then_write" || kind == "target_revoked" || kind == "revoked_credentials"
				if kind == "policy_refused" {
					cfg.AccessPolicy = syntheticDenyPolicy{}
				}
				return d
			})
			engine := g.connector(t, g.auth.TokenA)
			claim, admitted := "0200000000000001", true
			if kind == "identity_mismatch" {
				claim, admitted = "0200000000000002", false
			}
			c := authClaimClient(t, engine.Addr().String(), g.native.Roots, claim, admitted)
			switch kind {
			case "identity_mismatch":
			case "empty_then_write":
				readTarget(t, c, unknownPawn)
				mustSend(t, c, &TusUserAreaWriteRequestHeader{User: "0200000000000002", DataLength: 2048})
			case "revoked_credentials":
				mustSend(t, c, &TusUserAreaReadRequestHeader{User: "0200000000000099"})
				mustReceive(t, c, &TusUserAreaReadResponseHeader{})
				if _, _, e := access.EditKeys(g.auth.KeyPath, "", "", strings.Split(g.auth.TokenA, ".")[1], time.Time{}); e != nil {
					t.Fatal(e)
				}
			case "target_revoked":
				revokeGatewayTarget(t, g)
				mustSend(t, c, &TusUserAreaReadRequestHeader{User: "0200000000000002"})
			case "policy_refused":
				mustSend(t, c, &TusUserAreaReadRequestHeader{User: "0200000000000002"})
			default:
				mustSend(t, c, &TusUserAreaReadRequestHeader{User: "0200000000000099"})
			}
			expectClosed(t, c)
			if e := engine.Stop(context.Background()); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if e := g.s.Shutdown(ctx); e != nil {
				t.Fatal(e)
			}
			if e := r.Close(); e != nil {
				t.Fatal(e)
			}
			want := kind
			if kind == "empty_then_write" {
				want = "unauthorized_operation"
			}
			found, empty, complete := false, false, false
			for _, event := range traceEvents(t, path) {
				if event.Kind == "unknown_target_empty_response" {
					empty = event.Reason == "storage_not_accessed" && event.TargetState == access.TargetUnknown && event.Target != ""
				}
				if event.Kind == "area_read_complete" {
					complete = true
				}
				if event.Reason == want {
					found = true
					if kind == "unknown_target" && (event.TargetState != access.TargetUnknown || event.Target == "" || event.Operation != "read") {
						t.Fatal("missing denial context")
					}
				}
			}
			if !found || (kind == "empty_then_write" && (!empty || !complete)) {
				t.Fatal("missing precise diagnostics")
			}
			raw, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			for _, secret := range []string{g.auth.TokenA, g.auth.TokenB, "0200000000000001", "0200000000000002", "0200000000000099", "synthetic-policy-secret", "synthetic-opaque-auth-proof"} {
				if strings.Contains(string(raw), secret) {
					t.Fatal("secret or raw identity in trace")
				}
			}
		})
	}
}
