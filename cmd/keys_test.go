package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/atvaark/dragons-dogma-server/internal/testsupport"
	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/urfave/cli"
)

func keyCLI(args ...string) (string, error) {
	app := cli.NewApp()
	app.Commands = []cli.Command{KeysCommand, ParticipantsCommand, TrialCommand}
	var out bytes.Buffer
	app.Writer = &out
	e := app.Run(append([]string{"test"}, args...))
	return out.String(), e
}
func TestAccessKeyCLIMetadataNoSecretsAndRotation(t *testing.T) {
	f := testsupport.Keys(t)
	out, e := keyCLI("keys", "list", "--file", f.KeyPath)
	if e != nil || strings.Contains(out, f.TokenA) || strings.Contains(out, "verifier") || strings.Contains(out, strings.Split(f.TokenA, ".")[2]) {
		t.Fatal("key leaked through listing")
	}
	id := strings.Split(f.TokenA, ".")[1]
	rotated, e := keyCLI("keys", "rotate", "--file", f.KeyPath, "--participants", f.RegistryPath, "--id", id)
	if e != nil || !strings.HasPrefix(rotated, "DDDA1.") || strings.TrimSpace(rotated) == f.TokenA {
		t.Fatal("rotation failed")
	}
	out, e = keyCLI("keys", "list", "--file", f.KeyPath)
	if e != nil || strings.Contains(out, strings.TrimSpace(rotated)) {
		t.Fatal("rotated plaintext listed")
	}
	rid := strings.Split(strings.TrimSpace(rotated), ".")[1]
	out, e = keyCLI("keys", "revoke", "--file", f.KeyPath, "--id", rid)
	if e != nil || strings.Contains(out, strings.TrimSpace(rotated)) {
		t.Fatal("revocation failed/leaked")
	}
}
func TestGatewayEnrollmentCLIWithoutVPN(t *testing.T) {
	path := t.TempDir() + "/participants.json"
	for i, name := range []string{"A", "B"} {
		decimal, wire := "1", "0200000000000001"
		if i == 1 {
			decimal, wire = "2", "0200000000000002"
		}
		if _, e := keyCLI("participants", "add", "--transport", "access-key-gateway", "--file", path, "--participant", name, "--gogUserId", decimal, "--expectedWireId", wire); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := loadClosedParticipants(path); e == nil {
		t.Fatal("gateway registry admitted into raw direct mode")
	}
	for _, action := range []struct {
		command string
		blocked bool
	}{{"revoke", true}, {"unblock", false}} {
		if _, err := keyCLI("participants", action.command, "--file", path, "--participant", "A"); err != nil {
			t.Fatal(err)
		}
		registry, err := access.ReadRegistry(path)
		if err != nil || registry.Participants[0].Revoked != action.blocked || registry.Participants[1].Revoked {
			t.Fatalf("%s changed the wrong status: %v", action.command, err)
		}
	}
	plan := t.TempDir() + "/plan.json"
	if _, e := keyCLI("trial", "plan", "--participants", path, "--sender", "A", "--recipient", "B", "--run", "key-gateway", "--phase", "send", "--approval", "automatic", "--output", plan); e != nil {
		t.Fatal(e)
	}
}
