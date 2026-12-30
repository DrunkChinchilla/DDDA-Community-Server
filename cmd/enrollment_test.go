package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"github.com/urfave/cli"
)

func runEnrollmentCLI(args ...string) (string, error) {
	app := cli.NewApp()
	app.Commands = []cli.Command{ParticipantsCommand, TrialCommand}
	var out bytes.Buffer
	app.Writer = &out
	err := app.Run(append([]string{"synthetic-test"}, args...))
	return out.String(), err
}
func registryFixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "participants.json")
	for _, peer := range []struct{ name, ip, decimal, wire string }{{"A", "127.0.0.1", "1", "0200000000000001"}, {"B", "127.0.0.2", "2", "0200000000000002"}} {
		if _, err := runEnrollmentCLI("participants", "add", "--file", path, "--participant", peer.name, "--vpnIP", peer.ip, "--gogUserId", peer.decimal, "--expectedWireId", peer.wire); err != nil {
			t.Fatal(err)
		}
	}
	return path
}
func TestParticipantCLIAddListRevokeAndDraftRegistry(t *testing.T) {
	path := registryFixture(t)
	out, err := runEnrollmentCLI("participants", "list", "--file", path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg participantConfig
	if json.Unmarshal([]byte(out), &cfg) != nil || len(cfg.Participants) != 2 || cfg.Participants[0].GOGUserID != "1" || cfg.Participants[0].GalaxyUser != "0200000000000001" {
		t.Fatal(out)
	}
	if _, err = runEnrollmentCLI("participants", "revoke", "--file", path, "--participant", "A"); err != nil {
		t.Fatal(err)
	}
	cfg, err = readParticipantConfig(path, false)
	if err != nil || !cfg.Participants[0].Revoked {
		t.Fatal(cfg, err)
	}
	d, err := loadClosedParticipants(path)
	if err != nil || d.ProfileBound(0x0200000000000001) {
		t.Fatal("revocation not loaded", err)
	}
	out, err = runEnrollmentCLI("participants", "id", "--gogUserId", "48357699088709787")
	var id access.ProfileID
	if err != nil || json.Unmarshal([]byte(out), &id) != nil || id.ExpectedWireHex != "02ABCD123456789B" {
		t.Fatal(out, err)
	}
	draft := filepath.Join(t.TempDir(), "draft.json")
	if _, err = runEnrollmentCLI("participants", "add", "--file", draft, "--participant", "A", "--vpnIP", "127.0.0.1", "--gogUserId", "1", "--expectedWireId", "0200000000000001"); err != nil {
		t.Fatal(err)
	}
	if _, err = loadClosedParticipants(draft); err == nil {
		t.Fatal("incomplete registry started server")
	}
}
func TestParticipantCLIRejectsWrongSourceDuplicatesAndLostUpdates(t *testing.T) {
	path := registryFixture(t)
	before, _ := os.ReadFile(path)
	for _, extra := range [][]string{{"--participant", "A", "--vpnIP", "127.0.0.3"}, {"--participant", "C", "--vpnIP", "127.0.0.1"}, {"--participant", "C", "--vpnIP", "127.0.0.3", "--idSource", "currentUser"}} {
		args := append([]string{"participants", "add", "--file", path, "--gogUserId", "3", "--expectedWireId", "0200000000000003"}, extra...)
		if _, err := runEnrollmentCLI(args...); err == nil {
			t.Fatal("invalid add accepted")
		}
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("refused operation changed registry")
	}
	if err := os.WriteFile(path+".edit-lock", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runEnrollmentCLI("participants", "revoke", "--file", path, "--participant", "A"); err == nil {
		t.Fatal("concurrent editor not refused")
	}
	for _, raw := range []string{`{"participants":[]}`, `{"schema":1,"participants":[]}`, `{"schema":1,"transport":"operator-verified-direct-vpn","private_key":"synthetic","participants":[]}`, `{"schema":1,"transport":"operator-verified-direct-vpn","participants":[{"participant":"A","vpn_ip":"127.0.0.1","galaxy_user":"0200000000000001","gog_user_id":1,"id_source":"profileUser"}]}`} {
		bad := filepath.Join(t.TempDir(), "bad.json")
		os.WriteFile(bad, []byte(raw), 0600)
		if _, err := readParticipantConfig(bad, false); err == nil {
			t.Fatal("missing schema/transport or secret field accepted")
		}
	}
}
func TestAutomaticTrialPlanAndStartupOptIn(t *testing.T) {
	registry := registryFixture(t)
	path := filepath.Join(t.TempDir(), "send.json")
	args := []string{"trial", "plan", "--participants", registry, "--sender", "A", "--recipient", "B", "--run", "synthetic", "--phase", "send", "--approval", "automatic", "--output", path}
	if _, err := runEnrollmentCLI(args...); err != nil {
		t.Fatal(err)
	}
	var p rewardtest.Plan
	if rewardtest.ReadJSON(path, &p) != nil || p.ApprovalMode() != rewardtest.Automatic || p.ReviewSeconds != 0 || !p.Active(time.Now()) || p.Expires.Sub(p.Opens) != 5*time.Minute {
		t.Fatal(p)
	}
	var cfg webConfig
	base := []string{"--databaseFile", filepath.Join(t.TempDir(), "new.db"), "--serverMode", "experimental", "--closedTransportVerified", "--closedParticipants", registry, "--experimentalPlan", path, "--ackDisposableTrial", "--ackUnprovenOrigin", "--diagnosticsFile", filepath.Join(t.TempDir(), "trace.jsonl")}
	// Only the diagnostics build exposes diagnosticsFile. Other builds must
	// still reject the path instead of silently turning off required tracing.
	if len(diagnosticFlags()) > 0 {
		if err := cfg.parse(webContext(t, base...)); err != nil {
			t.Fatal(err)
		}
	}
	if err := cfg.parse(webContext(t, "--databaseFile", filepath.Join(t.TempDir(), "closed.db"), "--serverMode", "closed", "--closedTransportVerified", "--closedParticipants", registry, "--experimentalPlan", path)); err == nil {
		t.Fatal("automatic plan weakened closed mode")
	}
	if _, err := runEnrollmentCLI(args...); err == nil {
		t.Fatal("active plan overwritten")
	}
	tooLong := append(append([]string{}, args...), "--duration", "6m")
	if _, err := runEnrollmentCLI(tooLong...); err == nil {
		t.Fatal("window expanded")
	}
}
func TestAutomaticRequestCannotUseManualDecisionFile(t *testing.T) {
	now := time.Now().UTC()
	p := rewardtest.Plan{Schema: 1, RunID: "lab", WindowID: "auto", Phase: "send", Sender: "1", Recipient: "2", Opens: now.Add(-time.Second), Expires: now.Add(time.Minute), MaxWrites: 1, Approval: rewardtest.Automatic}
	r := rewardtest.Request{Schema: 1, ID: "0123456789abcdef0123456789abcdef", Plan: p, Deadline: now.Add(time.Minute), Reviewable: true, BeforePhysical: make([]byte, 5308), CandidatePhysical: make([]byte, 5308)}
	r.Digest = r.CalculateDigest()
	path := filepath.Join(t.TempDir(), r.ID+".request.json")
	if err := rewardtest.WriteNewJSON(path, r); err != nil {
		t.Fatal(err)
	}
	if decideTrial(trialContext(t, "--request", path, "--approve", "--digest", r.Digest, "--ackDisposableTrial", "--ackUnprovenOrigin")) == nil {
		t.Fatal("manual decision substituted for automatic policy")
	}
}
