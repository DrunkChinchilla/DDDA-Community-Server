package cmd

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"github.com/urfave/cli"
)

func trialContext(t *testing.T, args ...string) *cli.Context {
	t.Helper()
	set := flag.NewFlagSet("review", flag.ContinueOnError)
	for _, f := range TrialCommand.Subcommands[1].Flags {
		f.Apply(set)
	}
	if err := set.Parse(args); err != nil {
		t.Fatal(err)
	}
	app := cli.NewApp()
	app.Writer = io.Discard
	return cli.NewContext(app, set, nil)
}
func TestOperatorDecisionRequiresExactDigestAndExplicitAcknowledgements(t *testing.T) {
	now := time.Now().UTC()
	p := rewardtest.Plan{Schema: 1, RunID: "lab", WindowID: "send", Phase: "send", Sender: "1", Recipient: "2", Opens: now.Add(-time.Second), Expires: now.Add(time.Minute), ReviewSeconds: 30, MaxWrites: 1}
	r := rewardtest.Request{Schema: 1, ID: "0123456789abcdef0123456789abcdef", Plan: p, Deadline: now.Add(time.Minute), Reviewable: true, BeforePhysical: make([]byte, 5308), CandidatePhysical: make([]byte, 5308)}
	r.Digest = r.CalculateDigest()
	path := filepath.Join(t.TempDir(), r.ID+".request.json")
	if err := rewardtest.WriteNewJSON(path, r); err != nil {
		t.Fatal(err)
	}
	if decideTrial(trialContext(t, "--request", path, "--approve", "--digest", r.Digest)) == nil {
		t.Fatal("missing acknowledgements")
	}
	args := []string{"--request", path, "--approve", "--digest", r.Digest, "--ackDisposableTrial", "--ackUnprovenOrigin"}
	if err := decideTrial(trialContext(t, args...)); err != nil {
		t.Fatal(err)
	}
	if decideTrial(trialContext(t, args...)) == nil {
		t.Fatal("decision overwritten")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), r.ID+".decision.json")); err != nil {
		t.Fatal(err)
	}
}

func TestExperimentalFlagsCannotWeakenDefaultClosed(t *testing.T) {
	for _, args := range [][]string{{"--experimentalPlan", "unused"}, {"--ackDisposableTrial"}, {"--serverMode", "experimental"}} {
		all := append([]string{"--databaseFile", filepath.Join(t.TempDir(), "new.db")}, args...)
		var cfg webConfig
		if cfg.parse(webContext(t, all...)) == nil {
			t.Fatal("experimental acknowledgement/configuration bypass", args)
		}
	}
}
