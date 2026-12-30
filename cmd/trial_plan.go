package cmd

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/access"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"github.com/urfave/cli"
)

var trialPlanCommand = cli.Command{Name: "plan", Usage: "Authorize a new bounded window now, after preparation", Flags: []cli.Flag{
	cli.StringFlag{Name: "participants"}, cli.StringFlag{Name: "sender"}, cli.StringFlag{Name: "recipient"}, cli.StringFlag{Name: "run"}, cli.StringFlag{Name: "phase"}, cli.StringFlag{Name: "approval", Value: rewardtest.Manual}, cli.StringFlag{Name: "output"}, cli.DurationFlag{Name: "duration", Value: 5 * time.Minute}, cli.IntFlag{Name: "maxWrites", Value: 4}, cli.IntFlag{Name: "reviewSeconds", Value: 30},
}, Action: createTrialPlan}

func createTrialPlan(ctx *cli.Context) error {
	cfg, err := readParticipantConfig(ctx.String("participants"), false)
	if err != nil {
		return err
	}
	d, err := access.NewDirectory(cfg.Participants)
	if cfg.Transport == access.TransportGateway {
		d, err = access.NewGatewayDirectory(cfg.Participants)
	}
	if err != nil {
		return err
	}
	var sender, recipient access.Enrollment
	for _, e := range cfg.Participants {
		if e.Participant == ctx.String("sender") {
			sender = e
		}
		if e.Participant == ctx.String("recipient") {
			recipient = e
		}
	}
	if sender.Participant == "" || recipient.Participant == "" || sender.Revoked || recipient.Revoked {
		return errors.New("two active selected participants required")
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	now := time.Now().UTC()
	p := rewardtest.Plan{Schema: 1, RunID: ctx.String("run"), WindowID: ctx.String("phase") + "-" + hex.EncodeToString(nonce[:]), Phase: ctx.String("phase"), Sender: sender.GalaxyUser, Recipient: recipient.GalaxyUser, Opens: now, Expires: now.Add(ctx.Duration("duration")), ReviewSeconds: ctx.Int("reviewSeconds"), MaxWrites: ctx.Int("maxWrites"), Approval: ctx.String("approval")}
	if p.ApprovalMode() == rewardtest.Automatic {
		p.ReviewSeconds = 0
	}
	if err = p.Validate(); err != nil {
		return err
	}
	a, b, _ := p.IDs()
	if p.ApprovalMode() == rewardtest.Automatic && (!d.ProfileBound(a) || !d.ProfileBound(b)) {
		return errors.New("automatic plan requires explicit profile/wire bindings")
	}
	if ctx.String("output") == "" {
		return errors.New("new plan output path required")
	}
	if err = rewardtest.WriteNewJSON(ctx.String("output"), p); err != nil {
		return err
	}
	return json.NewEncoder(ctx.App.Writer).Encode(p)
}
