package cmd

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/atvaark/dragons-dogma-server/modules/network"
	"github.com/atvaark/dragons-dogma-server/modules/rewardtest"
	"github.com/urfave/cli"
)

var TrialCommand = cli.Command{Name: "trial", Usage: "Private operator review; never sends game packets", Subcommands: []cli.Command{
	{Name: "inspect", Flags: []cli.Flag{cli.StringFlag{Name: "request"}}, Action: inspectTrial},
	{Name: "decide", Flags: []cli.Flag{cli.StringFlag{Name: "request"}, cli.StringFlag{Name: "digest"}, cli.BoolFlag{Name: "approve"}, cli.BoolFlag{Name: "reject"}, cli.BoolFlag{Name: "ackDisposableTrial"}, cli.BoolFlag{Name: "ackUnprovenOrigin"}}, Action: decideTrial},
	{Name: "status", Flags: []cli.Flag{cli.StringFlag{Name: "source"}}, Action: statusTrial},
	trialPlanCommand,
}}

func readReview(ctx *cli.Context) (rewardtest.Request, error) {
	var r rewardtest.Request
	if rewardtest.ReadJSON(ctx.String("request"), &r) != nil || r.Schema != 1 || r.Plan.Validate() != nil || r.ID == "" || r.Digest != r.CalculateDigest() || len(r.BeforePhysical) != 5308 || len(r.CandidatePhysical) != 5308 {
		return r, cli.NewExitError("invalid review request", 1)
	}
	if raw, err := hex.DecodeString(r.ID); err != nil || len(raw) != 16 {
		return r, cli.NewExitError("invalid review request ID", 1)
	}
	return r, nil
}
func inspectTrial(ctx *cli.Context) error {
	r, err := readReview(ctx)
	if err != nil {
		return err
	}
	var before, after network.UserArea
	if binary.Read(bytes.NewReader(r.BeforePhysical), binary.BigEndian, &before) != nil || binary.Read(bytes.NewReader(r.CandidatePhysical), binary.BigEndian, &after) != nil {
		return cli.NewExitError("invalid physical images", 1)
	}
	type slotImage struct {
		IsFree     byte
		SenderHex  string
		ItemsCount uint32
		Refs       [10]network.UserAreaItem
	}
	image := func(s network.UserAreaSlot) slotImage {
		return slotImage{s.IsFree, fmt.Sprintf("%016x", s.User), s.ItemsCount, s.Items}
	}
	type slotDiff struct {
		Index         int
		Before, After slotImage
	}
	slots := []slotDiff{}
	for i, s := range before.Slots {
		if s != after.Slots[i] {
			slots = append(slots, slotDiff{i, image(s), image(after.Slots[i])})
		}
	}
	return json.NewEncoder(ctx.App.Writer).Encode(struct {
		ID, Digest, Phase, Kind, ActorHex, TargetHex               string
		Generation                                                 uint64
		BeforeSHA256, AfterSHA256                                  string
		BeforeUnknown, AfterUnknown, BeforeRevision, AfterRevision uint32
		Deadline                                                   time.Time
		Reviewable                                                 bool
		Slots                                                      []slotDiff
	}{r.ID, r.Digest, r.Plan.Phase, r.Kind, fmt.Sprintf("%016x", r.Actor), fmt.Sprintf("%016x", r.Target), r.Generation, rewardtest.Hash(r.BeforePhysical), rewardtest.Hash(r.CandidatePhysical), before.Unknown, after.Unknown, before.Revision, after.Revision, r.Deadline, r.Reviewable, slots})
}
func decideTrial(ctx *cli.Context) error {
	r, err := readReview(ctx)
	if err != nil {
		return err
	}
	approve, reject := ctx.Bool("approve"), ctx.Bool("reject")
	if r.Plan.ApprovalMode() != rewardtest.Manual {
		return cli.NewExitError("automatic plans use the internal policy, never decision files", 1)
	}
	if approve == reject || ctx.String("digest") != r.Digest || !time.Now().Before(r.Deadline) || approve && !r.Reviewable {
		return cli.NewExitError("explicit exact digest and unexpired approve/reject decision required", 1)
	}
	if approve && (!ctx.Bool("ackDisposableTrial") || !ctx.Bool("ackUnprovenOrigin")) {
		return cli.NewExitError("disposable assets and unknown provenance acknowledgements required", 1)
	}
	decision := rewardtest.Decision{Schema: 1, RequestID: r.ID, Digest: r.Digest, Approve: approve, DisposableAssets: approve, OriginUnknownAccepted: approve}
	path := filepath.Join(filepath.Dir(ctx.String("request")), r.ID+".decision.json")
	if err := rewardtest.WriteNewJSON(path, decision); err != nil {
		return cli.NewExitError("new decision file could not be published", 1)
	}
	return nil
}
func statusTrial(ctx *cli.Context) error {
	records, err := db.ReadTrialOverview(ctx.String("source"))
	if err != nil {
		return cli.NewExitError("trial status unavailable; stop the writer or use a consistent backup", 1)
	}
	return json.NewEncoder(ctx.App.Writer).Encode(records)
}
