package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/atvaark/dragons-dogma-server/modules/db"
	"github.com/urfave/cli"
)

var StorageCommand = cli.Command{
	Name:  "storage",
	Usage: "Local read-only verification/history and copies to new files; no listener",
	Subcommands: []cli.Command{
		{Name: "verify", Flags: []cli.Flag{cli.StringFlag{Name: "source"}}, Action: verifyStorage},
		{Name: "backup", Flags: copyStorageFlags(), Action: backupStorage},
		{Name: "restore", Flags: copyStorageFlags(), Action: restoreStorage},
		{Name: "history", Flags: []cli.Flag{cli.StringFlag{Name: "source"}, cli.StringFlag{Name: "target", Usage: "Optional hexadecimal target, without 0x"}, cli.Uint64Flag{Name: "after"}, cli.IntFlag{Name: "limit", Value: 20}, cli.BoolFlag{Name: "includeSnapshots", Usage: "Explicitly include private JSON and 5308-byte images"}}, Action: historyStorage},
	},
}

func copyStorageFlags() []cli.Flag {
	return []cli.Flag{cli.StringFlag{Name: "source"}, cli.StringFlag{Name: "destination", Usage: "New separate file; existing paths are refused"}}
}

func verifyStorage(ctx *cli.Context) error {
	report, err := db.VerifyDatabase(ctx.String("source"))
	if err != nil {
		return cli.NewExitError("storage verification failed", 1)
	}
	return json.NewEncoder(ctx.App.Writer).Encode(report)
}

func copyStorage(ctx *cli.Context, restore bool) error {
	var err error
	if restore {
		err = db.RestoreDatabase(ctx.String("source"), ctx.String("destination"))
	} else {
		err = db.BackupDatabase(ctx.String("source"), ctx.String("destination"))
	}
	if err != nil {
		return cli.NewExitError("storage copy failed; destination may contain an incomplete artifact", 1)
	}
	return json.NewEncoder(ctx.App.Writer).Encode(struct {
		Verified bool `json:"verified"`
	}{true})
}

func backupStorage(ctx *cli.Context) error  { return copyStorage(ctx, false) }
func restoreStorage(ctx *cli.Context) error { return copyStorage(ctx, true) }

func historyStorage(ctx *cli.Context) error {
	q := db.RewardHistoryQuery{AfterSequence: ctx.Uint64("after"), Limit: ctx.Int("limit")}
	if target := ctx.String("target"); target != "" {
		id, err := strconv.ParseUint(target, 16, 64)
		if err != nil {
			return errors.New("invalid hexadecimal target")
		}
		q.Target = &id
	}
	entries, err := db.ReadRewardHistory(ctx.String("source"), q)
	if err != nil {
		return cli.NewExitError("storage history read failed", 1)
	}
	encoder := json.NewEncoder(ctx.App.Writer)
	if ctx.App.Writer == nil {
		encoder = json.NewEncoder(os.Stdout)
	}
	for _, e := range entries {
		if ctx.Bool("includeSnapshots") {
			if err = encoder.Encode(e); err != nil {
				return err
			}
		} else {
			if err = encoder.Encode(struct {
				Schema          int                  `json:"schema"`
				TimeUTC         time.Time            `json:"time_utc"`
				Result          db.RewardWriteResult `json:"result"`
				BeforeSHA256    string               `json:"before_sha256"`
				AfterSHA256     string               `json:"after_sha256"`
				CandidateSHA256 string               `json:"rejected_candidate_sha256,omitempty"`
			}{e.Schema, e.TimeUTC, e.Result, e.Before.PhysicalSHA256, e.After.PhysicalSHA256, candidateHash(e)}); err != nil {
				return err
			}
		}
	}
	return nil
}

func candidateHash(e db.RewardJournalEntry) string {
	if e.Candidate != nil {
		return e.Candidate.PhysicalSHA256
	}
	return ""
}
