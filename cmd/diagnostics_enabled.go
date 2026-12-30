//go:build diagnostics

package cmd

import (
	"errors"
	"log"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/atvaark/dragons-dogma-server/modules/network"
	"github.com/urfave/cli"
)

func diagnosticFlags() []cli.Flag {
	return []cli.Flag{
		cli.StringFlag{Name: "diagnosticsFile", Usage: "New local JSONL trace; empty disables diagnostics"},
		cli.StringFlag{Name: "diagnosticsScenario", Value: "local"},
		cli.StringFlag{Name: "diagnosticsExportDir", Usage: "Optional local directory for consent-scoped 5308-byte exports"},
		cli.StringFlag{Name: "diagnosticsExportTargets", Usage: "Explicit comma-separated hexadecimal target IDs for raw export"},
		cli.Int64Flag{Name: "diagnosticsMaxBytes", Value: 16 << 20},
		cli.IntFlag{Name: "diagnosticsMaxExports", Value: 64},
	}
}
func configureDiagnostics(ctx *cli.Context) (*network.DiagnosticRecorder, error) {
	// This separate test build must never silently use the working default DB.
	if !ctx.IsSet(databaseFileName) || strings.TrimSpace(ctx.String(databaseFileName)) == "" {
		return nil, errors.New("diagnostic build requires an explicit separate --databaseFile")
	}
	dbPath, err := filepath.Abs(ctx.String(databaseFileName))
	if err != nil {
		return nil, errors.New("invalid diagnostic database path")
	}
	if resolved, e := filepath.EvalSymlinks(dbPath); e == nil {
		dbPath = resolved
	}
	name := strings.ToLower(filepath.Base(dbPath))
	if name == "server.db" || name == "server-backup.db" {
		return nil, errors.New("diagnostic build refuses working database names")
	}
	file := ctx.String("diagnosticsFile")
	dir := ctx.String("diagnosticsExportDir")
	targets := ctx.String("diagnosticsExportTargets")
	if file == "" {
		if dir != "" || targets != "" {
			return nil, errors.New("export requires diagnosticsFile")
		}
		return nil, nil
	}
	if ctx.Bool("debug") {
		return nil, errors.New("use structured diagnostics with legacy debug disabled")
	}
	cfg := network.DiagnosticConfig{File: file, Scenario: ctx.String("diagnosticsScenario"), ExportDir: dir, MaxLogBytes: ctx.Int64("diagnosticsMaxBytes"), MaxExports: ctx.Int("diagnosticsMaxExports")}
	if targets != "" {
		for _, part := range strings.Split(targets, ",") {
			id, err := strconv.ParseUint(strings.TrimSpace(part), 16, 64)
			if err != nil {
				return nil, errors.New("invalid hexadecimal export target list")
			}
			cfg.ExportTargets = append(cfg.ExportTargets, id)
		}
	}
	return network.NewDiagnosticRecorder(cfg)
}

func finishDiagnostics(r *network.DiagnosticRecorder) {
	err := r.Close()
	s := r.Stats()
	log.Printf("diagnostics finished: dropped=%d exported=%d export_attempts=%d export_failures=%d output_failed=%t", s.DroppedEvents, s.Exported, s.ExportAttempts, s.ExportFailures, s.OutputFailed || err != nil)
}
