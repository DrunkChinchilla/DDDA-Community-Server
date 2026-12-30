//go:build !diagnostics

package cmd

import (
	"github.com/atvaark/dragons-dogma-server/modules/network"
	"github.com/urfave/cli"
)

func diagnosticFlags() []cli.Flag                                            { return nil }
func configureDiagnostics(*cli.Context) (*network.DiagnosticRecorder, error) { return nil, nil }
func finishDiagnostics(*network.DiagnosticRecorder)                          {}
