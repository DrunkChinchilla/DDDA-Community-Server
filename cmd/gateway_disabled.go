//go:build !diagnostics

package cmd

import (
	"errors"
	"github.com/urfave/cli"
)

var GatewayCommand = cli.Command{Name: "gateway", Usage: "Requires the diagnostics-enabled Phase 4A build", Action: func(*cli.Context) error { return errors.New("gateway requires diagnostics-enabled build") }}
