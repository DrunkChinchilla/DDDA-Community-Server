package main

import (
	"fmt"
	"os"

	"github.com/urfave/cli"

	"github.com/atvaark/dragons-dogma-server/cmd"
)

const AppVersion = "0.0.1"

func main() {
	app := cli.NewApp()
	app.Name = "Dragon's Dogma Server"
	app.Version = AppVersion
	app.Commands = []cli.Command{
		cmd.WebCommand,
		cmd.TestCommand,
		cmd.ApiCommand,
		cmd.StorageCommand,
		cmd.TrialCommand,
		cmd.ParticipantsCommand,
		cmd.KeysCommand,
		cmd.GatewayCommand,
	}

	if err := app.Run(os.Args); err != nil {
		fmt.Fprintln(os.Stderr, "command failed")
		os.Exit(1)
	}
}
