//go:build windows

package main

import (
	"github.com/atvaark/dragons-dogma-server/modules/connectorui"
	"os"
)

func main() { os.Exit(connectorui.Main(os.Args[1:])) }
