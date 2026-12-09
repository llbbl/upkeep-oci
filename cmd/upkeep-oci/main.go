package main

import (
	"os"

	"github.com/llbbl/upkeep-oci/internal/cli"
	"github.com/llbbl/upkeep-oci/internal/output"
)

func main() {
	output.Exit(cli.Run(os.Args[1:], output.Process()))
}
