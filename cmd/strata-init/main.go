package main

import (
	"fmt"
	"io"
	"os"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "version", "--version", "-v":
			_, _ = fmt.Fprintf(stdout, "strata-init %s (placeholder; full PID 1 arrives in S034)\n", version)
			return 0
		case "help", "--help", "-h":
			_, _ = fmt.Fprintln(stdout, "Usage: strata-init [--version|--help]")
			return 0
		default:
			_, _ = fmt.Fprintf(stderr, "strata-init placeholder (%s): unexpected argument %q\n", version, args[0])
			return 2
		}
	}
	_, _ = fmt.Fprintf(stdout, "strata-init placeholder (%s): not implemented yet\n", version)
	return 0
}
