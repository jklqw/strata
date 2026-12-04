package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jklqw/strata/pkg/client"
)

func runSandboxLogs(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata logs", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)

	tailLines := fs.Int("tail", -1, "number of trailing log lines to show (default 200)")
	sinceStr := fs.String("since", "", "show entries since Go duration (e.g. 5m) or RFC3339 timestamp")
	followShort := fs.Bool("f", false, "follow live console log output")
	followLong := fs.Bool("follow", false, "follow live console log output")

	if err := fs.Parse(reorderLogsFlags(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	pos := fs.Args()
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		_, _ = fmt.Fprintln(stderr, "usage: strata logs [--tail N] [--since DURATION|RFC3339] [-f|--follow] <sandbox-id>")
		return ExitUsage
	}
	id := strings.TrimSpace(pos[0])

	if *tailLines < -1 {
		_, _ = fmt.Fprintln(stderr, "strata logs: --tail must be >= 0")
		return ExitUsage
	}

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata logs: %v\n", err)
		return ExitErr
	}

	reqOpts := client.LogsOptions{
		Since: strings.TrimSpace(*sinceStr),
	}
	if *tailLines >= 0 {
		v := *tailLines
		reqOpts.Tail = &v
	}

	follow := *followShort || *followLong
	if follow {
		err := cl.StreamSandboxLogs(ctx, id, reqOpts, func(ent client.LogEntry) error {
			if opts.output == "json" {
				return json.NewEncoder(stdout).Encode(ent)
			}
			_, wErr := fmt.Fprintf(stdout, "[%s] %s\n", ent.TS.UTC().Format(time.RFC3339), ent.Line)
			return wErr
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			_, _ = fmt.Fprintf(stderr, "strata logs: %v\n", err)
			return exitCodeForError(err)
		}
		return ExitOK
	}

	resp, err := cl.GetSandboxLogs(ctx, id, reqOpts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata logs: %v\n", err)
		return exitCodeForError(err)
	}
	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(resp)
		return ExitOK
	}
	for _, ent := range resp.Entries {
		_, _ = fmt.Fprintf(stdout, "[%s] %s\n", ent.TS.UTC().Format(time.RFC3339), ent.Line)
	}
	return ExitOK
}

func reorderLogsFlags(args []string) []string {
	var flags []string
	var pos []string
	valueFlags := map[string]bool{
		"--host": true, "-host": true,
		"--ca": true, "-ca": true,
		"--cert": true, "-cert": true,
		"--key": true, "-key": true,
		"--token-file": true, "-token-file": true,
		"--output": true, "-output": true,
		"-o": true, "--o": true,
		"--tail": true, "-tail": true,
		"--since": true, "-since": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}
