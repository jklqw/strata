package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jklqw/strata/pkg/client"
)

func runStats(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata stats", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	owner := fs.String("owner", "", "filter by owner ID")
	watch := fs.Bool("w", false, "poll continuously every 5s")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata stats: %v\n", err)
		return ExitErr
	}

	target := ""
	if fs.NArg() > 0 {
		target = strings.TrimSpace(fs.Arg(0))
	}

	printOnce := func() error {
		var samples []client.SandboxStatsSample
		if target != "" {
			resp, rErr := cl.SandboxStats(ctx, target, 0)
			if rErr != nil {
				return rErr
			}
			if opts.output == "json" {
				return json.NewEncoder(stdout).Encode(resp)
			}
			if resp.Latest != nil {
				samples = append(samples, *resp.Latest)
			}
		} else {
			resp, rErr := cl.ListStats(ctx, strings.TrimSpace(*owner))
			if rErr != nil {
				return rErr
			}
			if opts.output == "json" {
				return json.NewEncoder(stdout).Encode(resp)
			}
			samples = resp.Sandboxes
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "SANDBOX\tSTATE\tMEM (MiB)\tCPU%\tPIDS\tHOME (MiB)\tSYS (MiB)")
		for _, s := range samples {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%.1f/%.0f\t%.1f\t%d\t%.1f\t%.1f\n",
				s.SandboxID, s.State,
				float64(s.MemCurrentBytes)/(1024*1024),
				float64(s.MemLimitBytes)/(1024*1024),
				s.CPUPercent, s.PIDsCurrent,
				float64(s.DiskHomeBytes)/(1024*1024),
				float64(s.DiskSystemBytes)/(1024*1024),
			)
		}
		return tw.Flush()
	}

	if err := printOnce(); err != nil {
		_, _ = fmt.Fprintf(stderr, "strata stats: %v\n", err)
		return exitCodeForError(err)
	}
	if !*watch {
		return ExitOK
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ExitOK
		case <-ticker.C:
			if err := printOnce(); err != nil {
				_, _ = fmt.Fprintf(stderr, "strata stats: %v\n", err)
			}
		}
	}
}
