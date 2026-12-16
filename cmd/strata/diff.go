package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/jklqw/strata/pkg/client"
)

func runSandboxDiff(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)

	homeScope := fs.Bool("home", false, "diff home directory instead of system diff")
	against := fs.String("against", "base", "baseline reference: base, latest, or checkpoint:<id>")
	to := fs.String("to", "now", "target reference: now, latest, or checkpoint:<id>")
	prefix := fs.String("prefix", "", "filter entries by relative path prefix")
	change := fs.String("change", "", "filter by change kind: added, modified, deleted, type_changed, metadata")
	cursor := fs.String("cursor", "", "pagination cursor from a prior diff response")
	limit := fs.Int("limit", 200, "maximum entries to display (0 when --summary)")
	summaryOnly := fs.Bool("summary", false, "print only diff counts, byte totals, and top changes")
	forceRehash := fs.Bool("force-rehash", false, "ignore file index anchors and re-hash live files")
	timeoutS := fs.Int("timeout-s", 0, "scan time cap in seconds (1..300)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: strata diff [flags] <sandbox-id>")
		return ExitUsage
	}

	kind := "system"
	if *homeScope {
		kind = "home"
	}

	req := client.DiffRequest{
		Kind:        kind,
		Against:     strings.TrimSpace(*against),
		To:          strings.TrimSpace(*to),
		Prefix:      *prefix,
		Change:      strings.TrimSpace(*change),
		Cursor:      strings.TrimSpace(*cursor),
		Limit:       *limit,
		HasLimit:    true,
		ForceRehash: *forceRehash,
		TimeoutS:    *timeoutS,
	}
	if *summaryOnly {
		req.Limit = 0
	}

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata diff: %v\n", err)
		return ExitErr
	}

	resp, err := cl.DiffSandbox(ctx, strings.TrimSpace(fs.Arg(0)), req)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata diff: %v\n", err)
		return exitCodeForError(err)
	}

	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(resp)
		return ExitOK
	}

	_, _ = fmt.Fprintf(stdout, "Sandbox %s | kind=%s | %s -> %s | consistent=%t\n",
		resp.SandboxID, resp.Kind, resp.Against, resp.To, resp.Consistent)
	if resp.ConsistencyNote != "" {
		_, _ = fmt.Fprintf(stdout, "Note: %s\n", resp.ConsistencyNote)
	}
	if resp.Truncated {
		_, _ = fmt.Fprintf(stdout, "Warning: diff truncated (%s)\n", resp.TruncatedReason)
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "CHANGE\tCOUNT\tBYTES")
	_, _ = fmt.Fprintf(tw, "added\t%d\t%d\n", resp.Summary.AddedCount, resp.Summary.AddedBytes)
	_, _ = fmt.Fprintf(tw, "modified\t%d\t%d -> %d\n", resp.Summary.ModifiedCount, resp.Summary.ModifiedFromBytes, resp.Summary.ModifiedBytes)
	_, _ = fmt.Fprintf(tw, "deleted\t%d\t%d\n", resp.Summary.DeletedCount, resp.Summary.DeletedBytes)
	_, _ = fmt.Fprintf(tw, "type_changed\t%d\t%d\n", resp.Summary.TypeChangedCount, resp.Summary.TypeChangedBytes)
	_, _ = fmt.Fprintf(tw, "metadata\t%d\t%d\n", resp.Summary.MetadataCount, resp.Summary.MetadataBytes)
	_, _ = fmt.Fprintf(tw, "TOTAL\t%d\tnet %+d\n", resp.Summary.TotalChanges, resp.Summary.NetBytesDelta)
	_ = tw.Flush()

	if !*summaryOnly && len(resp.Items) > 0 {
		_, _ = fmt.Fprintln(stdout)
		itw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(itw, "CHANGE\tKIND\tDELTA\tPATH")
		for _, it := range resp.Items {
			dispPath := it.Path
			if dispPath == "" {
				dispPath = "b64:" + it.RawPathB64
			}
			kindDisp := it.ToKind
			if it.FromKind != "" && it.ToKind != "" && it.FromKind != it.ToKind {
				kindDisp = it.FromKind + "->" + it.ToKind
			} else if kindDisp == "" {
				kindDisp = it.FromKind
			}
			_, _ = fmt.Fprintf(itw, "%s\t%s\t%+d\t%s\n", it.Change, kindDisp, it.BytesDelta, dispPath)
		}
		_ = itw.Flush()
	}

	if resp.NextCursor != "" {
		_, _ = fmt.Fprintf(stdout, "\nNext cursor: %s\n", resp.NextCursor)
	}
	return ExitOK
}
