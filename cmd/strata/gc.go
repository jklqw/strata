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

func runGC(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata gc", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	dryRun := fs.Bool("dry-run", false, "report chunks eligible for deletion without deleting blobs")
	owner := fs.String("owner", "", "restrict GC to a single owner ID")
	force := fs.Bool("force", false, "override GC sanity brake with an audit entry")
	purgeUnknown := fs.Bool("purge-unknown", false, "delete unknown-provenance blobs observed >= 7 days (requires --force)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: strata gc [--dry-run] [--owner ID] [--force] [--purge-unknown]")
		return ExitUsage
	}
	if *purgeUnknown && !*force {
		_, _ = fmt.Fprintln(stderr, "strata gc: --purge-unknown requires --force")
		return ExitUsage
	}

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata gc: %v\n", err)
		return ExitErr
	}
	rep, err := cl.RunGC(ctx, client.GCRequest{
		OwnerID:      strings.TrimSpace(*owner),
		DryRun:       *dryRun,
		Force:        *force,
		UnknownPurge: *purgeUnknown,
		Actor:        "cli",
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata gc: %v\n", err)
		return exitCodeForError(err)
	}
	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(rep)
		return ExitOK
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "OWNER\tREF\tSTORE\tTOMBSTONED\tGRACE\tDELETED\tFREED_BYTES\tWOULD_DELETE\tUNKNOWN\tUNKNOWN_BYTES\tABORTED")
	for _, o := range rep.Owners {
		_, _ = fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\n",
			o.OwnerID, o.ReferencedChunks, o.StoreBlobs, o.TombstonedNew, o.PendingGraceCount,
			o.DeletedCount, o.FreedBytes, o.WouldDeleteCount, o.UnknownBlobs.Count, o.UnknownBlobs.Bytes, o.AbortReason)
	}
	_ = tw.Flush()
	if rep.DryRun {
		_, _ = fmt.Fprintf(stdout, "Dry run %s: would delete %d chunk(s), would free %d bytes (pending grace: %d, unknown blobs: %d/%d bytes)\n",
			rep.RunID, rep.TotalWouldDelete, rep.TotalWouldFree, rep.TotalPendingGrace, rep.UnknownBlobs.Count, rep.UnknownBlobs.Bytes)
	} else {
		_, _ = fmt.Fprintf(stdout, "GC run %s: deleted %d chunk(s), freed %d bytes (pending grace: %d, unknown blobs: %d/%d bytes)\n",
			rep.RunID, rep.TotalDeleted, rep.TotalFreedBytes, rep.TotalPendingGrace, rep.UnknownBlobs.Count, rep.UnknownBlobs.Bytes)
	}
	return ExitOK
}

func runUsage(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata usage", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	owner := fs.String("owner", "", "query per-owner usage for owner ID")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata usage: %v\n", err)
		return ExitErr
	}

	if strings.TrimSpace(*owner) != "" {
		if fs.NArg() != 0 {
			_, _ = fmt.Fprintln(stderr, "usage: strata usage --owner <owner-id> | strata usage <sandbox-id>")
			return ExitUsage
		}
		u, uErr := cl.OwnerUsage(ctx, strings.TrimSpace(*owner))
		if uErr != nil {
			_, _ = fmt.Fprintf(stderr, "strata usage: %v\n", uErr)
			return exitCodeForError(uErr)
		}
		if opts.output == "json" {
			_ = json.NewEncoder(stdout).Encode(u)
			return ExitOK
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "FIELD\tVALUE")
		_, _ = fmt.Fprintf(tw, "OWNER\t%s\n", u.OwnerID)
		_, _ = fmt.Fprintf(tw, "SANDBOXES\t%d\n", u.SandboxCount)
		_, _ = fmt.Fprintf(tw, "HOME_BYTES\t%d\n", u.HomeBytes)
		_, _ = fmt.Fprintf(tw, "SYSTEM_DIFF_BYTES\t%d\n", u.SystemDiffBytes)
		_, _ = fmt.Fprintf(tw, "CHECKPOINTS_UNIQUE_BYTES\t%d\n", u.CheckpointsUniqueBytes)
		_, _ = fmt.Fprintf(tw, "CHECKPOINTS_UNREFERENCED_BYTES\t%d\n", u.CheckpointsUnreferencedBytes)
		_, _ = fmt.Fprintf(tw, "BLOBSTORE_USAGE_BYTES\t%d\n", u.BlobStoreUsageBytes)
		_, _ = fmt.Fprintf(tw, "DRIFT_BYTES\t%d (detected=%t)\n", u.DriftBytes, u.DriftDetected)
		_ = tw.Flush()
		return ExitOK
	}

	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: strata usage [--owner <owner-id>] <sandbox-id>")
		return ExitUsage
	}
	u, err := cl.SandboxUsage(ctx, strings.TrimSpace(fs.Arg(0)))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata usage: %v\n", err)
		return exitCodeForError(err)
	}
	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(u)
		return ExitOK
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "FIELD\tVALUE")
	_, _ = fmt.Fprintf(tw, "SANDBOX\t%s\n", u.SandboxID)
	_, _ = fmt.Fprintf(tw, "OWNER\t%s\n", u.OwnerID)
	_, _ = fmt.Fprintf(tw, "HOME_BYTES\t%d\n", u.HomeBytes)
	_, _ = fmt.Fprintf(tw, "SYSTEM_DIFF_BYTES\t%d\n", u.SystemDiffBytes)
	_, _ = fmt.Fprintf(tw, "DISK_TOTAL_BYTES\t%d\n", u.DiskTotalBytes)
	_, _ = fmt.Fprintf(tw, "CHECKPOINTS_UNIQUE_BYTES\t%d\n", u.CheckpointsUniqueBytes)
	_, _ = fmt.Fprintf(tw, "CHECKPOINTS_COUNT\t%d\n", u.CheckpointsCount)
	_ = tw.Flush()
	return ExitOK
}
