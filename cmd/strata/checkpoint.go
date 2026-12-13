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
	"time"

	"github.com/jklqw/strata/pkg/client"
)

func runCheckpoint(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printCheckpointUsage(stderr)
		return ExitUsage
	}

	subcmd := args[0]
	subArgs := args[1:]

	switch subcmd {
	case "help", "--help", "-h":
		printCheckpointUsage(stdout)
		return ExitOK
	case "create":
		return runCheckpointCreate(ctx, opts, subArgs, stdout, stderr)
	case "ls", "list":
		return runCheckpointList(ctx, opts, subArgs, stdout, stderr)
	case "inspect":
		return runCheckpointInspect(ctx, opts, subArgs, stdout, stderr)
	case "restore":
		return runCheckpointRestore(ctx, opts, subArgs, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "strata checkpoint: unknown subcommand %q\n\n", subcmd)
		printCheckpointUsage(stderr)
		return ExitUsage
	}
}

func runCheckpointCreate(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata checkpoint create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	scope := fs.String("scope", "both", "checkpoint scope: system, home, or both")
	mode := fs.String("mode", "live", "scan consistency mode: live or consistent")
	label := fs.String("label", "", "optional checkpoint label")
	forceRehash := fs.Bool("force-rehash", false, "ignore cached local file index and re-hash all files")
	fullVerify := fs.Bool("full-verify", false, "verify cached file contents against live files")
	idemKey := fs.String("idempotency-key", "", "optional Idempotency-Key header")
	wait := fs.Bool("wait", true, "wait for asynchronous checkpoint job completion")
	var excludes stringSliceFlag
	fs.Var(&excludes, "exclude", "exclude path/glob pattern (repeatable or comma-separated)")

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
		_, _ = fmt.Fprintln(stderr, "usage: strata checkpoint create [flags] <sandbox-id>")
		return ExitUsage
	}
	sandboxID := strings.TrimSpace(fs.Arg(0))

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata checkpoint create: %v\n", err)
		return ExitErr
	}

	submitted, err := cl.CreateCheckpoint(ctx, sandboxID, client.CreateCheckpointRequest{
		Scope:       strings.TrimSpace(*scope),
		Mode:        strings.TrimSpace(*mode),
		Label:       strings.TrimSpace(*label),
		ForceRehash: *forceRehash,
		FullVerify:  *fullVerify,
		Excludes:    excludes,
	}, *idemKey)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata checkpoint create: %v\n", err)
		return exitCodeForError(err)
	}

	if !*wait {
		if opts.output == "json" {
			_ = json.NewEncoder(stdout).Encode(submitted)
			return ExitOK
		}
		_, _ = fmt.Fprintf(stdout, "Queued checkpoint job %s (status=%s)\n", submitted.JobID, submitted.Job.Status)
		return ExitOK
	}

	job, err := cl.WaitJob(ctx, submitted.JobID, 500*time.Millisecond, func(j client.Job) {
		if opts.output != "json" && j.ProgressMsg != "" {
			_, _ = fmt.Fprintf(stderr, "[%3d%%] %s\n", j.ProgressPct, j.ProgressMsg)
		}
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata checkpoint create: wait job %s: %v\n", submitted.JobID, err)
		return exitCodeForError(err)
	}
	if job.Status != "completed" {
		_, _ = fmt.Fprintf(stderr, "strata checkpoint create: job %s %s: %s\n", job.ID, job.Status, job.ErrorMsg)
		return ExitErr
	}

	if opts.output == "json" {
		if len(job.Result) > 0 {
			_, _ = fmt.Fprintln(stdout, string(job.Result))
		} else {
			_ = json.NewEncoder(stdout).Encode(job)
		}
		return ExitOK
	}

	var res client.CreateCheckpointResult
	if err := json.Unmarshal(job.Result, &res); err != nil {
		_, _ = fmt.Fprintf(stdout, "Checkpoint job %s completed\n", job.ID)
		return ExitOK
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tSCOPE\tSEQ\tRAW_BYTES\tSTORED_BYTES\tLABEL")
	for _, cp := range res.Checkpoints {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%s\n", cp.ID, cp.Scope, cp.Seq, cp.BytesRaw, cp.BytesStored, cp.Label)
	}
	_ = tw.Flush()
	_, _ = fmt.Fprintf(stdout, "Uploaded %d chunks (%d bytes), deduped %d chunks\n", res.ChunksUploaded, res.BytesUploaded, res.ChunksDeduped)
	return ExitOK
}

func runCheckpointList(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata checkpoint ls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	scope := fs.String("scope", "", "filter by scope: system or home")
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
		_, _ = fmt.Fprintln(stderr, "usage: strata checkpoint ls [--scope system|home] <sandbox-id>")
		return ExitUsage
	}

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata checkpoint ls: %v\n", err)
		return ExitErr
	}
	items, err := cl.ListCheckpoints(ctx, strings.TrimSpace(fs.Arg(0)), strings.TrimSpace(*scope))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata checkpoint ls: %v\n", err)
		return exitCodeForError(err)
	}

	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(items)
		return ExitOK
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tSCOPE\tSEQ\tKIND\tLABEL\tRAW_BYTES\tSTORED_BYTES\tCREATED")
	for _, cp := range items {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%d\t%d\t%s\n",
			cp.ID, cp.Scope, cp.Seq, cp.Kind, cp.Label, cp.BytesRaw, cp.BytesStored, cp.CreatedAt.UTC().Format(time.RFC3339))
	}
	_ = tw.Flush()
	return ExitOK
}

func runCheckpointInspect(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata checkpoint inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if fs.NArg() != 2 {
		_, _ = fmt.Fprintln(stderr, "usage: strata checkpoint inspect <sandbox-id> <checkpoint-id>")
		return ExitUsage
	}

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata checkpoint inspect: %v\n", err)
		return ExitErr
	}
	cp, err := cl.GetCheckpoint(ctx, strings.TrimSpace(fs.Arg(0)), strings.TrimSpace(fs.Arg(1)))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata checkpoint inspect: %v\n", err)
		return exitCodeForError(err)
	}

	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(cp)
		return ExitOK
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "FIELD\tVALUE")
	_, _ = fmt.Fprintf(tw, "ID\t%s\n", cp.ID)
	_, _ = fmt.Fprintf(tw, "SANDBOX\t%s\n", cp.SandboxID)
	_, _ = fmt.Fprintf(tw, "OWNER\t%s\n", cp.OwnerID)
	_, _ = fmt.Fprintf(tw, "SCOPE\t%s\n", cp.Scope)
	_, _ = fmt.Fprintf(tw, "SEQ\t%d\n", cp.Seq)
	_, _ = fmt.Fprintf(tw, "KIND\t%s\n", cp.Kind)
	_, _ = fmt.Fprintf(tw, "LABEL\t%s\n", cp.Label)
	_, _ = fmt.Fprintf(tw, "ENTRIES\t%d\n", cp.EntryCount)
	_, _ = fmt.Fprintf(tw, "RAW_BYTES\t%d\n", cp.BytesRaw)
	_, _ = fmt.Fprintf(tw, "STORED_BYTES\t%d\n", cp.BytesStored)
	_, _ = fmt.Fprintf(tw, "MANIFEST_BLOB\t%s\n", cp.ManifestBlobID)
	_, _ = fmt.Fprintf(tw, "MANIFEST_SHA256\t%s\n", cp.ManifestSHA256)
	_, _ = fmt.Fprintf(tw, "TREE_HASH\t%s\n", cp.TreeSummaryHash)
	_, _ = fmt.Fprintf(tw, "CREATED\t%s\n", cp.CreatedAt.UTC().Format(time.RFC3339))
	_ = tw.Flush()
	return ExitOK
}

func runCheckpointRestore(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata checkpoint restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	force := fs.Bool("force", false, "override manifest rollback/fork protection with an audit event")
	actor := fs.String("actor", "cli", "audit actor recorded if --force overrides rollback protection")
	idemKey := fs.String("idempotency-key", "", "optional Idempotency-Key header")
	wait := fs.Bool("wait", true, "wait for asynchronous restore job completion")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if fs.NArg() != 2 {
		_, _ = fmt.Fprintln(stderr, "usage: strata checkpoint restore [--force] [--wait] <sandbox-id> <checkpoint-id>")
		return ExitUsage
	}
	sandboxID := strings.TrimSpace(fs.Arg(0))
	checkpointID := strings.TrimSpace(fs.Arg(1))

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata checkpoint restore: %v\n", err)
		return ExitErr
	}

	submitted, err := cl.RestoreCheckpoint(ctx, sandboxID, checkpointID, client.RestoreCheckpointRequest{
		Force: *force,
		Actor: strings.TrimSpace(*actor),
	}, strings.TrimSpace(*idemKey))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata checkpoint restore: %v\n", err)
		return exitCodeForError(err)
	}

	if !*wait {
		if opts.output == "json" {
			_ = json.NewEncoder(stdout).Encode(submitted)
			return ExitOK
		}
		_, _ = fmt.Fprintf(stdout, "Submitted restore job %s (%s)\n", submitted.JobID, submitted.Job.Status)
		return ExitOK
	}

	done, err := cl.WaitJob(ctx, submitted.JobID, 250*time.Millisecond, nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata checkpoint restore: %v\n", err)
		return exitCodeForError(err)
	}
	if opts.output == "json" {
		if len(done.Result) > 0 {
			_, _ = stdout.Write(done.Result)
			_, _ = stdout.Write([]byte("\n"))
		} else {
			_ = json.NewEncoder(stdout).Encode(done)
		}
		return ExitOK
	}

	var res client.RestoreCheckpointResult
	if len(done.Result) > 0 {
		_ = json.Unmarshal(done.Result, &res)
	}
	_, _ = fmt.Fprintf(stdout, "Restored %s (%s seq=%d, entries=%d, bytes=%d, tree_hash=%s)\n",
		res.CheckpointID, res.Scope, res.Seq, res.EntriesRestored, res.BytesRestored, res.TreeSummaryHash)
	return ExitOK
}

func printCheckpointUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage: strata checkpoint <subcommand> [flags]

Subcommands:
  create     Create a checkpoint for a sandbox (--scope system|home|both, --mode live|consistent, --label, --wait)
  ls         List checkpoints for a sandbox
  inspect    Show metadata for a checkpoint
  restore    Restore/hydrate a stopped sandbox from a verified checkpoint (--force, --wait)`)
}
