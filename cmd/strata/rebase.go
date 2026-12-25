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

func runSandboxRebase(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata rebase", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)

	toImage := fs.String("to-image", "", "target image reference (e.g. ubuntu-24.04@1.0.2)")
	name := fs.String("name", "", "new rebased sandbox name (required with --apply)")
	ckptID := fs.String("checkpoint", "", "source checkpoint id (default latest completed)")
	noHome := fs.Bool("no-home", false, "exclude home directory checkpoint during rebase")
	apply := fs.Bool("apply", false, "execute rebase by creating a new sandbox and replaying manual packages (default is dry-run)")
	noIPv4 := fs.Bool("no-force-ipv4", false, "do not force IPv4 for apt-get inside rebased sandbox")
	var allowEtc stringSliceFlag
	fs.Var(&allowEtc, "allow-etc", "explicit /etc relative path/prefix to carry over (repeatable)")
	idemKey := fs.String("idempotency-key", "", "optional Idempotency-Key header")
	wait := fs.Bool("wait", true, "wait for asynchronous rebase job completion")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if fs.NArg() != 1 || strings.TrimSpace(*toImage) == "" {
		_, _ = fmt.Fprintln(stderr, "usage: strata rebase --to-image <image@version> [--name N] [--apply] [--allow-etc path] <sandbox-id>")
		return ExitUsage
	}
	if *apply && strings.TrimSpace(*name) == "" {
		_, _ = fmt.Fprintln(stderr, "strata rebase: --name is required when --apply is set")
		return ExitUsage
	}

	_, _ = fmt.Fprintln(stderr, "WARNING: strata rebase is EXPERIMENTAL. The original sandbox is never modified.")

	includeHome := !*noHome
	forceIPv4 := !*noIPv4
	dryRun := !*apply

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata rebase: %v\n", err)
		return ExitErr
	}

	submitted, err := cl.RebaseSandbox(ctx, strings.TrimSpace(fs.Arg(0)), client.RebaseRequest{
		ToImage:      strings.TrimSpace(*toImage),
		Name:         strings.TrimSpace(*name),
		CheckpointID: strings.TrimSpace(*ckptID),
		IncludeHome:  &includeHome,
		Apply:        *apply,
		DryRun:       &dryRun,
		ForceIPv4:    &forceIPv4,
		EtcAllowList: allowEtc,
	}, *idemKey)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata rebase: %v\n", err)
		return exitCodeForError(err)
	}

	if !*wait {
		if opts.output == "json" {
			_ = json.NewEncoder(stdout).Encode(submitted)
			return ExitOK
		}
		_, _ = fmt.Fprintf(stdout, "Queued EXPERIMENTAL rebase job %s (status=%s)\n", submitted.JobID, submitted.Job.Status)
		return ExitOK
	}

	job, err := cl.WaitJob(ctx, submitted.JobID, 500*time.Millisecond, func(j client.Job) {
		if opts.output != "json" && j.ProgressMsg != "" {
			_, _ = fmt.Fprintf(stderr, "[%3d%%] %s\n", j.ProgressPct, j.ProgressMsg)
		}
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata rebase: wait job %s: %v\n", submitted.JobID, err)
		return exitCodeForError(err)
	}
	if job.Status != "completed" {
		_, _ = fmt.Fprintf(stderr, "strata rebase: job %s ended with status=%s error=%s\n", job.ID, job.Status, job.ErrorMsg)
		return ExitErr
	}

	var rep client.RebaseReport
	if uErr := json.Unmarshal(job.Result, &rep); uErr != nil {
		_, _ = fmt.Fprintf(stderr, "strata rebase: decode report: %v\n", uErr)
		return ExitErr
	}

	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(rep)
		if rep.Status == "rebase_failed" {
			return ExitErr
		}
		return ExitOK
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "FIELD\tVALUE")
	_, _ = fmt.Fprintf(tw, "EXPERIMENTAL\t%t\n", rep.Experimental)
	_, _ = fmt.Fprintf(tw, "STATUS\t%s\n", rep.Status)
	_, _ = fmt.Fprintf(tw, "SOURCE\t%s (checkpoint=%s)\n", rep.SourceSandboxID, rep.SourceCheckpointID)
	_, _ = fmt.Fprintf(tw, "IMAGE\t%s -> %s\n", rep.Plan.FromImage, rep.Plan.ToImage)
	if rep.TargetSandboxID != "" {
		_, _ = fmt.Fprintf(tw, "NEW_SANDBOX\t%s\n", rep.TargetSandboxID)
	}
	_, _ = fmt.Fprintf(tw, "TO_INSTALL\t%d (%s)\n", len(rep.Plan.ToInstall), strings.Join(rep.Plan.ToInstall, ", "))
	_, _ = fmt.Fprintf(tw, "ALREADY_IN_BASE\t%d\n", len(rep.Plan.AlreadyInBase))
	_, _ = fmt.Fprintf(tw, "ETC_CARRIED\t%d\n", len(rep.Plan.EtcCarriedOver))
	_, _ = fmt.Fprintf(tw, "ETC_NOT_CARRIED\t%d\n", rep.Plan.EtcNotCarriedOverTotal)
	if rep.Applied {
		_, _ = fmt.Fprintf(tw, "DPKG_AUDIT_CLEAN\t%t\n", rep.DpkgAuditClean)
		_, _ = fmt.Fprintf(tw, "APT_CHECK_PASSED\t%t\n", rep.AptCheckPassed)
	}
	_ = tw.Flush()

	if len(rep.Plan.EtcNotCarriedOver) > 0 {
		_, _ = fmt.Fprintf(stdout, "\nNon-carried /etc entries (%d):\n", rep.Plan.EtcNotCarriedOverTotal)
		for _, p := range rep.Plan.EtcNotCarriedOver {
			_, _ = fmt.Fprintf(stdout, "  - %s\n", p)
		}
	}
	if len(rep.Errors) > 0 {
		_, _ = fmt.Fprintf(stderr, "\nRebase errors:\n")
		for _, e := range rep.Errors {
			_, _ = fmt.Fprintf(stderr, "  - %s\n", e)
		}
	}

	if rep.Status == "rebase_failed" {
		return ExitErr
	}
	return ExitOK
}
