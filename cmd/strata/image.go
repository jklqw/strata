package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jklqw/strata/pkg/client"
)

func runImage(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printImageUsage(stderr)
		return ExitUsage
	}

	subcmd := args[0]
	subArgs := args[1:]

	switch subcmd {
	case "help", "--help", "-h":
		printImageUsage(stdout)
		return ExitOK
	case "build":
		return runImageBuild(ctx, opts, subArgs, stdout, stderr)
	case "ls", "list":
		return runImageList(ctx, opts, subArgs, stdout, stderr)
	case "inspect":
		return runImageInspect(ctx, opts, subArgs, stdout, stderr, false)
	case "verify":
		return runImageInspect(ctx, opts, subArgs, stdout, stderr, true)
	case "rm", "delete":
		return runImageDelete(ctx, opts, subArgs, stdout, stderr)
	case "gc":
		return runImageGC(ctx, opts, subArgs, stdout, stderr)
	case "layers":
		return runImageLayers(ctx, opts, subArgs, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "strata image: unknown subcommand %q\n\n", subcmd)
		printImageUsage(stderr)
		return ExitUsage
	}
}

func runImageList(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata image ls", flag.ContinueOnError)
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

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata image ls: %v\n", err)
		return ExitErr
	}
	imgs, err := cl.ListImages(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata image ls: %v\n", err)
		return exitCodeForError(err)
	}
	if imgs == nil {
		imgs = []client.ImageManifest{}
	}

	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(imgs)
		return ExitOK
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tVERSION\tID\tLAYERS\tBASE_DIGEST\tCREATED")
	for _, img := range imgs {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n",
			img.Name,
			img.Version,
			img.ID,
			len(img.Layers),
			shortDigest(img.BaseDigest),
			img.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
		)
	}
	_ = tw.Flush()
	return ExitOK
}

func runImageInspect(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer, fullVerify bool) int {
	cmdName := "strata image inspect"
	if fullVerify {
		cmdName = "strata image verify"
	}
	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	showSBOM := fs.Bool("sbom", false, "include package SBOM table in text output")
	sbomLimit := fs.Int("limit", 0, "max SBOM packages to print with --sbom (0 = all)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if *sbomLimit < 0 {
		_, _ = fmt.Fprintf(stderr, "%s: --limit must be >= 0\n", cmdName)
		return ExitUsage
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintf(stderr, "usage: %s [flags] <name[@version]>\n", cmdName)
		return ExitUsage
	}
	ref := fs.Arg(0)

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", cmdName, err)
		return ExitErr
	}

	var details *client.ImageDetails
	if fullVerify {
		details, err = cl.VerifyImage(ctx, ref)
	} else {
		details, err = cl.InspectImage(ctx, ref)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", cmdName, err)
		return exitCodeForError(err)
	}

	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(details)
		return ExitOK
	}

	_, _ = fmt.Fprintf(stdout, "Image:         %s@%s (%s)\n", details.Manifest.Name, details.Manifest.Version, details.Manifest.ID)
	_, _ = fmt.Fprintf(stdout, "Verified:      %t (full_sha256=%t)\n", details.Verified, fullVerify)
	_, _ = fmt.Fprintf(stdout, "Total Size:    %d bytes\n", details.TotalBytes)
	if len(details.Toolchains) > 0 {
		_, _ = fmt.Fprintf(stdout, "Toolchains:    %s\n", strings.Join(details.Toolchains, ", "))
	}
	_, _ = fmt.Fprintf(stdout, "SBOM Packages: %d\n\n", len(details.Packages))

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ORDER\tKIND\tNAME\tVERSION\tSIZE\tFILES\tDIGEST")
	for i, lm := range details.Layers {
		_, _ = fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%d\t%d\t%s\n",
			i, lm.Kind, lm.Name, lm.Version, lm.SizeBytes, lm.FileCount, shortDigest(lm.Digest),
		)
	}
	_ = tw.Flush()

	if *showSBOM && len(details.Packages) > 0 {
		_, _ = fmt.Fprintln(stdout)
		ptw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(ptw, "PACKAGE\tVERSION\tARCH")
		limit := len(details.Packages)
		if *sbomLimit > 0 && *sbomLimit < limit {
			limit = *sbomLimit
		}
		for _, p := range details.Packages[:limit] {
			_, _ = fmt.Fprintf(ptw, "%s\t%s\t%s\n", p.Name, p.Version, p.Arch)
		}
		_ = ptw.Flush()
	}

	return ExitOK
}

func runImageBuild(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata image build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	recipePath := fs.String("recipe", "", "path to YAML/JSON image recipe file")
	force := fs.Bool("force", false, "force rebuild ignoring build cache")
	noRegister := fs.Bool("no-register", false, "build and seal layer without registering image manifest")
	wait := fs.Bool("wait", true, "wait for asynchronous build job completion")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}

	var req client.BuildImageRequest
	req.ForceRebuild = *force
	reg := !*noRegister
	req.Register = &reg

	switch {
	case strings.TrimSpace(*recipePath) != "":
		raw, err := os.ReadFile(filepath.Clean(*recipePath)) // #nosec G304 -- user-provided CLI recipe path
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "strata image build: read recipe %q: %v\n", *recipePath, err)
			return ExitErr
		}
		req.RecipeYAML = string(raw)
	case fs.NArg() == 1:
		arg := fs.Arg(0)
		if st, err := os.Stat(filepath.Clean(arg)); err == nil && !st.IsDir() {
			raw, err := os.ReadFile(filepath.Clean(arg)) // #nosec G304 -- user-provided CLI recipe path
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "strata image build: read recipe %q: %v\n", arg, err)
				return ExitErr
			}
			req.RecipeYAML = string(raw)
		} else {
			req.RecipeRef = arg
		}
	default:
		_, _ = fmt.Fprintln(stderr, "usage: strata image build [--recipe PATH] [--force] [--no-register] [--wait=true|false] [<recipe-name|path>]")
		return ExitUsage
	}

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata image build: %v\n", err)
		return ExitErr
	}

	submitted, err := cl.BuildImage(ctx, req)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata image build: %v\n", err)
		return exitCodeForError(err)
	}

	if !*wait {
		if opts.output == "json" {
			_ = json.NewEncoder(stdout).Encode(submitted)
			return ExitOK
		}
		_, _ = fmt.Fprintf(stdout, "Queued build job %s (status=%s)\n", submitted.JobID, submitted.Job.Status)
		return ExitOK
	}

	job, err := cl.WaitJob(ctx, submitted.JobID, time.Second, func(j client.Job) {
		if opts.output != "json" && j.ProgressMsg != "" {
			_, _ = fmt.Fprintf(stderr, "[%3d%%] %s\n", j.ProgressPct, j.ProgressMsg)
		}
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata image build: %v\n", err)
		return exitCodeForError(err)
	}

	var res client.ImageBuildResult
	if len(job.Result) > 0 {
		_ = json.Unmarshal(job.Result, &res)
	}

	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"job_id": job.ID,
			"job":    job,
			"result": res,
		})
		return ExitOK
	}

	if res.Image != nil {
		_, _ = fmt.Fprintf(stdout, "Image:        %s@%s (%s)\n", res.Image.Name, res.Image.Version, res.Image.ID)
	}
	_, _ = fmt.Fprintf(stdout, "Layer:        %s\n", res.Layer.Digest)
	_, _ = fmt.Fprintf(stdout, "Size:         %d bytes (%d entries)\n", res.Layer.SizeBytes, res.Layer.FileCount)
	_, _ = fmt.Fprintf(stdout, "SBOM Count:   %d packages\n", len(res.Layer.SBOM.Packages))
	_, _ = fmt.Fprintf(stdout, "Cache Hit:    %t (resumed=%t)\n", res.CacheHit, res.Resumed)
	return ExitOK
}

func runImageDelete(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata image rm", flag.ContinueOnError)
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
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: strata image rm <name[@version]>")
		return ExitUsage
	}
	ref := fs.Arg(0)

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata image rm: %v\n", err)
		return ExitErr
	}
	deleted, err := cl.DeleteImage(ctx, ref)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata image rm: %v\n", err)
		return exitCodeForError(err)
	}
	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(deleted)
		return ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "Deleted image %s@%s (%s)\n", deleted.Name, deleted.Version, deleted.ID)
	return ExitOK
}

func runImageGC(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata image gc", flag.ContinueOnError)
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

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata image gc: %v\n", err)
		return ExitErr
	}
	res, err := cl.GCImages(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata image gc: %v\n", err)
		return exitCodeForError(err)
	}
	if res.DeletedLayers == nil {
		res.DeletedLayers = []string{}
	}
	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(res)
		return ExitOK
	}
	if len(res.DeletedLayers) == 0 {
		_, _ = fmt.Fprintln(stdout, "No unreferenced layers to remove.")
		return ExitOK
	}
	for _, d := range res.DeletedLayers {
		_, _ = fmt.Fprintf(stdout, "Deleted layer %s\n", d)
	}
	return ExitOK
}

func runImageLayers(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata image layers", flag.ContinueOnError)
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

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata image layers: %v\n", err)
		return ExitErr
	}
	list, err := cl.ListLayers(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata image layers: %v\n", err)
		return exitCodeForError(err)
	}
	if list == nil {
		list = []client.LayerMeta{}
	}
	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(list)
		return ExitOK
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "KIND\tNAME\tVERSION\tSIZE\tFILES\tDIGEST")
	for _, l := range list {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%s\n",
			l.Kind, l.Name, l.Version, l.SizeBytes, l.FileCount, shortDigest(l.Digest),
		)
	}
	_ = tw.Flush()
	return ExitOK
}

func shortDigest(d string) string {
	if len(d) <= 12 {
		return d
	}
	return d[:12]
}

func printImageUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage: strata image <subcommand> [flags]

Subcommands:
  build      Build and seal an image layer from a recipe (--recipe PATH or <recipe-name>)
  ls         List registered images
  inspect    Inspect image manifest, layers, and aggregated SBOM (--sbom)
  verify     Perform full SHA-256 verification of all image layers
  rm         Remove a registered image manifest (keeps layers until gc)
  gc         Garbage-collect unreferenced immutable layers
  layers     List sealed layers in the store`)
}
