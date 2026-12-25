package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/jklqw/strata/pkg/client"
	"golang.org/x/term"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

type kvMapFlag map[string]string

func (m kvMapFlag) String() string {
	return fmt.Sprintf("%d entries", len(m))
}

func (m kvMapFlag) Set(val string) error {
	k, v, ok := strings.Cut(val, "=")
	if !ok || strings.TrimSpace(k) == "" {
		return fmt.Errorf("expected KEY=VALUE, got %q", val)
	}
	m[strings.TrimSpace(k)] = v
	return nil
}

func runSandboxCreate(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)

	owner := fs.String("owner", "", "owner identifier (required)")
	name := fs.String("name", "", "sandbox name (required)")
	username := fs.String("username", "", "Linux username inside sandbox (required)")
	uidFlag := fs.Int64("uid", -1, "optional explicit Linux UID (>= 1000)")
	image := fs.String("image", "ubuntu-24.04@1.0.1", "base image reference")
	var toolchains stringSliceFlag
	fs.Var(&toolchains, "toolchain", "toolchain layer name (repeatable or comma-separated)")
	memMB := fs.Int64("memory-mb", 0, "hard memory limit in MiB")
	cpuMillis := fs.Int64("cpu-millis", 0, "CPU quota in millicores (1000 = 1 vCPU)")
	cpuBurst := fs.Int64("cpu-burst-millis", 0, "CPU burst quota in millicores")
	pids := fs.Int64("pids", 0, "max processes/threads limit")
	diskMB := fs.Int64("disk-mb", 0, "combined home + system diff disk quota in MiB")
	netKbps := fs.Int64("net-egress-kbps", 0, "network bandwidth limit in kbps")
	stopAfter := fs.Int("stop-after-s", 0, "idle stop threshold in seconds")
	freezeAfter := fs.Int("freeze-after-s", 0, "idle freeze threshold in seconds")
	evictAfter := fs.Int("evict-after-s", 0, "idle cold eviction threshold in seconds")
	envMap := make(kvMapFlag)
	fs.Var(envMap, "env", "default environment variable KEY=VALUE (repeatable)")
	hookPreStart := fs.String("hook-pre-start", "", "signed HTTP(S) webhook URL invoked before start")
	hookPostStop := fs.String("hook-post-stop", "", "signed HTTP(S) webhook URL invoked after stop")
	hookSecretRef := fs.String("hook-secret-ref", "", "secret file reference under hooks.secrets_dir for signing webhooks")
	keepAlive := fs.Bool("keep-alive", false, "disable automatic idle stop/eviction")
	startNow := fs.Bool("start", false, "immediately start the sandbox after creating it")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if len(fs.Args()) > 0 {
		_, _ = fmt.Fprintf(stderr, "strata create: unexpected positional arguments %v\n", fs.Args())
		return ExitUsage
	}
	if strings.TrimSpace(*owner) == "" || strings.TrimSpace(*name) == "" || strings.TrimSpace(*username) == "" {
		_, _ = fmt.Fprintln(stderr, "strata create: --owner, --name, and --username are required")
		return ExitUsage
	}
	if *uidFlag > math.MaxUint32 {
		_, _ = fmt.Fprintln(stderr, "strata create: --uid exceeds uint32 range")
		return ExitUsage
	}

	req := client.CreateSandboxRequest{
		OwnerID:    strings.TrimSpace(*owner),
		Name:       strings.TrimSpace(*name),
		Username:   strings.TrimSpace(*username),
		Image:      strings.TrimSpace(*image),
		Toolchains: toolchains,
		KeepAlive:  *keepAlive,
	}
	if *uidFlag >= 0 {
		u := uint32(*uidFlag) // #nosec G115 -- bounds checked above
		req.UID = &u
	}
	if len(envMap) > 0 {
		req.Env = map[string]string(envMap)
	}
	if *memMB > 0 || *cpuMillis > 0 || *cpuBurst > 0 || *pids > 0 || *diskMB > 0 || *netKbps > 0 {
		req.Limits = &client.SandboxLimits{
			MemoryMB:       *memMB,
			CPUMillis:      *cpuMillis,
			CPUBurstMillis: *cpuBurst,
			PIDs:           *pids,
			DiskMB:         *diskMB,
			NetEgressKBps:  *netKbps,
		}
	}
	if *stopAfter > 0 || *freezeAfter > 0 || *evictAfter > 0 {
		req.IdlePolicy = &client.SandboxIdlePolicy{
			StopAfterS:   *stopAfter,
			FreezeAfterS: *freezeAfter,
			EvictAfterS:  *evictAfter,
		}
	}
	if strings.TrimSpace(*hookPreStart) != "" || strings.TrimSpace(*hookPostStop) != "" || strings.TrimSpace(*hookSecretRef) != "" {
		req.Hooks = &client.SandboxHooks{
			PreStart:  strings.TrimSpace(*hookPreStart),
			PostStop:  strings.TrimSpace(*hookPostStop),
			SecretRef: strings.TrimSpace(*hookSecretRef),
		}
	}

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata create: %v\n", err)
		return ExitErr
	}
	sb, err := cl.CreateSandbox(ctx, req)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata create: %v\n", err)
		return exitCodeForError(err)
	}
	if *startNow {
		sb, err = cl.StartSandbox(ctx, sb.ID)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "strata create --start: %v\n", err)
			return exitCodeForError(err)
		}
	}

	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(sb)
		return ExitOK
	}
	printSandboxSummary(stdout, sb)
	return ExitOK
}

func runSandboxList(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata ls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	owner := fs.String("owner", "", "filter sandboxes by owner_id")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if len(fs.Args()) > 0 {
		_, _ = fmt.Fprintf(stderr, "strata ls: unexpected positional arguments %v\n", fs.Args())
		return ExitUsage
	}

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata ls: %v\n", err)
		return ExitErr
	}
	items, err := cl.ListSandboxes(ctx, *owner)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata ls: %v\n", err)
		return exitCodeForError(err)
	}
	if items == nil {
		items = []client.Sandbox{}
	}

	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(items)
		return ExitOK
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tNAME\tOWNER\tUSER\tSTATE\tIP\tIMAGE\tCREATED")
	for _, sb := range items {
		ip := sb.IPAddr
		if ip == "" {
			ip = "-"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s(%d)\t%s\t%s\t%s\t%s\n",
			sb.ID,
			sb.Name,
			sb.OwnerID,
			sb.Username,
			sb.UID,
			sb.State,
			ip,
			sb.Image,
			sb.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
		)
	}
	_ = tw.Flush()
	return ExitOK
}

func runSandboxInspect(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	if err := fs.Parse(reorderTrailingFlags(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if len(fs.Args()) != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: strata inspect <sandbox-id>")
		return ExitUsage
	}

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata inspect: %v\n", err)
		return ExitErr
	}
	sb, err := cl.GetSandbox(ctx, strings.TrimSpace(fs.Args()[0]))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata inspect: %v\n", err)
		return exitCodeForError(err)
	}
	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(sb)
		return ExitOK
	}
	printSandboxSummary(stdout, sb)
	return ExitOK
}

func runSandboxLifecycle(ctx context.Context, opts *globalOpts, action string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	if err := fs.Parse(reorderTrailingFlags(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if len(fs.Args()) != 1 {
		_, _ = fmt.Fprintf(stderr, "usage: strata %s <sandbox-id>\n", action)
		return ExitUsage
	}
	id := strings.TrimSpace(fs.Args()[0])

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata %s: %v\n", action, err)
		return ExitErr
	}

	var sb *client.Sandbox
	switch action {
	case "start":
		sb, err = cl.StartSandbox(ctx, id)
	case "stop":
		sb, err = cl.StopSandbox(ctx, id)
	case "restart":
		sb, err = cl.RestartSandbox(ctx, id)
	case "pause":
		sb, err = cl.PauseSandbox(ctx, id)
	case "resume":
		sb, err = cl.ResumeSandbox(ctx, id)
	case "hydrate":
		sb, err = cl.HydrateSandbox(ctx, id)
	default:
		_, _ = fmt.Fprintf(stderr, "strata %s: unsupported lifecycle action\n", action)
		return ExitUsage
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata %s: %v\n", action, err)
		return exitCodeForError(err)
	}

	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(sb)
		return ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "%s\t%s\n", sb.ID, sb.State)
	return ExitOK
}

func runSandboxEvict(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata evict", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	noCheckpoint := fs.Bool("no-checkpoint", false, "require existing verified current system/home checkpoints instead of creating fresh ones")
	if err := fs.Parse(reorderTrailingFlags(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if len(fs.Args()) != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: strata evict [--no-checkpoint] <sandbox-id>")
		return ExitUsage
	}
	id := strings.TrimSpace(fs.Args()[0])

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata evict: %v\n", err)
		return ExitErr
	}

	var req *client.EvictSandboxRequest
	if *noCheckpoint {
		f := false
		req = &client.EvictSandboxRequest{TakeCheckpoint: &f}
	}
	sb, err := cl.EvictSandbox(ctx, id, req)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata evict: %v\n", err)
		return exitCodeForError(err)
	}

	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(sb)
		return ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "%s\t%s\n", sb.ID, sb.State)
	return ExitOK
}

func runSandboxClone(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata clone", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)

	name := fs.String("name", "", "cloned sandbox name (required)")
	owner := fs.String("owner", "", "optional owner ID guard (cross-owner refused)")
	checkpointID := fs.String("checkpoint", "", "specific source checkpoint ID (defaults to latest)")
	username := fs.String("username", "", "optional username parity check")
	noHome := fs.Bool("no-home", false, "omit home directory checkpoint from clone")
	noSystem := fs.Bool("no-system", false, "omit system diff checkpoint from clone")
	memMB := fs.Int64("memory-mb", 0, "override memory limit in MiB")
	cpuMillis := fs.Int64("cpu-millis", 0, "override CPU quota in millicores")
	pids := fs.Int64("pids", 0, "override max PIDs")
	diskMB := fs.Int64("disk-mb", 0, "override disk quota in MiB")
	idemKey := fs.String("idempotency-key", "", "optional idempotency key")
	wait := fs.Bool("wait", true, "wait for asynchronous clone job completion")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if len(fs.Args()) != 1 || strings.TrimSpace(*name) == "" {
		_, _ = fmt.Fprintln(stderr, "usage: strata clone --name <new-name> [--checkpoint ID] [--no-home] [--no-system] [--wait] <source-sandbox-id>")
		return ExitUsage
	}
	if *noHome && *noSystem {
		_, _ = fmt.Fprintln(stderr, "strata clone: --no-home and --no-system cannot both be set")
		return ExitUsage
	}
	srcID := strings.TrimSpace(fs.Args()[0])

	req := client.CloneSandboxRequest{
		OwnerID:      strings.TrimSpace(*owner),
		Name:         strings.TrimSpace(*name),
		CheckpointID: strings.TrimSpace(*checkpointID),
		Username:     strings.TrimSpace(*username),
	}
	if *noHome {
		f := false
		req.IncludeHome = &f
	}
	if *noSystem {
		f := false
		req.IncludeSystem = &f
	}
	if *memMB > 0 || *cpuMillis > 0 || *pids > 0 || *diskMB > 0 {
		req.Limits = &client.SandboxLimits{
			MemoryMB:  *memMB,
			CPUMillis: *cpuMillis,
			PIDs:      *pids,
			DiskMB:    *diskMB,
		}
	}

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata clone: %v\n", err)
		return ExitErr
	}
	submitted, err := cl.CloneSandbox(ctx, srcID, req, strings.TrimSpace(*idemKey))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata clone: %v\n", err)
		return exitCodeForError(err)
	}
	if !*wait {
		if opts.output == "json" {
			_ = json.NewEncoder(stdout).Encode(submitted)
			return ExitOK
		}
		_, _ = fmt.Fprintf(stdout, "Queued clone job %s (status=%s)\n", submitted.JobID, submitted.Job.Status)
		return ExitOK
	}

	job, err := cl.WaitJob(ctx, submitted.JobID, 0, func(j client.Job) {
		if opts.output != "json" && j.ProgressMsg != "" {
			_, _ = fmt.Fprintf(stderr, "[%3d%%] %s\n", j.ProgressPct, j.ProgressMsg)
		}
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata clone: wait job %s: %v\n", submitted.JobID, err)
		return exitCodeForError(err)
	}
	if job.Status != "completed" {
		_, _ = fmt.Fprintf(stderr, "strata clone: job %s %s: %s\n", job.ID, job.Status, job.ErrorMsg)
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
	var res client.CloneSandboxResult
	if err := json.Unmarshal(job.Result, &res); err != nil || res.Sandbox == nil {
		_, _ = fmt.Fprintf(stdout, "Clone job %s completed\n", job.ID)
		return ExitOK
	}
	printSandboxSummary(stdout, res.Sandbox)
	return ExitOK
}

func runSandboxRemove(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata rm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	purge := fs.Bool("purge", false, "permanently delete sandbox directories and release allocated IP/userns/quota IDs")
	if err := fs.Parse(reorderTrailingFlags(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if len(fs.Args()) != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: strata rm [--purge] <sandbox-id>")
		return ExitUsage
	}
	id := strings.TrimSpace(fs.Args()[0])

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata rm: %v\n", err)
		return ExitErr
	}
	sb, err := cl.DeleteSandbox(ctx, id, *purge)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata rm: %v\n", err)
		return exitCodeForError(err)
	}
	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(sb)
		return ExitOK
	}
	mode := "deleted"
	if *purge {
		mode = "purged"
	}
	_, _ = fmt.Fprintf(stdout, "%s\t%s\n", sb.ID, mode)
	return ExitOK
}

func runSandboxPorts(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata ports", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	if err := fs.Parse(reorderTrailingFlags(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if len(fs.Args()) != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: strata ports <sandbox-id>")
		return ExitUsage
	}
	id := strings.TrimSpace(fs.Args()[0])

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata ports: %v\n", err)
		return ExitErr
	}
	res, err := cl.ListSandboxPorts(ctx, id)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata ports: %v\n", err)
		return exitCodeForError(err)
	}
	if res.Ports == nil {
		res.Ports = []client.ListeningPort{}
	}

	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(res)
		return ExitOK
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "PORT\tPROTO\tADDRESS\tSTATE\tINODE\tUID")
	for _, p := range res.Ports {
		_, _ = fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%d\t%d\n", p.Port, p.Protocol, p.Address, p.State, p.Inode, p.UID)
	}
	_ = tw.Flush()
	return ExitOK
}

func runSandboxExec(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	dashIdx := slices.Index(args, "--")
	if dashIdx == -1 {
		_, _ = fmt.Fprintln(stderr, "usage: strata exec [flags] <sandbox-id> -- <command...>")
		return ExitUsage
	}
	preDash := args[:dashIdx]
	cmdArgv := args[dashIdx+1:]

	fs := flag.NewFlagSet("strata exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	user := fs.String("user", "", "user inside sandbox (defaults to sandbox user)")
	cwd := fs.String("cwd", "", "working directory inside sandbox")
	timeoutS := fs.Int("timeout", 0, "execution timeout in seconds (0 = server default)")
	envMap := make(kvMapFlag)
	fs.Var(envMap, "env", "environment variable KEY=VALUE (repeatable)")

	if err := fs.Parse(reorderTrailingFlags(preDash)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if len(fs.Args()) != 1 || len(cmdArgv) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: strata exec [flags] <sandbox-id> -- <command...>")
		return ExitUsage
	}
	id := strings.TrimSpace(fs.Args()[0])

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata exec: %v\n", err)
		return ExitErr
	}

	req := client.ExecRequest{
		Cmd:      cmdArgv,
		Cwd:      strings.TrimSpace(*cwd),
		User:     strings.TrimSpace(*user),
		TimeoutS: *timeoutS,
	}
	if len(envMap) > 0 {
		req.Env = map[string]string(envMap)
	}

	var (
		exitCode  = ExitOK
		sawExit   bool
		truncated bool
	)
	err = cl.ExecStream(ctx, id, req, func(ev client.ExecEvent) error {
		if opts.output == "json" {
			return json.NewEncoder(stdout).Encode(ev)
		}
		switch ev.Type {
		case "stdout":
			_, _ = stdout.Write(ev.Data)
		case "stderr":
			_, _ = stderr.Write(ev.Data)
		case "truncated":
			truncated = true
		case "exit":
			sawExit = true
			if ev.ExitCode != nil {
				exitCode = *ev.ExitCode
			}
		case "error":
			return fmt.Errorf("%s: %s", ev.Code, ev.Message)
		}
		return nil
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata exec: %v\n", err)
		return exitCodeForError(err)
	}
	if truncated && opts.output != "json" {
		_, _ = fmt.Fprintln(stderr, "strata exec: warning: output truncated at daemon cap")
	}
	if !sawExit {
		return ExitErr
	}
	return exitCode
}

func runSandboxShell(ctx context.Context, opts *globalOpts, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata shell", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	user := fs.String("user", "", "user inside sandbox (defaults to sandbox user)")
	cwd := fs.String("cwd", "", "initial working directory inside sandbox")
	sessionID := fs.String("session", "", "existing terminal session_id to reattach within grace window")
	colsFlag := fs.Uint("cols", 0, "initial terminal columns")
	rowsFlag := fs.Uint("rows", 0, "initial terminal rows")
	graceS := fs.Int("grace", -1, "session grace seconds after disconnect")
	termEnv := fs.String("term", os.Getenv("TERM"), "TERM environment variable")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if len(fs.Args()) < 1 {
		_, _ = fmt.Fprintln(stderr, "usage: strata shell [flags] <sandbox-id> [command...]")
		return ExitUsage
	}
	id := strings.TrimSpace(fs.Args()[0])
	cmd := fs.Args()[1:]

	cols := uint16(80)
	rows := uint16(24)
	if *colsFlag > 0 && *colsFlag <= math.MaxUint16 {
		cols = uint16(*colsFlag) // #nosec G115 -- range checked <= MaxUint16
	}
	if *rowsFlag > 0 && *rowsFlag <= math.MaxUint16 {
		rows = uint16(*rowsFlag) // #nosec G115 -- range checked <= MaxUint16
	}

	var (
		isTTY    bool
		ttyFD    int
		oldState *term.State
	)
	if f, ok := stdin.(*os.File); ok {
		fd := f.Fd()
		if fd <= math.MaxInt {
			cand := int(fd) // #nosec G115 -- checked <= math.MaxInt
			if term.IsTerminal(cand) {
				isTTY = true
				ttyFD = cand
				if *colsFlag == 0 || *rowsFlag == 0 {
					if w, h, gErr := term.GetSize(cand); gErr == nil {
						if *colsFlag == 0 && w > 0 && w <= math.MaxUint16 {
							cols = uint16(w) // #nosec G115
						}
						if *rowsFlag == 0 && h > 0 && h <= math.MaxUint16 {
							rows = uint16(h) // #nosec G115
						}
					}
				}
			}
		}
	}

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata shell: %v\n", err)
		return ExitErr
	}

	tOpts := client.TerminalOptions{
		SessionID: strings.TrimSpace(*sessionID),
		Cmd:       cmd,
		Cwd:       strings.TrimSpace(*cwd),
		User:      strings.TrimSpace(*user),
		Term:      strings.TrimSpace(*termEnv),
		Cols:      cols,
		Rows:      rows,
	}
	if *graceS >= 0 {
		tOpts.SessionGraceS = graceS
	}

	sess, err := cl.DialTerminal(ctx, id, tOpts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata shell: %v\n", err)
		return exitCodeForError(err)
	}
	defer func() { _ = sess.Close() }()

	if isTTY {
		st, rErr := term.MakeRaw(ttyFD)
		if rErr == nil {
			oldState = st
			defer func() { _ = term.Restore(ttyFD, oldState) }()
		}
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	if isTTY {
		winchCh := make(chan os.Signal, 4)
		stopWinch := notifyWindowResize(winchCh)
		defer stopWinch()
		go func() {
			for {
				select {
				case <-runCtx.Done():
					return
				case <-winchCh:
					if w, h, gErr := term.GetSize(ttyFD); gErr == nil && w > 0 && h > 0 && w <= math.MaxUint16 && h <= math.MaxUint16 {
						_ = sess.Resize(runCtx, uint16(w), uint16(h)) // #nosec G115
					}
				}
			}
		}()
	}

	// Copy stdin -> remote PTY.
	stdinErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, rErr := stdin.Read(buf)
			if n > 0 {
				if sErr := sess.SendData(runCtx, buf[:n]); sErr != nil {
					stdinErr <- sErr
					return
				}
			}
			if rErr != nil {
				stdinErr <- rErr
				return
			}
		}
	}()

	exitCode := ExitOK
	for {
		ev, rErr := sess.ReadEvent(runCtx)
		if rErr != nil {
			// If context cancelled cleanly from non-TTY stdin EOF or signal, return clean status.
			if errors.Is(rErr, context.Canceled) {
				break
			}
			_, _ = fmt.Fprintf(stderr, "\r\nstrata shell: disconnected (session %s): %v\r\n", sess.SessionID(), rErr)
			return ExitErr
		}
		switch ev.Type {
		case "data":
			if len(ev.Data) > 0 {
				_, _ = stdout.Write(ev.Data)
			}
		case "error":
			_, _ = fmt.Fprintf(stderr, "\r\nstrata shell: %s: %s\r\n", ev.Code, ev.Message)
			return ExitErr
		case "exit":
			if ev.ExitCode != nil {
				exitCode = *ev.ExitCode
			}
			return exitCode
		}
	}
	return exitCode
}

func printSandboxSummary(w io.Writer, sb *client.Sandbox) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "FIELD\tVALUE")
	_, _ = fmt.Fprintf(tw, "ID\t%s\n", sb.ID)
	_, _ = fmt.Fprintf(tw, "NAME\t%s\n", sb.Name)
	_, _ = fmt.Fprintf(tw, "OWNER\t%s\n", sb.OwnerID)
	_, _ = fmt.Fprintf(tw, "USER\t%s (uid=%d, host_base=%d)\n", sb.Username, sb.UID, sb.UsernsUIDBase)
	_, _ = fmt.Fprintf(tw, "STATE\t%s\n", sb.State)
	_, _ = fmt.Fprintf(tw, "IMAGE\t%s\n", sb.Image)
	if len(sb.Toolchains) > 0 {
		_, _ = fmt.Fprintf(tw, "TOOLCHAINS\t%s\n", strings.Join(sb.Toolchains, ","))
	}
	if sb.IPAddr != "" {
		_, _ = fmt.Fprintf(tw, "IP_ADDR\t%s\n", sb.IPAddr)
	}
	_, _ = fmt.Fprintf(tw, "LIMITS\tmem=%dMiB cpu=%dm pids=%d disk=%dMiB net=%dkbps\n",
		sb.Limits.MemoryMB, sb.Limits.CPUMillis, sb.Limits.PIDs, sb.Limits.DiskMB, sb.Limits.NetEgressKBps)
	_, _ = fmt.Fprintf(tw, "CHECKPOINT_POLICY\tkeep_last_auto=%d keep_daily=%d keep_weekly=%d\n",
		sb.CheckpointPolicy.KeepLastAuto, sb.CheckpointPolicy.KeepDaily, sb.CheckpointPolicy.KeepWeekly)
	_, _ = fmt.Fprintf(tw, "QUOTA_PROJ_IDS\tsys=%d home=%d\n", sb.ProjIDSys, sb.ProjIDHome)
	_, _ = fmt.Fprintf(tw, "CREATED\t%s\n", sb.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"))
	_ = tw.Flush()
}

// reorderTrailingFlags moves `--flag` / `--flag=val` (and known value args) before bare positional tokens
// so users can write either `strata rm --purge sbx_1` or `strata rm sbx_1 --purge`.
func reorderTrailingFlags(args []string) []string {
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
		"--user": true, "-user": true,
		"--cwd": true, "-cwd": true,
		"--timeout": true, "-timeout": true,
		"--env": true, "-env": true,
		"--owner": true, "-owner": true,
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
