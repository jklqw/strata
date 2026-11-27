package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"

	"github.com/jklqw/strata/pkg/client"
)

var version = "dev"

// Exit codes documented in docs/cli.md (§15).
const (
	ExitOK         = 0
	ExitErr        = 1
	ExitUsage      = 2
	ExitAuth       = 3
	ExitNotFound   = 4
	ExitDoctorFail = 5
)

type globalOpts struct {
	host      string
	caFile    string
	certFile  string
	keyFile   string
	tokenFile string
	output    string
}

func defaultGlobalOpts() globalOpts {
	host := strings.TrimSpace(os.Getenv("STRATA_HOST"))
	if host == "" {
		host = "unix://" + client.DefaultUnixSocket
	}
	return globalOpts{
		host:      host,
		caFile:    strings.TrimSpace(os.Getenv("STRATA_TLS_CA")),
		certFile:  strings.TrimSpace(os.Getenv("STRATA_TLS_CERT")),
		keyFile:   strings.TrimSpace(os.Getenv("STRATA_TLS_KEY")),
		tokenFile: strings.TrimSpace(os.Getenv("STRATA_TOKEN_FILE")),
		output:    "table",
	}
}

func bindGlobalFlags(fs *flag.FlagSet, opts *globalOpts) {
	fs.StringVar(&opts.host, "host", opts.host, "daemon socket or https://host:port (env STRATA_HOST)")
	fs.StringVar(&opts.caFile, "ca", opts.caFile, "TLS CA bundle path")
	fs.StringVar(&opts.certFile, "cert", opts.certFile, "mTLS client certificate path")
	fs.StringVar(&opts.keyFile, "key", opts.keyFile, "mTLS client key path")
	fs.StringVar(&opts.tokenFile, "token-file", opts.tokenFile, "bearer token file path")
	fs.StringVar(&opts.output, "output", opts.output, "output format: table or json")
	fs.StringVar(&opts.output, "o", opts.output, "output format shorthand: table or json")
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := Run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// Run executes the strata CLI and returns a documented exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	opts := defaultGlobalOpts()
	rootFS := flag.NewFlagSet("strata", flag.ContinueOnError)
	rootFS.SetOutput(stderr)
	bindGlobalFlags(rootFS, &opts)
	rootFS.Usage = func() { printUsage(stderr) }

	if err := rootFS.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}

	rest := rootFS.Args()
	if len(rest) == 0 {
		printUsage(stderr)
		return ExitUsage
	}

	subcmd := rest[0]
	subArgs := rest[1:]

	switch subcmd {
	case "help", "--help", "-h":
		printUsage(stdout)
		return ExitOK
	case "version":
		return runVersion(ctx, &opts, subArgs, stdout, stderr)
	case "host":
		return runHost(ctx, &opts, subArgs, stdout, stderr)
	case "events":
		return runEvents(ctx, &opts, subArgs, stdout, stderr)
	case "completion":
		return runCompletion(subArgs, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "strata: unknown command %q\n\n", subcmd)
		printUsage(stderr)
		return ExitUsage
	}
}

func validateOutput(opts *globalOpts, stderr io.Writer) bool {
	opts.output = strings.ToLower(strings.TrimSpace(opts.output))
	if opts.output != "table" && opts.output != "json" {
		_, _ = fmt.Fprintf(stderr, "strata: invalid output format %q (expected table or json)\n", opts.output)
		return false
	}
	return true
}

func newClient(opts *globalOpts) (*client.Client, error) {
	return client.New(client.Options{
		Host:            opts.host,
		TLSCAFile:       opts.caFile,
		TLSCertFile:     opts.certFile,
		TLSKeyFile:      opts.keyFile,
		BearerTokenFile: opts.tokenFile,
	})
}

func exitCodeForError(err error) int {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case 401, 403:
			return ExitAuth
		case 404, 503:
			return ExitNotFound
		}
	}
	return ExitErr
}

func runVersion(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	checkServer := fs.Bool("server", false, "also query daemon /healthz")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}

	out := map[string]any{
		"client_version": version,
	}
	if *checkServer {
		cl, err := newClient(opts)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "strata version: %v\n", err)
			return ExitErr
		}
		hz, err := cl.Healthz(ctx)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "strata version: daemon health check failed: %v\n", err)
			return exitCodeForError(err)
		}
		out["daemon_status"] = hz.Status
	}

	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(out)
		return ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "strata client %s\n", version)
	if st, ok := out["daemon_status"]; ok {
		_, _ = fmt.Fprintf(stdout, "daemon status: %v\n", st)
	}
	return ExitOK
}

func runHost(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata host", flag.ContinueOnError)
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
		_, _ = fmt.Fprintf(stderr, "strata host: %v\n", err)
		return ExitErr
	}
	info, err := cl.Host(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata host: %v\n", err)
		return exitCodeForError(err)
	}

	if opts.output == "json" {
		_ = json.NewEncoder(stdout).Encode(info)
		return ExitOK
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "FIELD\tVALUE")
	_, _ = fmt.Fprintf(tw, "HOSTNAME\t%s\n", info.Hostname)
	_, _ = fmt.Fprintf(tw, "KERNEL\t%s (%s)\n", info.Kernel, info.Arch)
	_, _ = fmt.Fprintf(tw, "DRIVER\t%s\n", info.Driver)
	_, _ = fmt.Fprintf(tw, "QUOTA\t%s\n", info.QuotaMode)
	_, _ = fmt.Fprintf(tw, "DATA_DIR\t%s\n", info.DataDir)
	_, _ = fmt.Fprintf(tw, "CPU_CORES\t%d\n", info.CPUCores)
	_, _ = fmt.Fprintf(tw, "MEMORY_MB\t%d\n", info.MemoryTotalMB)
	_, _ = fmt.Fprintf(tw, "DISK_FREE_MB\t%d / %d\n", info.DiskFreeMB, info.DiskTotalMB)
	_, _ = fmt.Fprintf(tw, "CHECKS_PASSED\t%t\n", info.ChecksPassed)
	_ = tw.Flush()
	return ExitOK
}

func runEvents(ctx context.Context, opts *globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("strata events", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindGlobalFlags(fs, opts)
	owner := fs.String("owner", "", "filter by owner_id")
	sandbox := fs.String("sandbox", "", "filter by sandbox_id")
	typePrefix := fs.String("type", "", "filter by event type prefix")
	after := fs.Int64("after", -1, "resume after event sequence id (Last-Event-ID)")
	limit := fs.Int("limit", 0, "stop after receiving N events (0 = stream continuously)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if !validateOutput(opts, stderr) {
		return ExitUsage
	}
	if *after < -1 {
		_, _ = fmt.Fprintln(stderr, "strata events: --after must be >= 0")
		return ExitUsage
	}

	cl, err := newClient(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "strata events: %v\n", err)
		return ExitErr
	}

	streamOpts := client.EventStreamOptions{
		OwnerID:    *owner,
		SandboxID:  *sandbox,
		TypePrefix: *typePrefix,
	}
	if *after >= 0 {
		streamOpts.HasAfter = true
		streamOpts.AfterSeq = *after
	}

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var count int
	err = cl.StreamEvents(streamCtx, streamOpts, func(ev client.Event) error {
		if opts.output == "json" {
			if encErr := json.NewEncoder(stdout).Encode(ev); encErr != nil {
				return encErr
			}
		} else {
			_, _ = fmt.Fprintf(stdout, "%d\t%s\t%s\towner=%s\tsandbox=%s\tjob=%s\n",
				ev.Seq,
				ev.CreatedAt.Format("2006-01-02T15:04:05Z"),
				ev.Type,
				ev.OwnerID,
				ev.SandboxID,
				ev.JobID,
			)
		}
		count++
		if *limit > 0 && count >= *limit {
			cancel()
		}
		return nil
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		_, _ = fmt.Fprintf(stderr, "strata events: %v\n", err)
		return exitCodeForError(err)
	}
	return ExitOK
}

func runCompletion(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: strata completion <bash|zsh|fish>")
		return ExitUsage
	}
	switch args[0] {
	case "bash":
		_, _ = fmt.Fprintln(stdout, `# bash completion for strata
_strata_completions() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  local cmds="version host events doctor completion help"
  COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
}
complete -F _strata_completions strata`)
		return ExitOK
	case "zsh":
		_, _ = fmt.Fprintln(stdout, `#compdef strata
_strata() {
  local -a cmds
  cmds=('version:Show client/daemon version' 'host:Show host info' 'events:Stream events' 'completion:Generate shell completions' 'help:Show help')
  _describe 'command' cmds
}
compdef _strata strata`)
		return ExitOK
	case "fish":
		_, _ = fmt.Fprintln(stdout, `# fish completion for strata
complete -c strata -f -n "__fish_use_subcommand" -a "version host events completion help"`)
		return ExitOK
	default:
		_, _ = fmt.Fprintf(stderr, "strata completion: unsupported shell %q (expected bash, zsh, or fish)\n", args[0])
		return ExitUsage
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage: strata [global flags] <command> [command flags]

Commands:
  version      Show client (and optionally daemon) version
  host         Show host capability and capacity summary
  events       Stream daemon and sandbox events (SSE)
  completion   Output shell completion script (bash|zsh|fish)
  help         Show this help message

Global flags:
  --host <url>         Daemon Unix socket or https://host:port (env STRATA_HOST)
  -o, --output <fmt>   Output format: table or json (default: table)
  --ca <path>          TLS CA file for server verification
  --cert <path>        mTLS client certificate file
  --key <path>         mTLS client private key file
  --token-file <path>  Bearer token file`)
}
