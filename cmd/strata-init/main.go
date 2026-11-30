package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

var version = "dev"

const defaultStopGrace = 5 * time.Second

var defaultEntrypoint = []string{"/bin/sleep", "infinity"}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "version", "--version", "-v":
			_, _ = fmt.Fprintf(stdout, "strata-init %s\n", version)
			return 0
		case "help", "--help", "-h":
			printUsage(stdout)
			return 0
		}
	}

	fs := flag.NewFlagSet("strata-init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	username := fs.String("username", "", "sandbox Linux username")
	uidVal := fs.Uint("uid", 0, "sandbox Linux UID/GID (1000..60000)")
	hostname := fs.String("hostname", "", "sandbox hostname")
	stopGrace := fs.Duration("stop-grace", defaultStopGrace, "grace period before SIGKILL during shutdown")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *username == "" || *uidVal == 0 {
		_, _ = fmt.Fprintln(stderr, "strata-init: --username and --uid are required")
		return 2
	}
	if *uidVal > uint(maxSandboxUID) {
		_, _ = fmt.Fprintf(stderr, "strata-init: --uid %d exceeds maximum %d\n", *uidVal, maxSandboxUID)
		return 2
	}
	if *stopGrace <= 0 || *stopGrace > 60*time.Second {
		_, _ = fmt.Fprintf(stderr, "strata-init: --stop-grace must be between 1ms and 60s (got %s)\n", *stopGrace)
		return 2
	}
	uid := uint32(*uidVal) // #nosec G115 -- range checked above
	if err := validateUsername(*username); err != nil {
		_, _ = fmt.Fprintf(stderr, "strata-init: %v\n", err)
		return 2
	}
	if err := validateUID(uid); err != nil {
		_, _ = fmt.Fprintf(stderr, "strata-init: %v\n", err)
		return 2
	}
	if err := validateHostname(*hostname); err != nil {
		_, _ = fmt.Fprintf(stderr, "strata-init: %v\n", err)
		return 2
	}

	opts := defaultSetupOptions(*username, uid, *hostname)
	if err := setupSystem(context.Background(), opts); err != nil {
		_, _ = fmt.Fprintf(stderr, "strata-init: setup failed: %v\n", err)
		return 1
	}

	entrypoint := fs.Args()
	if len(entrypoint) > 0 && entrypoint[0] == "--" {
		entrypoint = entrypoint[1:]
	}
	if len(entrypoint) == 0 {
		entrypoint = append([]string(nil), defaultEntrypoint...)
	}

	return superviseEntrypoint(opts.Username, opts.UID, entrypoint, *stopGrace, stdout, stderr)
}

func superviseEntrypoint(username string, uid uint32, entrypoint []string, stopGrace time.Duration, stdout, stderr io.Writer) int {
	sigCh := make(chan os.Signal, 32)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGCHLD)
	defer signal.Stop(sigCh)

	cmd := exec.CommandContext(context.Background(), entrypoint[0], entrypoint[1:]...) // #nosec G204 -- entrypoint arg vector supplied by daemon spec
	cmd.Stdin = os.Stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		_, _ = fmt.Fprintf(stderr, "strata-init: start entrypoint %q: %v\n", entrypoint[0], err)
		return 1
	}
	childPID := cmd.Process.Pid
	_ = cmd.Process.Release()

	_, _ = fmt.Fprintf(stdout, "strata-init: ready username=%s uid=%d pid=%d\n", username, uid, childPID)

	var (
		shuttingDown bool
		killTimer    *time.Timer
		killCh       <-chan time.Time
		childExited  bool
		childCode    int
	)

	drainZombies := func() {
		for {
			res, err := reapOneNonBlocking()
			if err != nil || !res.reaped {
				return
			}
			if res.pid == childPID && res.terminated {
				childExited = true
				childCode = res.exitCode
			}
		}
	}

	// Reap immediately once in case child exited before signal loop entered.
	drainZombies()
	if childExited {
		return childCode
	}

	for {
		select {
		case sig := <-sigCh:
			switch sig {
			case syscall.SIGCHLD:
				drainZombies()
				if childExited {
					if killTimer != nil {
						killTimer.Stop()
					}
					if shuttingDown {
						return 0
					}
					return childCode
				}
			case syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP:
				forwardSignalToChild(childPID, sig)
				if !shuttingDown {
					shuttingDown = true
					killTimer = time.NewTimer(stopGrace)
					killCh = killTimer.C
				}
			}
		case <-killCh:
			forwardSignalToChild(childPID, syscall.SIGKILL)
			drainDeadline := time.Now().Add(500 * time.Millisecond)
			for !childExited && time.Now().Before(drainDeadline) {
				drainZombies()
				if childExited {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			return 0
		}
	}
}

func forwardSignalToChild(childPID int, sig os.Signal) {
	s, ok := sig.(syscall.Signal)
	if !ok {
		return
	}
	err := syscall.Kill(-childPID, s)
	if err != nil && !errors.Is(err, syscall.ESRCH) {
		_ = syscall.Kill(childPID, s)
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: strata-init --username <name> --uid <uid> [--hostname <host>] [--stop-grace 5s] [-- cmd args...]")
	_, _ = fmt.Fprintln(w, "       strata-init [--version|--help]")
}
