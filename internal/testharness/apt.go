package testharness

import (
	"context"
	"fmt"
	"strings"
)

// DefaultAptTimeoutS is the minimum exec timeout used for in-sandbox apt-get operations.
const DefaultAptTimeoutS = 300

// ExecRequestFunc runs one command inside a guest sandbox without host shell interpretation.
type ExecRequestFunc func(ctx context.Context, user string, timeoutS int, cmd []string) (exitCode int, stdout, stderr []byte, err error)

// InstallAptPackages runs apt-get update + apt-get install inside a sandbox over IPv4
// with explicit retries and DefaultAptTimeoutS.
func InstallAptPackages(ctx context.Context, execFn ExecRequestFunc, packages ...string) error {
	if execFn == nil {
		return fmt.Errorf("testharness: execFn is required")
	}
	if len(packages) == 0 {
		return nil
	}
	for _, pkg := range packages {
		if strings.TrimSpace(pkg) == "" || strings.HasPrefix(pkg, "-") {
			return fmt.Errorf("testharness: invalid apt package name %q", pkg)
		}
	}

	updateCmd := []string{
		"/usr/bin/env", "DEBIAN_FRONTEND=noninteractive",
		"/usr/bin/apt-get", "-o", "Acquire::ForceIPv4=true", "-o", "Acquire::Retries=3",
		"update", "-qq",
	}
	if code, out, errOut, err := execFn(ctx, "root", DefaultAptTimeoutS, updateCmd); err != nil || code != 0 {
		if err != nil {
			return fmt.Errorf("apt-get update failed (exit=%d err=%w): stdout=%q stderr=%q", code, err, string(out), string(errOut))
		}
		return fmt.Errorf("apt-get update failed (exit=%d): stdout=%q stderr=%q", code, string(out), string(errOut))
	}

	installCmd := make([]string, 0, 10+len(packages))
	installCmd = append(installCmd,
		"/usr/bin/env", "DEBIAN_FRONTEND=noninteractive",
		"/usr/bin/apt-get", "-o", "Acquire::ForceIPv4=true", "-o", "Acquire::Retries=3",
		"install", "-y", "-qq", "--no-install-recommends",
	)
	installCmd = append(installCmd, packages...)
	if code, out, errOut, err := execFn(ctx, "root", DefaultAptTimeoutS, installCmd); err != nil || code != 0 {
		if err != nil {
			return fmt.Errorf("apt-get install %v failed (exit=%d err=%w): stdout=%q stderr=%q", packages, code, err, string(out), string(errOut))
		}
		return fmt.Errorf("apt-get install %v failed (exit=%d): stdout=%q stderr=%q", packages, code, string(out), string(errOut))
	}
	return nil
}
