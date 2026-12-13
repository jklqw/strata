//go:build windows

package runtime

import (
	"os"
	"os/exec"
)

func configureChildProcessGroup(_ *exec.Cmd) {}

func killProcessGroup(proc *os.Process) error {
	if proc == nil {
		return nil
	}
	return proc.Kill()
}
