//go:build unix

package runtime

import (
	"os"
	"os/exec"
	"syscall"
)

func configureChildProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func killProcessGroup(proc *os.Process) error {
	if proc == nil || proc.Pid <= 0 {
		return nil
	}
	// Negative PID signals the entire child process group so runtime timeouts leave zero orphans.
	if err := syscall.Kill(-proc.Pid, syscall.SIGKILL); err == nil {
		return nil
	}
	return proc.Kill()
}
