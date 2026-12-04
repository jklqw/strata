//go:build !linux

package runtime

import "syscall"

func killExecTree(_, _ int) {}

func signalProcessVerified(_, _ int, _ bool, _ syscall.Signal) error {
	return syscall.ENOSYS
}
