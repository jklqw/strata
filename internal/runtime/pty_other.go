//go:build !linux

package runtime

import (
	"context"
	"fmt"
	"syscall"
)

// ExecPTY is unsupported on non-Linux hosts.
func (d *CrunRuncDriver) ExecPTY(_ context.Context, _ PTYOptions) (PTYSession, error) {
	return nil, fmt.Errorf("interactive PTY exec requires Linux: %w", syscall.ENOSYS)
}
