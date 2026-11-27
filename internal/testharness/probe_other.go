//go:build !linux

package testharness

import (
	"context"
	"errors"
)

// ProbeHost is unsupported on non-Linux hosts because the privileged integration harness targets Linux.
func ProbeHost(context.Context, Options) (Snapshot, error) {
	return Snapshot{}, errors.New("testharness host probe requires Linux")
}
