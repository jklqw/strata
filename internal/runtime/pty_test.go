//go:build linux

package runtime

import (
	"errors"
	"os"
	"syscall"
	"testing"
)

func TestSignalProcessVerifiedSafetyNegatives(t *testing.T) {
	t.Parallel()

	self := os.Getpid()
	// Refuses PID <= 1.
	if err := signalProcessVerified(1, self, false, syscall.SIGTERM); !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("expected ErrInvalid for pid 1, got %v", err)
	}
	// Refuses signalling initPID itself.
	if err := signalProcessVerified(self, self, false, syscall.SIGTERM); !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("expected ErrInvalid when targetPID == initPID, got %v", err)
	}
	// Refuses bogus/non-existent PID.
	if err := signalProcessVerified(9999999, self, false, syscall.SIGTERM); err == nil {
		t.Fatal("expected error for non-existent targetPID")
	}
}
