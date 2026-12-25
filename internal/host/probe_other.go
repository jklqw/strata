//go:build !linux

package host

import (
	"context"
	"os"
	"runtime"

	"github.com/jklqw/strata/internal/config"
)

// ProbeResources returns zeroed capacity metrics on non-Linux hosts.
func ProbeResources(_ *config.Config) (memTotalMB, diskTotalMB, diskFreeMB int64) {
	return 0, 0, 0
}

// CheckHost returns a host report indicating Strata daemon capabilities require Linux.
func CheckHost(_ context.Context, cfg *config.Config) (Report, error) {
	if cfg == nil {
		cfg = config.Default()
	}
	hn, _ := os.Hostname()
	return Evaluate(cfg, Snapshot{
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Hostname:      hn,
		KernelRelease: runtime.GOOS,
		CPUCores:      runtime.NumCPU(),
	}), nil
}
