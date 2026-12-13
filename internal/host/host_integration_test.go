//go:build integration

package host

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/config"
)

func TestHostCapabilitiesLiveVM(t *testing.T) {
	if os.Getenv("STRATA_ITEST") != "1" {
		t.Skip("set STRATA_ITEST=1 inside privileged Linux VM to run host probe integration test")
	}

	cfg := config.Default()
	if dataDir := os.Getenv("STRATA_DATA_DIR"); dataDir != "" {
		cfg.DataDir = dataDir
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	rep, err := CheckHost(ctx, cfg)
	if err != nil {
		t.Fatalf("CheckHost: %v", err)
	}
	t.Logf("host=%s kernel=%s driver=%s quota=%s passed=%t", rep.Hostname, rep.Kernel, rep.Driver, rep.QuotaMode, rep.ChecksPassed)
	for _, c := range rep.Checks {
		t.Logf("  [%s] %s: %s", c.Status, c.Name, c.Message)
	}
	if !rep.ChecksPassed {
		t.Fatalf("expected VM host checks to pass, got failures")
	}

	enc, ok := checkByName(rep, "storage_encryption")
	if !ok {
		t.Fatal("missing storage_encryption check")
	}
	if enc.Status != StatusWarn {
		t.Logf("note: storage_encryption status on VM is %s (%s)", enc.Status, enc.Message)
	}
}
