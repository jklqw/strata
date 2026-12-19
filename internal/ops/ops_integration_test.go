//go:build integration

package ops

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/pkg/client"
)

const (
	opsProjIDBase = 265000
	opsBaseCache  = "/var/lib/strata/cache/itest-ubuntu2404"
)

// TestOps50SandboxChurnSoakVM runs 50 sandbox lifecycle cycles in bounded waves
// (10 waves x 5 sandboxes) and asserts zero leaks on cleanup via testharness.
func TestOps50SandboxChurnSoakVM(t *testing.T) {
	h := testharness.Require(t)
	if _, err := os.Stat(filepath.Join(opsBaseCache, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached base image missing at %s: %v", opsBaseCache, err)
	}
	sock := os.Getenv("STRATA_OPS_TEST_SOCK")
	if sock == "" {
		t.Skip("set STRATA_OPS_TEST_SOCK to run against a live stratad instance (distinct proj_id_base=265000)")
	}
	_ = opsProjIDBase

	cl, err := client.New(client.Options{Host: "unix://" + sock, Timeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	ctx := context.Background()

	const waves = 10
	const width = 5
	for w := 0; w < waves; w++ {
		ids := make([]string, 0, width)
		for i := 0; i < width; i++ {
			name := fmt.Sprintf("soak-w%d-s%d", w, i)
			sb, cErr := cl.CreateSandbox(ctx, client.CreateSandboxRequest{
				OwnerID:  "ops-soak-owner",
				Name:     name,
				Username: "alice",
				Image:    "ubuntu-24.04@1.0.1",
				Limits: &client.SandboxLimits{
					MemoryMB:  256,
					CPUMillis: 250,
					PIDs:      128,
					DiskMB:    256,
				},
			})
			if cErr != nil {
				t.Fatalf("wave %d create %s: %v", w, name, cErr)
			}
			ids = append(ids, sb.ID)
			if _, sErr := cl.StartSandbox(ctx, sb.ID); sErr != nil {
				t.Fatalf("wave %d start %s: %v", w, sb.ID, sErr)
			}
		}
		// Sample stats across the wave.
		if _, stErr := cl.ListStats(ctx, "ops-soak-owner"); stErr != nil {
			t.Fatalf("wave %d ListStats: %v", w, stErr)
		}
		for _, id := range ids {
			if _, spErr := cl.StopSandbox(ctx, id); spErr != nil {
				t.Fatalf("wave %d stop %s: %v", w, id, spErr)
			}
			if _, rmErr := cl.DeleteSandbox(ctx, id, true); rmErr != nil {
				t.Fatalf("wave %d purge %s: %v", w, id, rmErr)
			}
		}
	}
	h.AssertClean(t)
}
