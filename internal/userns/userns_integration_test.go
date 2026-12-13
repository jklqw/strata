//go:build integration && linux

package userns_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/userns"
)

func TestUsernsPoolAndLiveProcMappingVM(t *testing.T) {
	h := testharness.Require(t)
	ctx := context.Background()

	workRoot := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(workRoot, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	pool, err := userns.NewPool(userns.PoolOptions{
		DB:           st,
		Pool:         config.Default().Userns.Pool,
		SandboxesDir: filepath.Join(workRoot, "sandboxes"),
	})
	if err != nil {
		t.Fatal(err)
	}

	slot, uidBase, err := pool.Allocate(ctx, "sb_vm_userns")
	if err != nil {
		t.Fatalf("Allocate failed: %v", err)
	}
	if slot != 0 || uidBase < 200000 {
		t.Fatalf("unexpected allocation slot=%d uidBase=%d", slot, uidBase)
	}

	// Verify allocated uidBase does not overlap /etc/subuid or /etc/subgid on the VM.
	for _, sysFile := range []string{"/etc/subuid", "/etc/subgid"} {
		ranges, rErr := userns.ParseSubIDFile(sysFile)
		if rErr != nil && !os.IsNotExist(rErr) {
			t.Fatal(rErr)
		}
		cand := userns.IDRange{Start: uint64(uidBase), End: uint64(uidBase) + 65536}
		for _, r := range ranges {
			if cand.Overlaps(r) {
				t.Fatalf("allocated range %+v overlaps host %s range %+v", cand, sysFile, r)
			}
		}
	}

	// Spawn an unshared userns child paused until WriteProcIDMaps populates uid_map/gid_map.
	// Use /tmp directly (0777) rather than t.TempDir() whose parent dir is mode 0700 root:root,
	// so the mapped uidBase child can traverse and write outFile after os.setuid(0).
	syncDir, err := os.MkdirTemp("", "strata-userns-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(syncDir) })
	if err := os.Chmod(syncDir, 0o777); err != nil {
		t.Fatal(err)
	}
	enteredFile := filepath.Join(syncDir, "entered")
	readyFile := filepath.Join(syncDir, "go")
	outFile := filepath.Join(syncDir, "mapped-file")

	// Child starts with host root caps, enters a fresh user namespace via os.unshare(CLONE_NEWUSER)
	// without subsequent execve (preserving userns CAP_SETUID/CAP_SETGID), waits for root parent
	// WriteProcIDMaps, then switches to mapped root (uid=0, gid=0) and creates outFile.
	pyCode := fmt.Sprintf(`
import os, time
os.unshare(os.CLONE_NEWUSER)
open(%q, "w").close()
while not os.path.exists(%q):
    time.sleep(0.01)
os.setgid(0)
os.setuid(0)
uid_map = " ".join(open("/proc/self/uid_map").read().split())
with open(%q, "w") as f:
    f.write(f"uid={os.getuid()} gid={os.getgid()} map={uid_map}\n")
`, enteredFile, readyFile, outFile)

	var childBuf bytes.Buffer
	cmd := exec.CommandContext(ctx, "python3", "-c", pyCode)
	cmd.Stdout = &childBuf
	cmd.Stderr = &childBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})

	// Wait for child to enter CLONE_NEWUSER.
	entered := false
	for i := 0; i < 40; i++ {
		if _, statErr := os.Stat(enteredFile); statErr == nil {
			entered = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !entered {
		t.Fatalf("timed out waiting for child to enter CLONE_NEWUSER (output: %s)", childBuf.String())
	}

	if mapErr := userns.WriteProcIDMaps(cmd.Process.Pid, uidBase, 65536); mapErr != nil {
		t.Fatalf("WriteProcIDMaps failed: %v", mapErr)
	}
	if err := os.WriteFile(readyFile, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child failed: %v (output: %s)", err, childBuf.String())
	}

	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.TrimSpace(string(raw))
	wantPrefix := fmt.Sprintf("uid=0 gid=0 map=0 %d 65536", uidBase)
	if text != wantPrefix {
		t.Fatalf("child view = %q, want %q", text, wantPrefix)
	}

	// Verify file created by child root inside userns is owned by host uidBase!
	fi, err := os.Stat(outFile)
	if err != nil {
		t.Fatal(err)
	}
	stStat := fi.Sys().(*syscall.Stat_t)
	if stStat.Uid != uidBase || stStat.Gid != uidBase {
		t.Fatalf("mapped file host uid:gid = %d:%d, want %d:%d", stStat.Uid, stStat.Gid, uidBase, uidBase)
	}

	if err := pool.Release(ctx, "sb_vm_userns"); err != nil {
		t.Fatal(err)
	}
	h.AssertClean(t)
}
