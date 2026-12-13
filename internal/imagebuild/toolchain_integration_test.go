//go:build integration && linux

package imagebuild

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/testharness"
)

type builtToolchain struct {
	Name       string
	Recipe     Recipe
	DiffDir    string
	VerifyCmd  string
	ExpectSubs []string
}

func TestToolchainComposabilityMatrixLiveVM(t *testing.T) {
	requirePrivilegedVM(t)
	h := testharness.Require(t)

	baseRes, ls, _, _ := ensureSharedUbuntu2404Base(t)
	baseDiff, err := ls.DiffDir(baseRes.Layer.Digest)
	if err != nil {
		t.Fatalf("DiffDir(base): %v", err)
	}

	b, err := NewBuilder(BuilderOptions{
		LayerStore: ls,
		TmpDir:     filepath.Join(filepath.Dir(ls.LayersDir()), "tmp"),
	})
	if err != nil {
		t.Fatalf("NewBuilder: %v", err)
	}

	specs := []struct {
		file string
		cmd  string
		subs []string
	}{
		{
			file: "go.yaml",
			cmd:  "go version",
			subs: []string{"go1.27.4"},
		},
		{
			file: "node-lts.yaml",
			cmd:  "node --version && npm --version",
			subs: []string{"v24.22.3"},
		},
		{
			file: "python-3.12.yaml",
			cmd:  "python3 --version && uv --version",
			subs: []string{"Python 3.12.16", "uv 0.13.10"},
		},
		{
			file: "jdk-21.yaml",
			cmd:  "java -version && javac -version",
			subs: []string{"21.0.13", "javac 21.0.13"},
		},
		{
			file: "rust.yaml",
			cmd:  "rustc --version && cargo --version",
			subs: []string{"rustc 1.100.1", "cargo 1.100.1"},
		},
	}

	ctx := t.Context()
	force := os.Getenv("STRATA_ITEST_FORCE_REBUILD") == "1"
	built := make([]builtToolchain, 0, len(specs))

	for _, sp := range specs {
		recipePath := filepath.Join("..", "..", "images", "toolchains", sp.file)
		recipe, err := LoadRecipe(recipePath)
		if err != nil {
			t.Fatalf("LoadRecipe(%s): %v", recipePath, err)
		}
		res, err := b.Build(ctx, recipe, BuildOptions{ForceRebuild: force})
		if err != nil {
			t.Fatalf("BuildToolchain(%s): %v", recipe.Name, err)
		}
		if res.Layer.Kind != layers.KindToolchain {
			t.Fatalf("%s: layer kind = %q, want toolchain", recipe.Name, res.Layer.Kind)
		}
		if _, err := ls.VerifyFull(ctx, res.Layer.Digest); err != nil {
			t.Fatalf("%s: VerifyFull(%s): %v", recipe.Name, res.Layer.Digest, err)
		}

		diffDir, err := ls.DiffDir(res.Layer.Digest)
		if err != nil {
			t.Fatalf("%s: DiffDir: %v", recipe.Name, err)
		}
		info, err := os.Stat(diffDir)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o555 {
			t.Fatalf("%s: sealed diff mode = %o, want 0555", recipe.Name, info.Mode().Perm())
		}
		sysStat := info.Sys().(*syscall.Stat_t)
		if sysStat.Uid != 0 || sysStat.Gid != 0 {
			t.Fatalf("%s: owner = %d:%d, want 0:0", recipe.Name, sysStat.Uid, sysStat.Gid)
		}
		if _, err := os.Lstat(filepath.Join(diffDir, "var", "lib", "dpkg")); !os.IsNotExist(err) {
			t.Fatalf("%s: unexpected var/lib/dpkg inside toolchain layer", recipe.Name)
		}
		if _, err := os.Stat(filepath.Join(diffDir, "etc", "profile.d", recipe.Toolchain.ProfileDName)); err != nil {
			t.Fatalf("%s: missing profile.d script: %v", recipe.Name, err)
		}

		built = append(built, builtToolchain{
			Name:       recipe.Name,
			Recipe:     recipe,
			DiffDir:    diffDir,
			VerifyCmd:  sp.cmd,
			ExpectSubs: sp.subs,
		})
	}

	workRoot, err := os.MkdirTemp("/var/lib/strata", "strata-s026-matrix-*")
	if err != nil {
		workRoot = t.TempDir()
	} else {
		_ = os.Chmod(workRoot, 0o755)
		t.Cleanup(func() {
			_ = exec.CommandContext(context.Background(), "chmod", "-R", "u+rwX", workRoot).Run()
			_ = os.RemoveAll(workRoot)
		})
	}

	verifyCombo := func(label string, subset []builtToolchain) {
		t.Run(label, func(t *testing.T) {
			caseDir := filepath.Join(workRoot, strings.ReplaceAll(label, "+", "_"))
			upper := filepath.Join(caseDir, "upper")
			work := filepath.Join(caseDir, "work")
			merged := filepath.Join(caseDir, "merged")
			for _, d := range []string{upper, work, merged} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}

			// Stack toolchains over base (most specific left, base last).
			lowerParts := make([]string, 0, len(subset)+1)
			for i := len(subset) - 1; i >= 0; i-- {
				lowerParts = append(lowerParts, subset[i].DiffDir)
			}
			lowerParts = append(lowerParts, baseDiff)
			mountOverlay(t, strings.Join(lowerParts, ":"), upper, work, merged)

			procDir := filepath.Join(merged, "proc")
			if out, err := exec.CommandContext(t.Context(), "mount", "-t", "proc", "proc", procDir).CombinedOutput(); err != nil {
				t.Fatalf("mount proc on %s: %v: %s", procDir, err, string(out))
			}
			t.Cleanup(func() {
				_ = exec.CommandContext(context.Background(), "umount", "-l", procDir).Run()
			})

			cmds := make([]string, 0, len(subset))
			var wantSubs []string
			for _, tc := range subset {
				cmds = append(cmds, tc.VerifyCmd)
				wantSubs = append(wantSubs, tc.ExpectSubs...)
			}
			joined := strings.Join(cmds, " && ")
			out, err := exec.CommandContext(t.Context(), "chroot", merged, "/bin/bash", "-lc", joined).CombinedOutput()
			if err != nil {
				t.Fatalf("combo %s command %q failed: %v\noutput:\n%s", label, joined, err, string(out))
			}
			for _, sub := range wantSubs {
				if !strings.Contains(string(out), sub) {
					t.Fatalf("combo %s output missing %q:\n%s", label, sub, string(out))
				}
			}

			unmountTargetNow(t, procDir)
			unmountTargetNow(t, merged)
		})
	}

	// 1. Every single toolchain over base (5 combinations).
	for _, tc := range built {
		verifyCombo("single_"+tc.Name, []builtToolchain{tc})
	}

	// 2. Every unordered pair over base (10 combinations).
	for i := 0; i < len(built); i++ {
		for j := i + 1; j < len(built); j++ {
			verifyCombo(fmt.Sprintf("pair_%s+%s", built[i].Name, built[j].Name), []builtToolchain{built[i], built[j]})
		}
	}

	// 3. Full set of all 5 toolchains stacked together over base.
	verifyCombo("full_stack", built)

	// 4. Full stack via 6 idmapped bind mounts (0:200000:65536) + crun userns container.
	t.Run("full_stack_idmapped_crun", func(t *testing.T) {
		crunDir := filepath.Join(workRoot, "crun-full")
		idmapDirs := make([]string, 0, len(built)+1)
		for i := len(built) - 1; i >= 0; i-- {
			dst := filepath.Join(crunDir, "idmap-"+built[i].Name)
			if err := os.MkdirAll(dst, 0o755); err != nil {
				t.Fatal(err)
			}
			mountIDMapBind(t, built[i].DiffDir, dst, "0:200000:65536")
			idmapDirs = append(idmapDirs, dst)
		}
		baseIDMap := filepath.Join(crunDir, "idmap-base")
		if err := os.MkdirAll(baseIDMap, 0o755); err != nil {
			t.Fatal(err)
		}
		mountIDMapBind(t, baseDiff, baseIDMap, "0:200000:65536")
		idmapDirs = append(idmapDirs, baseIDMap)

		sbxUpper := filepath.Join(crunDir, "upper")
		sbxWork := filepath.Join(crunDir, "work")
		sbxMerged := filepath.Join(crunDir, "merged")
		bundleDir := filepath.Join(crunDir, "bundle")
		crunRoot := filepath.Join(crunDir, "crun-root")
		for _, d := range []string{sbxUpper, sbxWork, sbxMerged, bundleDir, crunRoot} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chown(sbxUpper, 200000, 200000); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(sbxWork, 200000, 200000); err != nil {
			t.Fatal(err)
		}
		mountOverlay(t, strings.Join(idmapDirs, ":"), sbxUpper, sbxWork, sbxMerged)

		hostsFile := filepath.Join(crunDir, "hosts")
		if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n127.0.1.1 s026-crun\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		allCmd := "go version && node --version && npm --version && python3 --version && uv --version && java -version && javac -version && rustc --version && cargo --version"
		writeSmokeOCIBundle(t, bundleDir, sbxMerged, hostsFile, 200000, []string{
			"/bin/bash", "-lc", allCmd,
		})

		ctrID := "strata-s026-full"
		t.Cleanup(func() {
			_ = exec.CommandContext(context.Background(), "crun", "--root", crunRoot, "delete", "-f", ctrID).Run()
		})
		out, err := exec.CommandContext(t.Context(), "crun", "--root", crunRoot, "run", "--bundle", bundleDir, ctrID).CombinedOutput()
		if err != nil {
			t.Fatalf("crun full-stack run failed: %v\noutput:\n%s", err, string(out))
		}
		for _, tc := range built {
			for _, sub := range tc.ExpectSubs {
				if !strings.Contains(string(out), sub) {
					t.Fatalf("crun full-stack output missing %q for %s:\n%s", sub, tc.Name, string(out))
				}
			}
		}
		_ = exec.CommandContext(ctx, "crun", "--root", crunRoot, "delete", "-f", ctrID).Run()

		unmountTargetNow(t, sbxMerged)
		for _, d := range idmapDirs {
			unmountTargetNow(t, d)
		}
	})

	h.AssertClean(t)
}
