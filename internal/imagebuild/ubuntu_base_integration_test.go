//go:build integration && linux

package imagebuild

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/testharness"
)

func TestUbuntu2404BaseRecipeLiveVM(t *testing.T) {
	requirePrivilegedVM(t)
	h := testharness.Require(t)

	res, ls, _, _ := ensureSharedUbuntu2404Base(t)
	if res.Image == nil || res.Image.Name != "ubuntu-24.04" || res.Image.Version != "1.0.1" {
		t.Fatalf("unexpected image manifest: %+v", res.Image)
	}
	if res.Layer.Kind != layers.KindBase {
		t.Fatalf("layer kind = %q, want base", res.Layer.Kind)
	}
	if res.Layer.SBOM.Format != "dpkg-query" {
		t.Fatalf("SBOM format = %q, want dpkg-query", res.Layer.SBOM.Format)
	}

	// 1. Verify all 28 section-8 + apt packages exist in the recorded dpkg SBOM.
	pkgNames := make([]string, 0, len(res.Layer.SBOM.Packages))
	for _, p := range res.Layer.SBOM.Packages {
		pkgNames = append(pkgNames, p.Name)
	}
	requiredPackages := []string{
		"apt", "gpgv", "ubuntu-keyring",
		"build-essential", "git", "curl", "wget", "ca-certificates",
		"openssh-client", "sudo", "nano", "vim-tiny", "tmux",
		"htop", "jq", "ripgrep", "unzip", "zip",
		"less", "locales", "tzdata", "procps", "iproute2",
		"iputils-ping", "dnsutils", "net-tools", "python3", "man-db",
	}
	for _, wantPkg := range requiredPackages {
		if !slices.Contains(pkgNames, wantPkg) {
			t.Fatalf("ubuntu-24.04 SBOM missing required section-8 package %q (got %d pkgs)", wantPkg, len(pkgNames))
		}
	}

	// 2. Verify layer on disk is real root-owned (0:0), sealed immutable (0555), and ping has no fcaps.
	diffDir, err := ls.DiffDir(res.Layer.Digest)
	if err != nil {
		t.Fatalf("DiffDir(%s): %v", res.Layer.Digest, err)
	}
	for _, checkPath := range []string{diffDir, filepath.Join(diffDir, "usr", "bin", "ping"), filepath.Join(diffDir, "sbin", "strata-init")} {
		st, err := os.Stat(checkPath)
		if err != nil {
			t.Fatalf("stat %s: %v", checkPath, err)
		}
		sysStat, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatalf("unexpected stat type for %s", checkPath)
		}
		if sysStat.Uid != 0 || sysStat.Gid != 0 {
			t.Fatalf("%s owner = %d:%d, want 0:0 (real root on disk)", checkPath, sysStat.Uid, sysStat.Gid)
		}
	}
	diffInfo, err := os.Stat(diffDir)
	if err != nil {
		t.Fatal(err)
	}
	if diffInfo.Mode().Perm() != 0o555 {
		t.Fatalf("sealed diff mode = %o, want 0555", diffInfo.Mode().Perm())
	}
	pingPath := filepath.Join(diffDir, "usr", "bin", "ping")
	if _, err := unix.Lgetxattr(pingPath, "security.capability", nil); !errors.Is(err, unix.ENODATA) {
		t.Fatalf("expected security.capability ENODATA on %s, got %v", pingPath, err)
	}
	if _, err := ls.VerifyFull(t.Context(), res.Layer.Digest); err != nil {
		t.Fatalf("VerifyFull(%s): %v", res.Layer.Digest, err)
	}

	// 3. Plain host OverlayFS + chroot smoke test: binaries, apt-get, C.UTF-8 locale, strata-init, and sudo with generated /etc/hosts.
	workRoot, err := os.MkdirTemp("/var/lib/strata", "strata-s025-smoke-*")
	if err != nil {
		workRoot = t.TempDir()
	} else {
		_ = os.Chmod(workRoot, 0o755)
		t.Cleanup(func() {
			_ = exec.CommandContext(context.Background(), "chmod", "-R", "u+rwX", workRoot).Run()
			_ = os.RemoveAll(workRoot)
		})
	}

	chrootUpper := filepath.Join(workRoot, "chroot-upper")
	chrootWork := filepath.Join(workRoot, "chroot-work")
	chrootMerged := filepath.Join(workRoot, "chroot-merged")
	for _, d := range []string{chrootUpper, chrootWork, chrootMerged} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mountOverlay(t, diffDir, chrootUpper, chrootWork, chrootMerged)

	chrootCmd := exec.CommandContext(t.Context(), "chroot", chrootMerged, "/bin/sh", "-ec", `
		/sbin/strata-init --version
		cat /etc/default/locale
		apt-get --version
		test -f /usr/share/keyrings/ubuntu-archive-keyring.gpg
		test -f /etc/apt/sources.list
		gcc --version
		git --version
		curl --version
		python3 --version
		jq --version
		rg --version
		ping -V
	`)
	out, err := chrootCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("chroot smoke failed: %v\noutput:\n%s", err, string(out))
	}
	for _, want := range []string{"strata-init", "LANG=C.UTF-8", "apt ", "git version", "Python 3.", "jq-", "ripgrep", "iputils"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("chroot smoke output missing %q:\n%s", want, string(out))
		}
	}

	// 4. Built base layer fixture under kernel idmapped bind mount (ADR-0003) + crun userns smoke.
	idmapLower := filepath.Join(workRoot, "idmap-lower")
	sbxUpper := filepath.Join(workRoot, "sbx-upper")
	sbxWork := filepath.Join(workRoot, "sbx-work")
	sbxMerged := filepath.Join(workRoot, "sbx-merged")
	bundleDir := filepath.Join(workRoot, "bundle")
	crunRoot := filepath.Join(workRoot, "crun-root")
	for _, d := range []string{idmapLower, sbxUpper, sbxWork, sbxMerged, bundleDir, crunRoot} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mountIDMapBind(t, diffDir, idmapLower, "0:200000:65536")

	idmappedInit := filepath.Join(idmapLower, "sbin", "strata-init")
	idInfo, err := os.Stat(idmappedInit)
	if err != nil {
		t.Fatalf("stat idmapped %s: %v", idmappedInit, err)
	}
	idSys := idInfo.Sys().(*syscall.Stat_t)
	if idSys.Uid != 200000 || idSys.Gid != 200000 {
		t.Fatalf("idmapped strata-init owner = %d:%d, want 200000:200000", idSys.Uid, idSys.Gid)
	}

	if err := os.Chown(sbxUpper, 200000, 200000); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(sbxWork, 200000, 200000); err != nil {
		t.Fatal(err)
	}
	mountOverlay(t, idmapLower, sbxUpper, sbxWork, sbxMerged)

	hostsFile := filepath.Join(workRoot, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n127.0.1.1 s025-crun\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeSmokeOCIBundle(t, bundleDir, sbxMerged, hostsFile, 200000, []string{
		"/bin/sh", "-euxc",
		`/sbin/strata-init --version && test "$(id -u)" = "0" && useradd -m -u 10000 -s /bin/bash alice && printf "alice ALL=(ALL) NOPASSWD:ALL\n" > /etc/sudoers.d/strata-alice && chmod 0440 /etc/sudoers.d/strata-alice && su - alice -c "sudo -n id" | grep -q "uid=0(root)"`,
	})

	ctrID := "strata-s025-smoke"
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "crun", "--root", crunRoot, "delete", "-f", ctrID).Run()
	})
	crunOut, err := exec.CommandContext(t.Context(), "crun", "--root", crunRoot, "run", "--bundle", bundleDir, ctrID).CombinedOutput()
	if err != nil {
		t.Fatalf("crun smoke over idmapped ubuntu-24.04 failed: %v\noutput:\n%s", err, string(crunOut))
	}
	if strings.Contains(string(crunOut), "unable to resolve host") {
		t.Fatalf("unexpected sudo warning under crun with bind-mounted /etc/hosts:\n%s", string(crunOut))
	}
	_ = exec.CommandContext(context.Background(), "crun", "--root", crunRoot, "delete", "-f", ctrID).Run()

	// Ensure overlay & idmap mounts detach cleanly before leak check runs.
	unmountTargetNow(t, sbxMerged)
	unmountTargetNow(t, idmapLower)
	unmountTargetNow(t, chrootMerged)
	h.AssertClean(t)
}

func mountOverlay(t *testing.T, lowerDirs, upperDir, workDir, targetDir string) {
	t.Helper()
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,redirect_dir=off,metacopy=off,index=off,xino=off", lowerDirs, upperDir, workDir)
	out, err := exec.CommandContext(t.Context(), "mount", "-t", "overlay", "overlay", "-o", opts, targetDir).CombinedOutput()
	if err != nil {
		t.Fatalf("mount overlay onto %s: %v: %s", targetDir, err, string(out))
	}
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "umount", "-l", targetDir).Run()
	})
}

func mountIDMapBind(t *testing.T, srcDir, dstDir, idmap string) {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "mount", "--bind", "-o", "X-mount.idmap="+idmap, srcDir, dstDir).CombinedOutput()
	if err != nil {
		t.Fatalf("mount --bind X-mount.idmap=%s %s -> %s: %v: %s", idmap, srcDir, dstDir, err, string(out))
	}
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "umount", "-l", dstDir).Run()
	})
}

func unmountTargetNow(t *testing.T, targetDir string) {
	t.Helper()
	var lastOut []byte
	var lastErr error
	for attempt := 0; attempt < 10; attempt++ {
		mounted, err := isMounted(targetDir)
		if err != nil || !mounted {
			return
		}
		lastOut, lastErr = exec.CommandContext(t.Context(), "umount", targetDir).CombinedOutput()
		if lastErr == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	if mounted, err := isMounted(targetDir); err == nil && mounted {
		t.Fatalf("unmount %s: %v: %s", targetDir, lastErr, string(lastOut))
	}
}

func writeSmokeOCIBundle(t *testing.T, bundleDir, rootfsDir, hostsFile string, uidBase uint32, args []string) {
	t.Helper()
	caps := []string{
		"CAP_CHOWN",
		"CAP_DAC_OVERRIDE",
		"CAP_FSETID",
		"CAP_FOWNER",
		"CAP_KILL",
		"CAP_SETGID",
		"CAP_SETUID",
		"CAP_SETPCAP",
		"CAP_NET_BIND_SERVICE",
		"CAP_SYS_CHROOT",
	}
	spec := map[string]any{
		"ociVersion": "1.0.2",
		"hostname":   "s025-crun",
		"root": map[string]any{
			"path":     rootfsDir,
			"readonly": false,
		},
		"process": map[string]any{
			"terminal":        false,
			"user":            map[string]any{"uid": 0, "gid": 0},
			"args":            args,
			"env":             []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"},
			"cwd":             "/",
			"noNewPrivileges": false,
			"capabilities": map[string]any{
				"bounding":  caps,
				"effective": caps,
				"permitted": caps,
				"ambient":   caps,
			},
		},
		"mounts": []map[string]any{
			{"destination": "/proc", "type": "proc", "source": "proc"},
			{"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
			{"destination": "/dev/pts", "type": "devpts", "source": "devpts", "options": []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"}},
			{"destination": "/dev/shm", "type": "tmpfs", "source": "tmpfs", "options": []string{"nosuid", "noexec", "nodev", "mode=1777", "size=65536k"}},
			{"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": []string{"nosuid", "nodev", "mode=1777", "size=67108864"}},
			{"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": []string{"nosuid", "noexec", "nodev", "ro"}},
			{"destination": "/etc/hosts", "type": "bind", "source": hostsFile, "options": []string{"rbind", "ro"}},
		},
		"linux": map[string]any{
			"uidMappings": []map[string]any{{"containerID": 0, "hostID": uidBase, "size": 65536}},
			"gidMappings": []map[string]any{{"containerID": 0, "hostID": uidBase, "size": 65536}},
			"namespaces": []map[string]any{
				{"type": "pid"},
				{"type": "ipc"},
				{"type": "uts"},
				{"type": "mount"},
				{"type": "user"},
				{"type": "network"},
			},
		},
	}
	raw, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "config.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}
