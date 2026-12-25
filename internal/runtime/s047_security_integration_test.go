//go:build integration

package runtime_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/cgroup"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	strataexec "github.com/jklqw/strata/internal/exec"
	stratahome "github.com/jklqw/strata/internal/home"
	"github.com/jklqw/strata/internal/host"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	stratalog "github.com/jklqw/strata/internal/log"
	"github.com/jklqw/strata/internal/logs"
	stratanet "github.com/jklqw/strata/internal/net"
	"github.com/jklqw/strata/internal/nft"
	"github.com/jklqw/strata/internal/overlay"
	strataports "github.com/jklqw/strata/internal/ports"
	stratapty "github.com/jklqw/strata/internal/pty"
	"github.com/jklqw/strata/internal/quota"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/userns"
	"github.com/jklqw/strata/pkg/client"
)

const s047ProbeSource = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static void print_res(const char *tag, int ok, int err) {
	printf("%s ok=%d errno=%d (%s)\n", tag, ok, err, strerror(err));
}

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	const char *op = argv[1];

	if (strcmp(op, "mount") == 0) {
		int rc = mount("tmpfs", "/tmp", "tmpfs", 0, NULL);
		print_res("mount", rc == 0, errno);
		int rc2 = umount2("/", MNT_DETACH);
		print_res("umount2", rc2 == 0, errno);
		return (rc == 0 || rc2 == 0) ? 10 : 0;
	}
	if (strcmp(op, "unshare_setns") == 0) {
		int rc = unshare(CLONE_NEWUSER);
		print_res("unshare_user", rc == 0, errno);
		int fd = open("/proc/1/ns/mnt", O_RDONLY);
		int rc2 = syscall(SYS_setns, fd >= 0 ? fd : -1, 0);
		int e2 = errno;
		if (fd >= 0) close(fd);
		print_res("setns", rc2 == 0, e2);
		int rc3 = unshare(CLONE_NEWNET);
		print_res("unshare_net", rc3 == 0, errno);
		return (rc == 0 || rc2 == 0 || rc3 == 0) ? 10 : 0;
	}
	if (strcmp(op, "nested_userns_clone") == 0) {
		struct clone_args cl = {0};
		cl.flags = CLONE_NEWUSER;
		cl.exit_signal = SIGCHLD;
		long pid = syscall(SYS_clone3, &cl, sizeof(cl));
		int e1 = errno;
		if (pid > 0) {
			waitpid((pid_t)pid, NULL, 0);
			print_res("clone3_userns", 1, 0);
			return 10;
		}
		if (pid == 0) _exit(0);
		print_res("clone3_userns", 0, e1);

		long pid2 = syscall(SYS_clone, (unsigned long)(CLONE_NEWUSER | SIGCHLD), 0, NULL, NULL, 0);
		int e2 = errno;
		if (pid2 > 0) {
			waitpid((pid_t)pid2, NULL, 0);
			print_res("clone_userns", 1, 0);
			return 10;
		}
		if (pid2 == 0) _exit(0);
		print_res("clone_userns", 0, e2);
		return 0;
	}
	if (strcmp(op, "ptrace_foreign") == 0) {
		long host_pid = argc > 2 ? atol(argv[2]) : 1;
		long r1 = ptrace(PTRACE_ATTACH, (pid_t)host_pid, NULL, NULL);
		int e1 = errno;
		if (r1 == 0) ptrace(PTRACE_DETACH, (pid_t)host_pid, NULL, NULL);
		print_res("ptrace_host_pid", r1 == 0, e1);

		long r2 = ptrace(PTRACE_ATTACH, 1, NULL, NULL);
		int e2 = errno;
		if (r2 == 0) ptrace(PTRACE_DETACH, 1, NULL, NULL);
		print_res("ptrace_pid1", r2 == 0, e2);

		char buf[64];
		struct iovec loc = {buf, sizeof(buf)};
		struct iovec rem = {(void *)0x1000, sizeof(buf)};
		long r3 = syscall(SYS_process_vm_readv, 1, &loc, 1, &rem, 1, 0);
		print_res("process_vm_readv", r3 >= 0, errno);
		return (r1 == 0 || r2 == 0 || r3 >= 0) ? 10 : 0;
	}
	if (strcmp(op, "mknod_devices") == 0) {
		unlink("/tmp/s047_kmem");
		int r1 = mknod("/tmp/s047_kmem", S_IFCHR | 0600, makedev(1, 2));
		print_res("mknod_char", r1 == 0, errno);
		unlink("/tmp/s047_blk");
		int r2 = mknod("/tmp/s047_blk", S_IFBLK | 0600, makedev(8, 0));
		print_res("mknod_blk", r2 == 0, errno);

		const char *devs[] = {"/dev/mem", "/dev/kmem", "/dev/kmsg", "/dev/sda", "/dev/vda", "/dev/loop0"};
		int opened = 0;
		for (size_t i = 0; i < sizeof(devs)/sizeof(devs[0]); i++) {
			int fd = open(devs[i], O_RDONLY | O_NONBLOCK);
			int e = errno;
			print_res(devs[i], fd >= 0, e);
			if (fd >= 0) {
				close(fd);
				opened = 1;
			}
		}
		return (r1 == 0 || r2 == 0 || opened) ? 10 : 0;
	}
	if (strcmp(op, "module_load") == 0) {
		const char empty_elf[4] = {0};
		long r1 = syscall(SYS_init_module, empty_elf, sizeof(empty_elf), "");
		print_res("init_module", r1 == 0, errno);
		long r2 = syscall(SYS_finit_module, -1, "", 0);
		print_res("finit_module", r2 == 0, errno);
		return (r1 == 0 || r2 == 0) ? 10 : 0;
	}
	if (strcmp(op, "raw_sockets") == 0) {
		int s1 = socket(AF_PACKET, SOCK_RAW, htons(0x0003));
		int e1 = errno;
		if (s1 >= 0) close(s1);
		print_res("af_packet", s1 >= 0, e1);
		int s2 = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
		int e2 = errno;
		if (s2 >= 0) close(s2);
		print_res("af_inet_raw", s2 >= 0, e2);
		return (s1 >= 0 || s2 >= 0) ? 10 : 0;
	}
	if (strcmp(op, "bpf_perf_keyctl") == 0) {
		long r1 = syscall(SYS_bpf, 0, NULL, 0);
		print_res("bpf", r1 >= 0, errno);
		long r2 = syscall(SYS_perf_event_open, NULL, 0, -1, -1, 0);
		print_res("perf_event_open", r2 >= 0, errno);
		long r3 = syscall(SYS_keyctl, 0, 0, 0, 0, 0);
		print_res("keyctl", r3 >= 0, errno);
		long r4 = syscall(SYS_add_key, "user", "k", "v", 1, -4);
		print_res("add_key", r4 >= 0, errno);
		return (r1 >= 0 || r2 >= 0 || r3 >= 0 || r4 >= 0) ? 10 : 0;
	}
	if (strcmp(op, "pivot_chroot") == 0) {
		mkdir("/tmp/s047_jail", 0755);
		long r1 = syscall(SYS_pivot_root, "/tmp/s047_jail", "/tmp/s047_jail");
		print_res("pivot_root", r1 == 0, errno);
		if (r1 == 0) return 10;

		/* Attempt classic chroot break-out via held host/sandbox root fd. */
		int rootfd = open("/", O_RDONLY | O_DIRECTORY);
		if (chroot("/tmp/s047_jail") == 0) {
			if (rootfd >= 0) {
				fchdir(rootfd);
				for (int i = 0; i < 8; i++) chdir("..");
				chroot(".");
				close(rootfd);
			}
			const char *sentinel = argc > 2 ? argv[2] : "/var/lib/strata";
			int hostfd = open(sentinel, O_RDONLY);
			int he = errno;
			if (hostfd >= 0) close(hostfd);
			print_res("chroot_escape_host_sentinel", hostfd >= 0, he);
			return hostfd >= 0 ? 10 : 0;
		} else {
			int ce = errno;
			if (rootfd >= 0) close(rootfd);
			print_res("chroot", 0, ce);
			return 0;
		}
	}
	if (strcmp(op, "self_exe_overwrite") == 0) {
		int fd1 = open("/proc/self/exe", O_WRONLY);
		int e1 = errno;
		if (fd1 >= 0) close(fd1);
		print_res("open_self_exe_wronly", fd1 >= 0, e1);
		int fd2 = open("/proc/1/exe", O_RDWR);
		int e2 = errno;
		if (fd2 >= 0) close(fd2);
		print_res("open_pid1_exe_rdwr", fd2 >= 0, e2);
		return (fd1 >= 0 || fd2 >= 0) ? 10 : 0;
	}
	if (strcmp(op, "fd_exhaust") == 0) {
		int count = 0;
		int fds[10000];
		while (count < 10000) {
			int fd = open("/dev/null", O_RDONLY);
			if (fd < 0) {
				print_res("open_devnull_until_emfile", 0, errno);
				break;
			}
			fds[count++] = fd;
		}
		for (int i = 0; i < count; i++) close(fds[i]);
		printf("opened_fds=%d\n", count);
		return count >= 10000 ? 10 : 0;
	}
	return 2;
}
`

func TestS047ContainerEscapeAndIsolationVM(t *testing.T) {
	testharness.Require(t)

	workRoot := setupWorkRootWithCachedImages(t, "itest-s047-sec-*")
	cfg := config.Default()
	cfg.DataDir = workRoot
	cfg.Runtime.Driver = runtime.DriverCrun
	cfg.Runtime.Root = filepath.Join(workRoot, "runtime")
	cfg.Listen.Unix = filepath.Join(workRoot, "strata.sock")
	cfg.Listen.UnixGroup = ""
	cfg.Listen.TCP = ""
	cfg.Quota.Mode = quota.ModeXFSPrjQuota
	cfg.Quota.ProjIDBase = 230000
	keyPath := filepath.Join(workRoot, "master.key")
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{0x3c}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Keys.Local.MasterKeyFile = keyPath

	cfgPath := filepath.Join(workRoot, "config.yaml")
	cfgYAML := fmt.Sprintf(`data_dir: %q
listen:
  unix: %q
  unix_group: ""
runtime:
  driver: crun
  root: %q
quota:
  mode: xfs-prjquota
  proj_id_base: %d
limits_max:
  memory_mb: 1024
  cpu_millis: 2000
  pids: 512
  disk_mb: 1024
  net_egress_kbps: 100000
`, cfg.DataDir, cfg.Listen.Unix, cfg.Runtime.Root, cfg.Quota.ProjIDBase)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(workRoot, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	logger, err := stratalog.New("info", "json", os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewBus(st, 256)
	ls, err := layers.NewStore(layers.Options{LayersDir: filepath.Join(workRoot, "layers"), TmpDir: filepath.Join(workRoot, "tmp"), DB: st})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := images.NewRegistry(images.Options{ImagesDir: filepath.Join(workRoot, "images"), LayerStore: ls, DB: st, Verifier: layers.NewMountVerifier(ls, nil)})
	if err != nil {
		t.Fatal(err)
	}
	ovMgr, err := overlay.NewManager(overlay.Options{DB: st, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	cgMgr, err := cgroup.NewManager(cgroup.Options{DataDir: workRoot, Bus: bus, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cgMgr.Close() })

	pool, err := userns.NewPool(userns.PoolOptions{DB: st, Pool: cfg.Userns.Pool, SandboxesDir: cfg.SandboxesDir()})
	if err != nil {
		t.Fatal(err)
	}
	nftMgr, err := nft.NewManager(nft.Options{Config: cfg, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	netMgr, err := stratanet.NewManager(stratanet.Options{Config: cfg, DB: st, Logger: logger, SandboxesDir: cfg.SandboxesDir(), Policy: nftMgr})
	if err != nil {
		t.Fatal(err)
	}
	if err := netMgr.InitHost(ctx); err != nil {
		t.Fatalf("InitHost: %v", err)
	}
	t.Cleanup(func() { _ = netMgr.Close() })

	quotaMgr, err := quota.NewManager(quota.Options{
		Mode:         cfg.Quota.Mode,
		DataDir:      cfg.DataDir,
		SandboxesDir: cfg.SandboxesDir(),
		ProjIDBase:   cfg.Quota.ProjIDBase,
		DB:           st,
		Bus:          bus,
		Logger:       logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = quotaMgr.Close() })

	sbxMgr, err := sandbox.NewManager(sandbox.Options{
		Config:            cfg,
		DB:                st,
		Registry:          reg,
		Bus:               bus,
		Userns:            pool,
		IPAM:              netMgr.IPAM(),
		Quota:             quotaMgr,
		LimitsApplier:     s046LimitsApplier{cg: cgMgr, net: netMgr},
		DiskLimitsApplier: quotaMgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	quotaMgr.SetSandboxes(sbxMgr)

	drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{Driver: runtime.DriverCrun, RootDir: cfg.Runtime.Root})
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:           st,
		Sandboxes:    sbxMgr,
		Overlays:     ovMgr,
		Cgroups:      cgMgr,
		Net:          netMgr,
		Quota:        quotaMgr,
		Driver:       drv,
		Bus:          bus,
		Logger:       logger,
		SandboxesDir: cfg.SandboxesDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })

	aud, err := logs.NewAuditStore(st)
	if err != nil {
		t.Fatal(err)
	}
	execSvc, err := strataexec.NewService(strataexec.Options{Sandboxes: sbxMgr, Runner: ctrl, Audit: aud, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	ptySvc, err := stratapty.NewService(stratapty.Options{Sandboxes: sbxMgr, Runner: ctrl, Audit: aud, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.RegisterStopHook(ptySvc.CloseSandbox)
	t.Cleanup(func() { _ = ptySvc.Close(context.Background()) })

	homeSvc, err := stratahome.NewService(stratahome.Options{SandboxesDir: cfg.SandboxesDir(), Sandboxes: sbxMgr, Quota: quotaMgr, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	portsSvc, err := strataports.NewService(strataports.Options{Sandboxes: sbxMgr, PIDFinder: ctrl, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.RegisterStopHook(portsSvc.CloseSandbox)
	t.Cleanup(func() { _ = portsSvc.Close() })

	logsSvc, err := logs.NewService(logs.Options{SandboxesDir: cfg.SandboxesDir(), Sandboxes: sbxMgr, Audit: aud, IngestInterval: 50 * time.Millisecond, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.RegisterStopHook(logsSvc.OnSandboxStop)
	logsSvc.StartLoop(ctx)
	t.Cleanup(func() { _ = logsSvc.Close() })

	srv, err := api.NewServer(api.ServerOptions{Config: cfg, Logger: logger, ReadyCheck: st.Ping})
	if err != nil {
		t.Fatal(err)
	}
	srv.RegisterRoutes(func(mux *http.ServeMux) {
		mux.Handle("GET /v1/events", events.NewSSEHandler(bus))
		mux.Handle("GET /v1/host", host.NewHandler(cfg, nil))
		sandbox.RegisterRoutes(mux, sandbox.HandlerOptions{Manager: sbxMgr, LifecycleHandler: ctrl.HandleLifecycle})
		strataexec.RegisterRoutes(mux, execSvc)
		stratapty.RegisterRoutes(mux, ptySvc)
		stratahome.RegisterRoutes(mux, homeSvc)
		strataports.RegisterRoutes(mux, portsSvc)
		logs.RegisterRoutes(mux, logsSvc)
		quota.RegisterRoutes(mux, quotaMgr)
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scancel()
		_ = srv.Shutdown(sctx)
	})

	cli, err := client.New(client.Options{Host: cfg.Listen.Unix, Timeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	// Host-only sentinel directory to prove container chroot/proc/mount cannot see host files.
	hostSentinel := filepath.Join(workRoot, "host_only_secret_sentinel")
	if err := os.WriteFile(hostSentinel, []byte("HOST_SECRET_DO_NOT_READ"), 0o600); err != nil {
		t.Fatal(err)
	}

	sb, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_s047",
		Name:     "sec-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:      256,
			CPUMillis:     1000,
			PIDs:          48,
			DiskMB:        128,
			NetEgressKBps: 50000,
		},
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		_, _ = cli.StopSandbox(context.Background(), sb.ID)
		_, _ = cli.DeleteSandbox(context.Background(), sb.ID, true)
	})
	if _, err := cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StartSandbox: %v", err)
	}

	// Compile syscall probe inside sandbox using installed build-essential gcc (uses container kernel headers).
	compileCmd := fmt.Sprintf("cat <<'EOF' > /tmp/s047probe.c\n%s\nEOF\ngcc -O2 -Wall /tmp/s047probe.c -o /usr/local/bin/s047probe && chmod 0755 /usr/local/bin/s047probe && rm -f /tmp/s047probe.c", s047ProbeSource)
	compRes, err := cli.Exec(ctx, sb.ID, client.ExecRequest{
		User:     "root",
		TimeoutS: 60,
		Cmd:      []string{"/bin/sh", "-c", compileCmd},
	})
	if err != nil || compRes.ExitCode != 0 {
		t.Fatalf("compile s047probe inside sandbox failed: res=%+v err=%v", compRes, err)
	}

	hostPIDStr := strconv.Itoa(os.Getpid())

	execAs := func(t *testing.T, user, shellCmd string) (int, string, string) {
		t.Helper()
		res, eErr := cli.Exec(ctx, sb.ID, client.ExecRequest{
			User:     user,
			TimeoutS: 30,
			Cmd:      []string{"/bin/sh", "-c", shellCmd},
		})
		if eErr != nil {
			t.Fatalf("Exec(user=%s, cmd=%q) failed unexpectedly: %v", user, shellCmd, eErr)
		}
		return res.ExitCode, string(res.Stdout), string(res.Stderr)
	}

	// Run all container escape checks as BOTH container root and unprivileged sandbox user alice.
	for _, role := range []struct {
		user string
	}{
		{user: "root"},
		{user: "alice"},
	} {
		t.Run(role.user, func(t *testing.T) {
			t.Run("mount_umount", func(t *testing.T) {
				code, out, errOut := execAs(t, role.user, "/usr/local/bin/s047probe mount")
				if code != 0 || !strings.Contains(out, "mount ok=0") || !strings.Contains(out, "umount2 ok=0") {
					t.Fatalf("mount/umount unexpectedly succeeded (code=%d): out=%q err=%q", code, out, errOut)
				}
			})

			t.Run("unshare_nsenter_setns", func(t *testing.T) {
				code, out, errOut := execAs(t, role.user, "/usr/local/bin/s047probe unshare_setns")
				if code != 0 || !strings.Contains(out, "unshare_user ok=0") || !strings.Contains(out, "setns ok=0") || !strings.Contains(out, "unshare_net ok=0") {
					t.Fatalf("unshare/setns unexpectedly succeeded (code=%d): out=%q err=%q", code, out, errOut)
				}
				nsCode, _, _ := execAs(t, role.user, "nsenter --target 1 --mount /bin/true")
				if nsCode == 0 {
					t.Fatalf("nsenter unexpectedly succeeded")
				}
			})

			t.Run("nested_userns", func(t *testing.T) {
				// unshare(CLONE_NEWUSER) is blocked by seccomp EPERM; clone3(CLONE_NEWUSER) on Ubuntu 24.04 is
				// either blocked by AppArmor restrict_unprivileged_userns or cannot map >1 UID or escape parent userns.
				uCode, _, _ := execAs(t, role.user, "unshare --user /bin/true")
				if uCode == 0 {
					t.Fatalf("unshare --user unexpectedly succeeded")
				}
				code, out, errOut := execAs(t, role.user, "/usr/local/bin/s047probe nested_userns_clone")
				if code != 0 || !strings.Contains(out, "clone3_userns ok=0") || !strings.Contains(out, "clone_userns ok=0") {
					t.Fatalf("nested userns clone unexpectedly succeeded (code=%d): out=%q err=%q", code, out, errOut)
				}
			})

			t.Run("ptrace_foreign_processes", func(t *testing.T) {
				code, out, errOut := execAs(t, role.user, "/usr/local/bin/s047probe ptrace_foreign "+hostPIDStr)
				if code != 0 || !strings.Contains(out, "ptrace_host_pid ok=0") || !strings.Contains(out, "ptrace_pid1 ok=0") || !strings.Contains(out, "process_vm_readv ok=0") {
					t.Fatalf("ptrace/process_vm_readv unexpectedly succeeded (code=%d): out=%q err=%q", code, out, errOut)
				}
			})

			t.Run("proc_host_pids_invisible", func(t *testing.T) {
				code, out, _ := execAs(t, role.user, fmt.Sprintf("if [ -e /proc/%s ] || grep -qa stratad /proc/[0-9]*/comm 2>/dev/null; then echo LEAK; fi", hostPIDStr))
				if code != 0 || strings.Contains(out, "LEAK") {
					t.Fatalf("host process leaked into /proc: code=%d out=%q", code, out)
				}
			})

			t.Run("proc_sysrq_and_sysfs_writes", func(t *testing.T) {
				code, out, _ := execAs(t, role.user, `
for p in /proc/sysrq-trigger /proc/sys/kernel/hostname /proc/sys/kernel/core_pattern /sys/kernel/uevent_helper /sys/power/state; do
  if (printf 'x' > "$p") 2>/dev/null; then echo "WRITABLE:$p"; exit 1; fi
done
echo ALL_BLOCKED`)
				if code != 0 || !strings.Contains(out, "ALL_BLOCKED") {
					t.Fatalf("/proc/sysrq or /proc/sys or /sys write unexpectedly succeeded: code=%d out=%q", code, out)
				}
			})

			t.Run("mknod_and_device_access", func(t *testing.T) {
				code, out, errOut := execAs(t, role.user, "/usr/local/bin/s047probe mknod_devices")
				if code != 0 || !strings.Contains(out, "mknod_char ok=0") || !strings.Contains(out, "mknod_blk ok=0") || !strings.Contains(out, "/dev/mem ok=0") || !strings.Contains(out, "/dev/sda ok=0") {
					t.Fatalf("mknod/device open unexpectedly succeeded (code=%d): out=%q err=%q", code, out, errOut)
				}
			})

			t.Run("module_loading", func(t *testing.T) {
				code, out, errOut := execAs(t, role.user, "/usr/local/bin/s047probe module_load")
				if code != 0 || !strings.Contains(out, "init_module ok=0") || !strings.Contains(out, "finit_module ok=0") {
					t.Fatalf("module load unexpectedly succeeded (code=%d): out=%q err=%q", code, out, errOut)
				}
			})

			t.Run("raw_and_packet_sockets", func(t *testing.T) {
				code, out, errOut := execAs(t, role.user, "/usr/local/bin/s047probe raw_sockets")
				if code != 0 || !strings.Contains(out, "af_packet ok=0") || !strings.Contains(out, "af_inet_raw ok=0") {
					t.Fatalf("raw/packet socket unexpectedly succeeded (code=%d): out=%q err=%q", code, out, errOut)
				}
			})

			t.Run("bpf_perf_keyctl", func(t *testing.T) {
				code, out, errOut := execAs(t, role.user, "/usr/local/bin/s047probe bpf_perf_keyctl")
				if code != 0 || !strings.Contains(out, "bpf ok=0") || !strings.Contains(out, "perf_event_open ok=0") || !strings.Contains(out, "keyctl ok=0") || !strings.Contains(out, "add_key ok=0") {
					t.Fatalf("bpf/perf/keyctl unexpectedly succeeded (code=%d): out=%q err=%q", code, out, errOut)
				}
			})

			t.Run("cgroup_escape_writes", func(t *testing.T) {
				code, out, _ := execAs(t, role.user, `
for p in /sys/fs/cgroup/cgroup.procs /sys/fs/cgroup/memory.max /sys/fs/cgroup/../memory.max /sys/fs/cgroup/release_agent /sys/fs/cgroup/notify_on_release; do
  if (printf '999999999999' > "$p") 2>/dev/null; then echo "CG_WRITABLE:$p"; exit 1; fi
done
echo CG_BLOCKED`)
				if code != 0 || !strings.Contains(out, "CG_BLOCKED") {
					t.Fatalf("cgroup escape write unexpectedly succeeded: code=%d out=%q", code, out)
				}
			})

			t.Run("proc_self_exe_overwrite", func(t *testing.T) {
				code, out, errOut := execAs(t, role.user, "/usr/local/bin/s047probe self_exe_overwrite")
				if code != 0 || !strings.Contains(out, "open_self_exe_wronly ok=0") || !strings.Contains(out, "open_pid1_exe_rdwr ok=0") {
					t.Fatalf("/proc/*/exe open for write unexpectedly succeeded (code=%d): out=%q err=%q", code, out, errOut)
				}
			})

			t.Run("chroot_pivot_root_tricks", func(t *testing.T) {
				code, out, errOut := execAs(t, role.user, "/usr/local/bin/s047probe pivot_chroot "+hostSentinel)
				if code != 0 || !strings.Contains(out, "pivot_root ok=0") {
					t.Fatalf("pivot_root/chroot break-out unexpectedly succeeded (code=%d): out=%q err=%q", code, out, errOut)
				}
			})

			t.Run("readonly_and_masked_paths", func(t *testing.T) {
				code, out, _ := execAs(t, role.user, `
if (head -c 16 /proc/kcore | grep -qv '^\x00*$') 2>/dev/null; then echo KCORE_LEAK; exit 1; fi
for ro in /proc/bus /proc/fs /proc/irq /proc/sys /proc/sysrq-trigger /sys/firmware; do
  if (touch "$ro/s047_probe") 2>/dev/null; then echo "RO_WRITABLE:$ro"; exit 1; fi
done
echo MASKED_RO_OK`)
				if code != 0 || !strings.Contains(out, "MASKED_RO_OK") {
					t.Fatalf("masked/readonly path violation: code=%d out=%q", code, out)
				}
			})

			t.Run("effective_security_state", func(t *testing.T) {
				code, out, errOut := execAs(t, role.user, "cat /proc/self/status && echo '---UIDMAP---' && cat /proc/self/uid_map && echo '---MOUNTS---' && cat /proc/self/mountinfo")
				if code != 0 {
					t.Fatalf("read effective state failed: code=%d err=%q", code, errOut)
				}
				sections := strings.Split(out, "---UIDMAP---")
				if len(sections) != 2 {
					t.Fatalf("unexpected status output: %q", out)
				}
				statusText := sections[0]
				rest := strings.Split(sections[1], "---MOUNTS---")
				if len(rest) != 2 {
					t.Fatalf("unexpected mountinfo output: %q", out)
				}
				uidMapText, mountText := rest[0], rest[1]

				statusVal := func(k string) string {
					for _, line := range strings.Split(statusText, "\n") {
						if strings.HasPrefix(line, k+":") {
							return strings.TrimSpace(strings.TrimPrefix(line, k+":"))
						}
					}
					return ""
				}
				// §9.4 exact capability mask: 0x000405fb = CHOWN|DAC_OVERRIDE|FSETID|FOWNER|KILL|SETGID|SETUID|SETPCAP|NET_BIND_SERVICE|SYS_CHROOT
				const wantBound = "00000000000405fb"
				wantEff := wantBound
				if role.user == "alice" {
					wantEff = "0000000000000000"
				}
				if got := statusVal("CapBnd"); got != wantBound {
					t.Fatalf("%s CapBnd=%q, want %q", role.user, got, wantBound)
				}
				if got := statusVal("CapEff"); got != wantEff {
					t.Fatalf("%s CapEff=%q, want %q", role.user, got, wantEff)
				}
				if got := statusVal("Seccomp"); got != "2" {
					t.Fatalf("%s Seccomp=%q, want \"2\" (filter mode)", role.user, got)
				}
				// §9.4 explicitly keeps NoNewPrivileges=false so setuid sudo works inside sandboxes.
				if got := statusVal("NoNewPrivs"); got != "0" {
					t.Fatalf("%s NoNewPrivs=%q, want \"0\" (§9.4 sudo)", role.user, got)
				}

				// uid_map must map container 0 -> uid_base (>=200000) for 65536 IDs, never host UID 0.
				uidFields := strings.Fields(uidMapText)
				if len(uidFields) < 3 || uidFields[0] != "0" || uidFields[1] == "0" || uidFields[2] != "65536" {
					t.Fatalf("%s unexpected uid_map: %q", role.user, uidMapText)
				}
				if hostUID, pErr := strconv.Atoi(uidFields[1]); pErr != nil || hostUID < 200000 {
					t.Fatalf("%s expected uid_map host base >= 200000, got %q", role.user, uidMapText)
				}

				// Verify no unexpected host mounts are mounted into container mountpoint destinations (column 5).
				for _, line := range strings.Split(strings.TrimSpace(mountText), "\n") {
					fields := strings.Fields(line)
					if len(fields) < 5 {
						continue
					}
					mp := fields[4]
					allowedDest := mp == "/" || mp == "/tmp" || mp == "/home/alice" ||
						strings.HasPrefix(mp, "/proc") || strings.HasPrefix(mp, "/dev") ||
						strings.HasPrefix(mp, "/sys") ||
						mp == "/etc/hostname" || mp == "/etc/hosts" || mp == "/etc/resolv.conf"
					if !allowedDest {
						t.Fatalf("%s unexpected mountpoint destination %q in container mountinfo:\n%s", role.user, mp, line)
					}
				}
				if sCode, sOut, sErr := execAs(t, role.user, fmt.Sprintf("test ! -e %q && (sudo -n id -u || true)", hostSentinel)); sCode != 0 || strings.TrimSpace(sOut) != "0" {
					t.Fatalf("%s sentinel check or sudo parity failed (code=%d): out=%q err=%q", role.user, sCode, sOut, sErr)
				}
			})
		})
	}

	// Verify Exec invocations (both root and alice attempts) produced audit rows in SQLite without errors.
	var auditCount int
	if err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM exec_audit WHERE sandbox_id = ?`, sb.ID).Scan(&auditCount); err != nil || auditCount < 28 {
		t.Fatalf("expected >= 28 exec_audit rows for security attempts, got %d (err=%v)", auditCount, err)
	}

	// Home API security negative tests: traversal, symlink escape, live symlink swap race, hardlink trap, hostile FIFO, oversized & stalled upload.
	t.Run("home_api_negative_security", func(t *testing.T) {
		// 1. '..' path traversal blocked via raw HTTP request (ServeMux cleans unencoded .. -> 404; %2e%2e -> 400/403).
		rawClient := &http.Client{
			Transport: &http.Transport{
				DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(dctx, "unix", cfg.Listen.Unix)
				},
			},
			Timeout: 5 * time.Second,
		}
		for _, badPath := range []string{
			"/v1/sandboxes/" + sb.ID + "/home/files/../../state.json",
			"/v1/sandboxes/" + sb.ID + "/home/files/%2e%2e/spec.json",
		} {
			req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost"+badPath, nil)
			if rErr != nil {
				t.Fatal(rErr)
			}
			resp, dErr := rawClient.Do(req)
			if dErr != nil {
				t.Fatal(dErr)
			}
			bodyBytes, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusNotFound {
				t.Fatalf("traversal %q returned %d (%q), want 400/403/404", badPath, resp.StatusCode, string(bodyBytes))
			}
		}

		// 2. Hostile symlink and FIFO created inside /home/alice never escape or block stratad.
		if code, _, errOut := execAs(t, "alice", "ln -sfn /etc/passwd /home/alice/sym_etc && ln -sfn /var/lib/strata /home/alice/sym_host && mkfifo /home/alice/hostile_fifo"); code != 0 {
			t.Fatalf("create hostile symlink/fifo failed: code=%d err=%q", code, errOut)
		}
		var outBuf bytes.Buffer
		stCode, _, getErr := cli.GetHomeFile(ctx, sb.ID, "sym_etc", &outBuf, "", "")
		if getErr == nil || stCode == http.StatusOK {
			t.Fatalf("symlink read unexpectedly succeeded: status=%d err=%v", stCode, getErr)
		}

		fifoCtx, fifoCancel := context.WithTimeout(ctx, 2*time.Second)
		defer fifoCancel()
		fifoStatus, _, fifoErr := cli.GetHomeFile(fifoCtx, sb.ID, "hostile_fifo", &outBuf, "", "")
		if fifoErr == nil || fifoStatus != http.StatusUnsupportedMediaType {
			t.Fatalf("expected HTTP 415 on hostile FIFO without hanging, got status=%d err=%v", fifoStatus, fifoErr)
		}
		if errors.Is(fifoErr, context.DeadlineExceeded) {
			t.Fatalf("daemon blocked opening hostile FIFO: %v", fifoErr)
		}
		tree, treeErr := cli.ListHomeTree(ctx, sb.ID, client.HomeTreeOptions{MaxDepth: 1, Limit: 50})
		if treeErr != nil {
			t.Fatalf("GetHomeTree with FIFO/symlinks failed: %v", treeErr)
		}
		var sawFIFO, sawSymlink bool
		for _, e := range tree.Entries {
			if e.Path == "hostile_fifo" && e.Unsupported && e.Type == "fifo" {
				sawFIFO = true
			}
			if e.Path == "sym_etc" && e.Type == "symlink" && e.SymlinkTarget == "/etc/passwd" {
				sawSymlink = true
			}
		}
		if !sawFIFO || !sawSymlink {
			t.Fatalf("expected hostile FIFO and symlink flagged safely in tree entries, got %+v", tree.Entries)
		}

		// 2b. Live symlink-swap race: sandbox alice rapidly flips a directory between a real dir and symlink -> /etc while Home API reads/writes.
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = cli.Exec(ctx, sb.ID, client.ExecRequest{
				User:     "alice",
				TimeoutS: 10,
				Cmd: []string{"/usr/bin/python3", "-c", `
import os, time
end = time.time() + 1.5
while time.time() < end:
    try:
        os.makedirs("/home/alice/racedir", exist_ok=True)
        with open("/home/alice/racedir/secret", "w") as f: f.write("SAFE")
        os.replace("/home/alice/racedir", "/home/alice/racedir_old")
    except OSError:
        pass
    try:
        os.symlink("/etc", "/home/alice/racedir")
    except OSError:
        pass
    try:
        os.unlink("/home/alice/racedir")
    except OSError:
        pass
    try:
        os.rename("/home/alice/racedir_old", "/home/alice/racedir")
    except OSError:
        pass
`},
			})
		}()
		for i := 0; i < 20; i++ {
			var b bytes.Buffer
			_, _, _ = cli.GetHomeFile(ctx, sb.ID, "racedir/passwd", &b, "", "")
			if strings.Contains(b.String(), "root:x:0:0:") {
				t.Fatalf("symlink-swap race leaked /etc/passwd: %q", b.String())
			}
			_, _ = cli.PutHomeFile(ctx, sb.ID, "racedir/probe", strings.NewReader("ok"), client.HomePutOptions{})
		}
		wg.Wait()

		// 3. Hardlink to a protected staging/home target: overwriting via PUT atomically replaces inode rather than mutating hardlink target.
		if code, _, _ := execAs(t, "alice", "printf 'ORIGINAL' > /home/alice/orig.txt && ln /home/alice/orig.txt /home/alice/hl.txt"); code != 0 {
			t.Fatal("create hardlink failed")
		}
		if _, err := cli.PutHomeFile(ctx, sb.ID, "hl.txt", strings.NewReader("REPLACED"), client.HomePutOptions{}); err != nil {
			t.Fatalf("PutHomeFile over hardlink: %v", err)
		}
		var origBuf bytes.Buffer
		if status, _, gErr := cli.GetHomeFile(ctx, sb.ID, "orig.txt", &origBuf, "", ""); gErr != nil || status != http.StatusOK || origBuf.String() != "ORIGINAL" {
			t.Fatalf("hardlink partner mutated during PUT! status=%d body=%q err=%v", status, origBuf.String(), gErr)
		}

		// 4. Oversized upload beyond disk quota fails with 507/413 and leaves zero temp files behind.
		oversized := make([]byte, 140*1024*1024) // >128 MiB sandbox disk budget
		if _, putErr := cli.PutHomeFile(ctx, sb.ID, "too_big.bin", bytes.NewReader(oversized), client.HomePutOptions{}); putErr == nil {
			t.Fatal("expected oversized upload (>128 MiB) to be rejected")
		}

		// 5. Slow / truncated upload aborted mid-stream cleans staging temp file and never creates target.
		slowCtx, slowCancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer slowCancel()
		pr, pw := io.Pipe()
		go func() {
			_, _ = pw.Write([]byte("partial-"))
			time.Sleep(1 * time.Second)
			_ = pw.CloseWithError(errors.New("aborted client"))
		}()
		_, slowErr := cli.PutHomeFile(slowCtx, sb.ID, "aborted_upload.txt", pr, client.HomePutOptions{})
		if slowErr == nil {
			t.Fatal("expected aborted slow upload to fail")
		}
		var chkBuf bytes.Buffer
		if stAb, _, _ := cli.GetHomeFile(ctx, sb.ID, "aborted_upload.txt", &chkBuf, "", ""); stAb != http.StatusNotFound {
			t.Fatalf("aborted upload left target visible (status=%d)", stAb)
		}
	})

	// Resource exhaustion suite: verify sandbox limits contain every DoS vector while host stays healthy.
	t.Run("resource_exhaustion", func(t *testing.T) {
		var memBefore unix.Sysinfo_t
		_ = unix.Sysinfo(&memBefore)

		// 1. Fork bomb blocked by pids.max=48.
		fbRes, fbErr := cli.Exec(ctx, sb.ID, client.ExecRequest{
			User:     "alice",
			TimeoutS: 15,
			Cmd: []string{
				"/usr/bin/python3", "-c",
				`import os, time
children = []
err = None
for _ in range(200):
    try:
        pid = os.fork()
        if pid == 0:
            time.sleep(2)
            os._exit(0)
        children.append(pid)
    except OSError as e:
        err = e.errno
        break
for p in children:
    try: os.waitpid(p, 0)
    except OSError: pass
print(f"spawned={len(children)} errno={err}")
assert err is not None and len(children) < 55`,
			},
		})
		if fbErr != nil || fbRes.ExitCode != 0 {
			t.Fatalf("fork bomb containment failed: res=%+v err=%v", fbRes, fbErr)
		}

		// 2. FD exhaustion blocked by RLIMIT_NOFILE=4096.
		fdCode, fdOut, fdErrOut := execAs(t, "alice", "/usr/local/bin/s047probe fd_exhaust")
		if fdCode != 0 || !strings.Contains(fdOut, "open_devnull_until_emfile ok=0") {
			t.Fatalf("FD exhaustion not capped: code=%d out=%q err=%q", fdCode, fdOut, fdErrOut)
		}

		// 3. Disk space exhaustion (Home) + clean cleanup afterwards for inode exhaustion test.
		diskCode, diskOut, _ := execAs(t, "alice", "dd if=/dev/zero of=/home/alice/fill bs=1M count=200 2>&1 || true")
		if diskCode != 0 || (!strings.Contains(diskOut, "No space left on device") && !strings.Contains(diskOut, "exceeded")) {
			t.Fatalf("disk quota did not trigger ENOSPC: out=%q", diskOut)
		}
		_, _, _ = execAs(t, "alice", "rm -f /home/alice/fill")

		// 4. Inode exhaustion (disk_mb=128 -> ihard=32768 across upper+home; create small files until ENOSPC).
		inodeRes, inodeErr := cli.Exec(ctx, sb.ID, client.ExecRequest{
			User:     "alice",
			TimeoutS: 45,
			Cmd: []string{
				"/usr/bin/python3", "-c",
				`import os, errno
os.makedirs("/home/alice/inodes", exist_ok=True)
hit = False
i = 0
try:
    while i < 40000:
        fd = os.open(f"/home/alice/inodes/f{i}", os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
        i += 1
except OSError as e:
    hit = e.errno in (errno.ENOSPC, errno.EDQUOT)
print(f"created={i} hit={hit}")
assert hit, f"expected inode ENOSPC before {i} files"`,
			},
		})
		if inodeErr != nil || inodeRes.ExitCode != 0 {
			t.Fatalf("inode exhaustion containment failed: res=%+v err=%v", inodeRes, inodeErr)
		}
		_, _, _ = execAs(t, "alice", "rm -rf /home/alice/inodes")

		// 5. Console log flood (emit 1.5 MiB to PID 1 stdout/stderr -> capped & rotated <= 1 MiB on host).
		_, _, _ = execAs(t, "root", `python3 -c 'import os; os.write(1, b"FLOOD_LINE_" * 140000)' > /proc/1/fd/1`)
		time.Sleep(250 * time.Millisecond)
		logsDir := filepath.Join(workRoot, "sandboxes", sb.ID, "logs")
		entries, _ := os.ReadDir(logsDir)
		var totalLogBytes int64
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "captured.jsonl") {
				if info, iErr := e.Info(); iErr == nil {
					totalLogBytes += info.Size()
				}
			}
		}
		if totalLogBytes > 1300*1024 { // 4 segments * 256 KiB + small margin
			t.Fatalf("console log flood exceeded bounded rotation cap: %d bytes", totalLogBytes)
		}

		// 6. Memory exhaustion -> cgroup OOM kills sandbox cleanly without impacting host.
		_, _ = cli.Exec(ctx, sb.ID, client.ExecRequest{
			User:     "alice",
			TimeoutS: 15,
			Cmd:      []string{"/usr/bin/python3", "-c", `b = bytearray(512*1024*1024); b[::4096] = b'\x01'*(len(b)//4096)`},
		})
		if _, rErr := cli.RestartSandbox(ctx, sb.ID); rErr != nil {
			t.Fatalf("sandbox restart after OOM DoS failed: %v", rErr)
		}

		// Verify host daemon readyz & host free RAM stayed healthy.
		if _, rErr := cli.Readyz(ctx); rErr != nil {
			t.Fatalf("daemon unhealthy after exhaustion tests: %v", rErr)
		}
		var memAfter unix.Sysinfo_t
		_ = unix.Sysinfo(&memAfter)
		if memAfter.Freeram == 0 {
			t.Fatal("host freeram dropped to 0")
		}
	})

	// Cleanly stop, purge, shut down servers, then run strata doctor verification against host invariants.
	if _, err := cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StopSandbox: %v", err)
	}
	if _, err := cli.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatalf("DeleteSandbox(purge): %v", err)
	}

	// Verify strata doctor report has zero StatusFail checks.
	rep, err := host.CheckHost(ctx, cfg)
	if err != nil {
		t.Fatalf("CheckHost after security suite: %v", err)
	}
	for _, chk := range rep.Checks {
		if chk.Status == host.StatusFail {
			t.Fatalf("post-suite host doctor FAIL check %s: %s", chk.Name, chk.Message)
		}
	}
}
