//go:build linux

package api_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/log"
)

func TestUnixPeerCredWrongGroupHelper(t *testing.T) {
	sockPath := os.Getenv("STRATA_TEST_UNIX_SOCK")
	if sockPath == "" {
		return
	}
	want := os.Getenv("STRATA_TEST_UNIX_EXPECT")
	if want == "" {
		want = "403"
	}
	client := unixHTTPClient(sockPath)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://unix/healthz", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := client.Do(req)
	if want == "dial_error" {
		if err == nil {
			_ = resp.Body.Close()
			t.Fatalf("expected unix socket connection refusal, got status %d", resp.StatusCode)
		}
		return
	}
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	wantCode := http.StatusForbidden
	if want == "200" {
		wantCode = http.StatusOK
	}
	if resp.StatusCode != wantCode {
		t.Fatalf("status = %d, want %d", resp.StatusCode, wantCode)
	}
}

func TestUnixSocketPeerCredAuthAndWrongGroupRejected(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "strata-peercred-*")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	if os.Geteuid() == 0 {
		// Allow uid=65534 (nobody) child process to traverse and connect to the test socket.
		if err := os.Chmod(sockDir, 0o755); err != nil { // #nosec G302 -- test-only tempdir traversal for nobody helper
			t.Fatalf("chmod sockDir: %v", err)
		}
	}

	sockPath := filepath.Join(sockDir, "strata.sock")
	logger, _ := log.New("error", "json", nil)

	t.Run("wrong group rejected with 403", func(t *testing.T) {
		cfg := testBaseConfig(t)
		cfg.Listen.Unix = sockPath
		cfg.Listen.UnixGroup = ""
		wrongGID := uint32(os.Getegid() + 50000)

		srv, err := api.NewServer(api.ServerOptions{
			Config:          cfg,
			Logger:          logger,
			UnixGIDOverride: &wrongGID,
		})
		if err != nil {
			t.Fatalf("NewServer failed: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start failed: %v", err)
		}
		t.Cleanup(func() {
			_ = srv.Shutdown(context.Background())
		})

		if os.Geteuid() == 0 {
			// When running as root (dev VM), uid=0 is root-authorized per SO_PEERCRED,
			// so re-exec a readable copy as nobody (65534:65534) to verify wrong-group rejection end-to-end.
			if err := os.Chmod(sockPath, 0o666); err != nil { // #nosec G302 -- test-only socket permission for nobody helper
				t.Fatalf("chmod sockPath: %v", err)
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatalf("os.Executable: %v", err)
			}
			helperExe := filepath.Join(sockDir, "peer-helper")
			src, err := os.Open(filepath.Clean(exe)) // #nosec G304 -- copying own test binary
			if err != nil {
				t.Fatalf("open executable: %v", err)
			}
			dst, err := os.OpenFile(helperExe, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755) // #nosec G302,G304 -- test helper binary executable by nobody
			if err != nil {
				_ = src.Close()
				t.Fatalf("create helper binary: %v", err)
			}
			_, copyErr := io.Copy(dst, src)
			_ = src.Close()
			_ = dst.Close()
			if copyErr != nil {
				t.Fatalf("copy helper binary: %v", copyErr)
			}

			cmd := exec.CommandContext(t.Context(), helperExe, "-test.run=^TestUnixPeerCredWrongGroupHelper$") // #nosec G204 -- re-exec self test binary
			cmd.Env = append(os.Environ(), "STRATA_TEST_UNIX_SOCK="+sockPath)
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Credential: &syscall.Credential{Uid: 65534, Gid: 65534},
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("nobody peercred helper failed: %v\n%s", err, string(out))
			}
			return
		}

		client := unixHTTPClient(sockPath)
		resp, err := doGet(t, client, "http://unix/healthz")
		if err != nil {
			t.Fatalf("GET /healthz failed: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 forbidden for wrong-group caller (uid=%s)", resp.StatusCode, strconv.Itoa(os.Geteuid()))
		}
	})

	t.Run("authorized group allowed and readyz checks dependency", func(t *testing.T) {
		cfg := testBaseConfig(t)
		cfg.Listen.Unix = filepath.Join(sockDir, "strata-ok.sock")
		cfg.Listen.UnixGroup = ""
		goodGID := uint32(os.Getegid())

		readyErr := error(nil)
		srv, err := api.NewServer(api.ServerOptions{
			Config:          cfg,
			Logger:          logger,
			UnixGIDOverride: &goodGID,
			ReadyCheck: func(context.Context) error {
				return readyErr
			},
		})
		if err != nil {
			t.Fatalf("NewServer failed: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start failed: %v", err)
		}
		t.Cleanup(func() {
			_ = srv.Shutdown(context.Background())
		})

		client := unixHTTPClient(cfg.Listen.Unix)
		resp, err := doGet(t, client, "http://unix/healthz")
		if err != nil {
			t.Fatalf("GET /healthz failed: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
		}

		resp2, err := doGet(t, client, "http://unix/readyz")
		if err != nil {
			t.Fatalf("GET /readyz failed: %v", err)
		}
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK {
			t.Fatalf("/readyz status = %d, want 200", resp2.StatusCode)
		}

		readyErr = errors.New("sqlite unavailable")
		resp3, err := doGet(t, client, "http://unix/readyz")
		if err != nil {
			t.Fatalf("GET /readyz failing check failed: %v", err)
		}
		_ = resp3.Body.Close()
		if resp3.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("/readyz unhealthy status = %d, want 503", resp3.StatusCode)
		}
	})
}

func runAsCredHelper(t *testing.T, helperExe, sockPath, expect string, uid, gid uint32) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), helperExe, "-test.run=^TestUnixPeerCredWrongGroupHelper$") // #nosec G204 -- re-exec self test binary
	cmd.Env = append(os.Environ(),
		"STRATA_TEST_UNIX_SOCK="+sockPath,
		"STRATA_TEST_UNIX_EXPECT="+expect,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid},
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cred helper (uid=%d gid=%d expect=%s) failed: %v\n%s", uid, gid, expect, err, string(out))
	}
}

func TestProductionUnixSocketModeAndGroup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (runs in dev VM via make vm-test) to test 0:gid chown and credential drops")
	}

	var targetGrp *user.Group
	for _, candidate := range []string{"adm", "daemon", "games", "sys"} {
		if g, err := user.LookupGroup(candidate); err == nil {
			targetGrp = g
			break
		}
	}
	if targetGrp == nil {
		t.Fatal("could not find a standard non-root system group for test")
	}
	gid64, err := strconv.ParseUint(targetGrp.Gid, 10, 32)
	if err != nil {
		t.Fatalf("parse group gid %q: %v", targetGrp.Gid, err)
	}
	expectedGID := uint32(gid64)

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	sockDir, err := os.MkdirTemp("", "strata-prod-sock-*")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	if err := os.Chmod(sockDir, 0o755); err != nil { // #nosec G302 -- allow unprivileged helper traversal to test socket VFS mode
		t.Fatalf("chmod sockDir: %v", err)
	}
	helperExe := filepath.Join(sockDir, "peer-helper")
	src, err := os.Open(filepath.Clean(exe)) // #nosec G304 -- copy self binary
	if err != nil {
		t.Fatalf("open executable: %v", err)
	}
	dst, err := os.OpenFile(helperExe, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755) // #nosec G302,G304 -- test helper binary executable by nobody
	if err != nil {
		_ = src.Close()
		t.Fatalf("create helper binary: %v", err)
	}
	_, copyErr := io.Copy(dst, src)
	_ = src.Close()
	_ = dst.Close()
	if copyErr != nil {
		t.Fatalf("copy helper binary: %v", copyErr)
	}

	logger, _ := log.New("warn", "json", nil)

	t.Run("configured group gets mode 0660 and 0:gid ownership", func(t *testing.T) {
		sockPath := filepath.Join(sockDir, "prod-group.sock")
		cfg := testBaseConfig(t)
		cfg.Listen.Unix = sockPath
		cfg.Listen.UnixGroup = targetGrp.Name

		srv, err := api.NewServer(api.ServerOptions{Config: cfg, Logger: logger})
		if err != nil {
			t.Fatalf("NewServer failed: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start failed: %v", err)
		}
		t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

		info, err := os.Lstat(sockPath)
		if err != nil {
			t.Fatalf("Lstat socket: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o660 {
			t.Fatalf("socket perm = %04o, want 0660 (must never be 0666)", perm)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatal("missing syscall.Stat_t on socket")
		}
		if st.Uid != 0 || st.Gid != expectedGID {
			t.Fatalf("socket uid:gid = %d:%d, want 0:%d (%s)", st.Uid, st.Gid, expectedGID, targetGrp.Name)
		}

		// Member of configured group (uid=65534, gid=expectedGID) succeeds without chmod 0666.
		runAsCredHelper(t, helperExe, sockPath, "200", 65534, expectedGID)
		// Non-member (nobody 65534:65534) is rejected by 0660 permissions before reaching handlers.
		runAsCredHelper(t, helperExe, sockPath, "dial_error", 65534, 65534)
	})

	t.Run("empty or missing group falls back to 0660 root-only access", func(t *testing.T) {
		for _, grpName := range []string{"", "strata-nonexistent-group"} {
			sockPath := filepath.Join(sockDir, "fallback-"+strconv.Itoa(len(grpName))+".sock")
			cfg := testBaseConfig(t)
			cfg.Listen.Unix = sockPath
			cfg.Listen.UnixGroup = grpName

			srv, err := api.NewServer(api.ServerOptions{Config: cfg, Logger: logger})
			if err != nil {
				t.Fatalf("NewServer failed: %v", err)
			}
			if err := srv.Start(); err != nil {
				t.Fatalf("Start failed: %v", err)
			}
			t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

			info, err := os.Lstat(sockPath)
			if err != nil {
				t.Fatalf("Lstat socket: %v", err)
			}
			if perm := info.Mode().Perm(); perm != 0o660 {
				t.Fatalf("fallback socket perm = %04o, want 0660", perm)
			}
			st := info.Sys().(*syscall.Stat_t)
			if st.Uid != 0 || st.Gid != 0 {
				t.Fatalf("fallback socket uid:gid = %d:%d, want 0:0 (root-only)", st.Uid, st.Gid)
			}

			// Non-root caller denied by 0660 root:root; root uid=0 succeeds.
			runAsCredHelper(t, helperExe, sockPath, "dial_error", 65534, 65534)
			resp, err := doGet(t, unixHTTPClient(sockPath), "http://unix/healthz")
			if err != nil {
				t.Fatalf("root GET /healthz failed: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("root status = %d, want 200", resp.StatusCode)
			}
		}
	})
}
