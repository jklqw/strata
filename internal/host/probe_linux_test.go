//go:build linux

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/config"
)

func TestProbeCmdTimeoutAndCancellation(t *testing.T) {
	if defaultProbeCmdTimeout < 30*time.Second {
		t.Fatalf("defaultProbeCmdTimeout = %v, want >= 30s", defaultProbeCmdTimeout)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := runCmd(ctx, "sleep", "5")
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) && ctx.Err() != context.DeadlineExceeded {
		t.Fatalf("expected parent context cancellation to abort runCmd, got err=%v ctxErr=%v", err, ctx.Err())
	}
	if elapsed > 2*time.Second {
		t.Fatalf("runCmd did not abort promptly on parent cancellation: elapsed=%v", elapsed)
	}
}

func TestProbeKeysProviderLocalAndHTTP(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	cfg := config.Default()
	cfg.Keys.Type = "local"
	cfg.Keys.Local.MasterKeyFile = keyPath

	// Missing master key file fails.
	var snap Snapshot
	probeKeysProvider(context.Background(), cfg, &snap)
	if !snap.KeysProviderChecked || snap.KeysProviderOK || snap.KeysProviderErr == "" {
		t.Fatalf("expected missing key failure, got %+v", snap)
	}

	// Non-0600 master key file fails.
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{0x42}, 32), 0o644); err != nil {
		t.Fatal(err)
	}
	snap = Snapshot{}
	probeKeysProvider(context.Background(), cfg, &snap)
	if snap.KeysProviderOK || snap.KeysProviderErr == "" {
		t.Fatalf("expected mode 0644 failure, got %+v", snap)
	}

	// Mode 0600 32-byte key passes.
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	snap = Snapshot{}
	probeKeysProvider(context.Background(), cfg, &snap)
	if !snap.KeysProviderOK || snap.KeysProviderErr != "" {
		t.Fatalf("expected valid 0600 local key pass, got %+v", snap)
	}

	// HTTP provider reachable vs unreachable.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/keys:derive" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key_id":      "k-v1",
			"key_version": 1,
			"key":         bytes.Repeat([]byte{0x11}, 32),
		})
	}))
	caPath := filepath.Join(dir, "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	tokPath := filepath.Join(dir, "token")
	if err := os.WriteFile(tokPath, []byte("test-bearer-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	httpCfg := config.Default()
	httpCfg.Keys.Type = "http"
	httpCfg.Keys.HTTP.URL = srv.URL
	httpCfg.Keys.HTTP.TokenFile = tokPath
	httpCfg.Keys.HTTP.CA = caPath

	snap = Snapshot{}
	probeKeysProvider(context.Background(), httpCfg, &snap)
	if !snap.KeysProviderOK || snap.KeysProviderErr != "" || snap.KeysProviderMethod != "http" {
		t.Fatalf("expected reachable HTTP keys provider pass, got %+v", snap)
	}

	srv.Close()
	snap = Snapshot{}
	probeKeysProvider(context.Background(), httpCfg, &snap)
	if snap.KeysProviderOK || snap.KeysProviderErr == "" {
		t.Fatalf("expected closed HTTP keys provider failure, got %+v", snap)
	}
}
