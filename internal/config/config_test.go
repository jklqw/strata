package config_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/config"
)

func TestDefaultValid(t *testing.T) {
	cfg, err := config.LoadWithEnv("", nil)
	if err != nil {
		t.Fatalf("LoadWithEnv default failed: %v", err)
	}
	if cfg.DataDir != "/var/lib/strata" {
		t.Fatalf("DataDir = %q, want /var/lib/strata", cfg.DataDir)
	}
	if cfg.BlobStore.LocalFS.Path != "/var/lib/strata/blobs" {
		t.Fatalf("BlobStore.LocalFS.Path = %q, want /var/lib/strata/blobs", cfg.BlobStore.LocalFS.Path)
	}
	if cfg.Sched.MemCommitRatio != 0.9 {
		t.Fatalf("MemCommitRatio = %v, want 0.9", cfg.Sched.MemCommitRatio)
	}
	if cfg.GC.Grace.Std() != 24*time.Hour {
		t.Fatalf("GC.Grace = %v, want 24h", cfg.GC.Grace.Std())
	}
	if got, want := cfg.DBPath(), filepath.Join("/var/lib/strata", "strata.db"); got != want {
		t.Fatalf("DBPath() = %q, want %q", got, want)
	}
}

func TestExampleConfigValid(t *testing.T) {
	examplePath := filepath.Join("..", "..", "config.example.yaml")
	cfg, err := config.LoadWithEnv(examplePath, nil)
	if err != nil {
		t.Fatalf("loading config.example.yaml failed: %v", err)
	}
	if cfg.Runtime.Driver != "crun" {
		t.Fatalf("Runtime.Driver = %q, want crun", cfg.Runtime.Driver)
	}
}

func TestYAMLAndEnvOverrides(t *testing.T) {
	yamlCfg := `
data_dir: /srv/strata
runtime:
  driver: runsc
net:
  cidr: 10.99.0.0/16
  blocked_ports: [25]
gc:
  grace: 12h
`
	env := map[string]string{
		"STRATA_DATA_DIR":            "/mnt/strata-xfs",
		"STRATA_RUNTIME_DRIVER":      "runc",
		"STRATA_NET_BLOCKED_PORTS":   "25,465,587,2525",
		"STRATA_NET_DNS_UPSTREAMS":   "9.9.9.9, 1.1.1.1",
		"STRATA_GC_GRACE":            "48h",
		"STRATA_ABUSE_AUTO_THROTTLE": "true",
		"STRATA_LOG_LEVEL":           "DEBUG",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	cfg, err := config.LoadFromReader(strings.NewReader(yamlCfg), lookup)
	if err != nil {
		t.Fatalf("LoadFromReader failed: %v", err)
	}
	if cfg.DataDir != "/mnt/strata-xfs" {
		t.Fatalf("DataDir = %q, want /mnt/strata-xfs", cfg.DataDir)
	}
	if cfg.BlobStore.LocalFS.Path != "/mnt/strata-xfs/blobs" {
		t.Fatalf("derived BlobStore.LocalFS.Path = %q, want /mnt/strata-xfs/blobs", cfg.BlobStore.LocalFS.Path)
	}
	if cfg.Runtime.Driver != "runc" {
		t.Fatalf("Runtime.Driver = %q, want runc", cfg.Runtime.Driver)
	}
	if len(cfg.Net.BlockedPorts) != 4 || cfg.Net.BlockedPorts[3] != 2525 {
		t.Fatalf("BlockedPorts = %v, want [25 465 587 2525]", cfg.Net.BlockedPorts)
	}
	if len(cfg.Net.DNSUpstreams) != 2 || cfg.Net.DNSUpstreams[0] != "9.9.9.9" {
		t.Fatalf("DNSUpstreams = %v, want [9.9.9.9 1.1.1.1]", cfg.Net.DNSUpstreams)
	}
	if cfg.GC.Grace.Std() != 48*time.Hour {
		t.Fatalf("GC.Grace = %v, want 48h", cfg.GC.Grace.Std())
	}
	if !cfg.Abuse.AutoThrottle {
		t.Fatalf("Abuse.AutoThrottle = false, want true")
	}
	if cfg.Log.Level != "debug" {
		t.Fatalf("Log.Level = %q, want debug", cfg.Log.Level)
	}
}

func TestInvalidConfigsFailWithActionableErrors(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		env     map[string]string
		wantSub string
	}{
		{
			name:    "unknown field rejected",
			yaml:    "unknown_key: 123\n",
			wantSub: "unknown_key",
		},
		{
			name:    "inline secret rejected as unknown field",
			yaml:    "keys:\n  local:\n    master_key: inline-secret\n",
			wantSub: "master_key",
		},
		{
			name:    "relative data_dir rejected",
			yaml:    "data_dir: relative/path\n",
			wantSub: "data_dir must be an absolute path",
		},
		{
			name:    "tcp without tls rejected",
			yaml:    "listen:\n  tcp: 127.0.0.1:8443\n",
			wantSub: "listen.tcp requires tls.cert and tls.key",
		},
		{
			name: "tcp with tls but no client auth rejected",
			yaml: `
listen:
  tcp: 127.0.0.1:8443
tls:
  cert: /etc/strata/server.crt
  key: /etc/strata/server.key
`,
			wantSub: "deny-by-default",
		},
		{
			name:    "invalid runtime driver rejected",
			yaml:    "runtime:\n  driver: docker\n",
			wantSub: "runtime.driver",
		},
		{
			name:    "memory overcommit rejected",
			yaml:    "sched:\n  mem_commit_ratio: 1.5\n",
			wantSub: "mem_commit_ratio",
		},
		{
			name:    "invalid quota mode rejected",
			yaml:    "quota:\n  mode: btrfs-qgroup\n",
			wantSub: "quota.mode",
		},
		{
			name:    "chunk ordering rejected",
			yaml:    "chunk:\n  min: 1048576\n  avg: 262144\n  max: 4194304\n",
			wantSub: "chunk.avg",
		},
		{
			name:    "chunk max above 16 MiB rejected",
			yaml:    "chunk:\n  max: 33554432\n",
			wantSub: "16 MiB",
		},
		{
			name:    "http blobstore without token_file rejected",
			yaml:    "blobstore:\n  type: http\n  http:\n    url: https://blobs.example.invalid\n",
			wantSub: "blobstore.http.token_file",
		},
		{
			name:    "invalid cidr rejected",
			yaml:    "net:\n  cidr: not-a-cidr\n",
			wantSub: "net.cidr is invalid",
		},
		{
			name:    "invalid blocked port rejected",
			yaml:    "net:\n  blocked_ports: [0]\n",
			wantSub: "blocked_ports",
		},
		{
			name:    "bad env integer reported",
			env:     map[string]string{"STRATA_EVENTS_RING": "not-an-int"},
			wantSub: "STRATA_EVENTS_RING",
		},
		{
			name:    "gc grace below 1h floor rejected",
			yaml:    "gc:\n  grace: 30m\n",
			wantSub: "gc.grace must be >= 1h",
		},
		{
			name:    "hooks allow_cidrs link-local rejected",
			yaml:    "hooks:\n  allow_cidrs: [169.254.0.0/16]\n",
			wantSub: "link-local",
		},
		{
			name:    "hooks allow_cidrs ipv6 link-local rejected",
			yaml:    "hooks:\n  allow_cidrs: [\"fe80::/10\"]\n",
			wantSub: "link-local",
		},
		{
			name:    "hooks allow_cidrs bridge overlap rejected",
			yaml:    "net:\n  cidr: 10.88.0.0/16\nhooks:\n  allow_cidrs: [10.88.1.0/24]\n",
			wantSub: "bridge CIDR",
		},
		{
			name:    "hooks allow_cidrs broader than /8 rejected",
			yaml:    "hooks:\n  allow_cidrs: [32.0.0.0/4]\n",
			wantSub: "broader than /8",
		},
		{
			name:    "hooks allow_cidrs ipv6 discard rejected",
			yaml:    "hooks:\n  allow_cidrs: [\"100::/64\"]\n",
			wantSub: "discard",
		},
		{
			name:    "hooks allow_hosts metadata rejected",
			yaml:    "hooks:\n  allow_hosts: [169.254.169.254]\n",
			wantSub: "metadata",
		},
		{
			name:    "bad env duration reported",
			env:     map[string]string{"STRATA_GC_GRACE": "forever"},
			wantSub: "STRATA_GC_GRACE",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lookup := func(k string) (string, bool) {
				if tc.env == nil {
					return "", false
				}
				v, ok := tc.env[k]
				return v, ok
			}
			_, err := config.LoadFromReader(strings.NewReader(tc.yaml), lookup)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantSub)
			}
		})
	}
}
