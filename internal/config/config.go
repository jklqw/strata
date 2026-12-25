package config

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"
)

// DefaultPath is the standard daemon configuration file path.
const DefaultPath = "/etc/strata/config.yaml"

// Duration wraps time.Duration with human-readable YAML and JSON marshaling.
type Duration time.Duration

// UnmarshalYAML parses a Go duration string (e.g. "24h", "5m") or integer seconds.
func (d *Duration) UnmarshalYAML(unmarshal func(any) error) error {
	var raw string
	if err := unmarshal(&raw); err == nil {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", raw, err)
		}
		*d = Duration(parsed)
		return nil
	}
	var secs int64
	if err := unmarshal(&secs); err == nil {
		*d = Duration(time.Duration(secs) * time.Second)
		return nil
	}
	return fmt.Errorf("duration must be a Go duration string (e.g. \"24h\") or integer seconds")
}

// MarshalYAML encodes the duration as a Go duration string.
func (d Duration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

// UnmarshalJSON parses a JSON string duration or integer nanoseconds.
func (d *Duration) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err == nil {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", raw, err)
		}
		*d = Duration(parsed)
		return nil
	}
	var ns int64
	if err := json.Unmarshal(data, &ns); err != nil {
		return fmt.Errorf("duration must be a string or integer: %w", err)
	}
	*d = Duration(time.Duration(ns))
	return nil
}

// MarshalJSON encodes the duration as a JSON string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// Std returns the underlying time.Duration value.
func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

// Config defines the full stratad configuration (§16, Appendix C).
type Config struct {
	DataDir      string             `yaml:"data_dir" json:"data_dir"`
	Listen       ListenConfig       `yaml:"listen" json:"listen"`
	TLS          TLSConfig          `yaml:"tls" json:"tls"`
	Runtime      RuntimeConfig      `yaml:"runtime" json:"runtime"`
	Userns       UsernsConfig       `yaml:"userns" json:"userns"`
	Net          NetConfig          `yaml:"net" json:"net"`
	Quota        QuotaConfig        `yaml:"quota" json:"quota"`
	Limits       LimitsConfig       `yaml:"limits" json:"limits"`
	Sched        SchedConfig        `yaml:"sched" json:"sched"`
	BlobStore    BlobStoreConfig    `yaml:"blobstore" json:"blobstore"`
	Keys         KeysConfig         `yaml:"keys" json:"keys"`
	Crypto       CryptoConfig       `yaml:"crypto" json:"crypto"`
	Chunk        ChunkConfig        `yaml:"chunk" json:"chunk"`
	Checkpoint   CheckpointConfig   `yaml:"checkpoint" json:"checkpoint"`
	GC           GCConfig           `yaml:"gc" json:"gc"`
	Idle         IdleConfig         `yaml:"idle" json:"idle"`
	Cache        CacheConfig        `yaml:"cache" json:"cache"`
	Abuse        AbuseConfig        `yaml:"abuse" json:"abuse"`
	Host         HostConfig         `yaml:"host" json:"host"`
	Metrics      MetricsConfig      `yaml:"metrics" json:"metrics"`
	Events       EventsConfig       `yaml:"events" json:"events"`
	Log          LogConfig          `yaml:"log" json:"log"`
	Hooks        HooksConfig        `yaml:"hooks" json:"hooks"`
	Experimental ExperimentalConfig `yaml:"experimental" json:"experimental"`
}

// ListenConfig configures daemon API listeners and authentication inputs.
type ListenConfig struct {
	Unix                 string  `yaml:"unix" json:"unix"`
	UnixGroup            string  `yaml:"unix_group" json:"unix_group"`
	TCP                  string  `yaml:"tcp" json:"tcp"`
	BearerTokenFile      string  `yaml:"bearer_token_file" json:"bearer_token_file"`
	MaxRequestBytes      int64   `yaml:"max_request_bytes" json:"max_request_bytes"`
	RateLimitReadRPS     float64 `yaml:"rate_limit_read_rps" json:"rate_limit_read_rps"`
	RateLimitReadBurst   int     `yaml:"rate_limit_read_burst" json:"rate_limit_read_burst"`
	RateLimitMutateRPS   float64 `yaml:"rate_limit_mutate_rps" json:"rate_limit_mutate_rps"`
	RateLimitMutateBurst int     `yaml:"rate_limit_mutate_burst" json:"rate_limit_mutate_burst"`
}

// TLSConfig configures server and mTLS client verification certificates.
type TLSConfig struct {
	Cert     string `yaml:"cert" json:"cert"`
	Key      string `yaml:"key" json:"key"`
	ClientCA string `yaml:"client_ca" json:"client_ca"`
}

// RuntimeConfig configures the OCI runtime driver (ADR-0001).
type RuntimeConfig struct {
	Driver string `yaml:"driver" json:"driver"`
	Binary string `yaml:"binary" json:"binary"`
	Root   string `yaml:"root" json:"root"`
}

// UsernsConfig configures user namespace allocation.
type UsernsConfig struct {
	Pool UsernsPoolConfig `yaml:"pool" json:"pool"`
}

// UsernsPoolConfig defines contiguous host UID/GID slice ranges (ADR-0003).
type UsernsPoolConfig struct {
	Base  uint32 `yaml:"base" json:"base"`
	Size  uint32 `yaml:"size" json:"size"`
	Count uint32 `yaml:"count" json:"count"`
}

// NetConfig configures the sandbox bridge, IPAM CIDR, DNS, and egress policy.
type NetConfig struct {
	Bridge       string   `yaml:"bridge" json:"bridge"`
	CIDR         string   `yaml:"cidr" json:"cidr"`
	DNSUpstreams []string `yaml:"dns_upstreams" json:"dns_upstreams"`
	BlockedPorts []int    `yaml:"blocked_ports" json:"blocked_ports"`
	AllowPrivate []string `yaml:"allow_private" json:"allow_private"`
}

// QuotaConfig configures filesystem disk quota enforcement (ADR-0004).
type QuotaConfig struct {
	Mode       string `yaml:"mode" json:"mode"`
	ProjIDBase uint32 `yaml:"proj_id_base" json:"proj_id_base"`
}

// LimitsConfig groups sandbox resource ceiling defaults.
type LimitsConfig struct {
	Max SandboxLimitsConfig `yaml:"max" json:"max"`
}

// SandboxLimitsConfig specifies host-enforced hard maximum limits per sandbox.
type SandboxLimitsConfig struct {
	MemoryMB       int64 `yaml:"memory_mb" json:"memory_mb"`
	CPUMillis      int64 `yaml:"cpu_millis" json:"cpu_millis"`
	CPUBurstMillis int64 `yaml:"cpu_burst_millis" json:"cpu_burst_millis"`
	PIDs           int64 `yaml:"pids" json:"pids"`
	DiskMB         int64 `yaml:"disk_mb" json:"disk_mb"`
	NetEgressKBps  int64 `yaml:"net_egress_kbps" json:"net_egress_kbps"`
}

// SchedConfig configures host admission control and capacity budgets.
type SchedConfig struct {
	MemCommitRatio       float64 `yaml:"mem_commit_ratio" json:"mem_commit_ratio"`
	CPUOvercommit        float64 `yaml:"cpu_overcommit" json:"cpu_overcommit"`
	DiskFreeWatermarkPct int     `yaml:"disk_free_watermark_pct" json:"disk_free_watermark_pct"`
	MaxSandboxes         int     `yaml:"max_sandboxes" json:"max_sandboxes"`
}

// BlobStoreConfig configures checkpoint blob storage (Appendix A.1).
type BlobStoreConfig struct {
	Type    string                 `yaml:"type" json:"type"`
	LocalFS LocalFSBlobStoreConfig `yaml:"localfs" json:"localfs"`
	HTTP    HTTPBlobStoreConfig    `yaml:"http" json:"http"`
}

// LocalFSBlobStoreConfig configures local filesystem blob storage.
type LocalFSBlobStoreConfig struct {
	Path string `yaml:"path" json:"path"`
}

// HTTPBlobStoreConfig configures remote HTTP blob storage.
type HTTPBlobStoreConfig struct {
	URL       string `yaml:"url" json:"url"`
	TokenFile string `yaml:"token_file" json:"token_file"`
	CA        string `yaml:"ca" json:"ca"`
}

// KeysConfig configures per-owner encryption key derivation (Appendix A.2, ADR-0007).
type KeysConfig struct {
	Type  string          `yaml:"type" json:"type"`
	Local LocalKeysConfig `yaml:"local" json:"local"`
	HTTP  HTTPKeysConfig  `yaml:"http" json:"http"`
}

// LocalKeysConfig configures a local root master key file.
type LocalKeysConfig struct {
	MasterKeyFile string `yaml:"master_key_file" json:"master_key_file"`
}

// HTTPKeysConfig configures a remote Hearth key provider endpoint.
type HTTPKeysConfig struct {
	URL       string `yaml:"url" json:"url"`
	TokenFile string `yaml:"token_file" json:"token_file"`
	CA        string `yaml:"ca" json:"ca"`
}

// CryptoConfig configures checkpoint encryption cipher selection (ADR-0006).
type CryptoConfig struct {
	Cipher string `yaml:"cipher" json:"cipher"`
}

// ChunkConfig configures FastCDC chunk size bounds in bytes (Appendix C).
type ChunkConfig struct {
	Min int `yaml:"min" json:"min"`
	Avg int `yaml:"avg" json:"avg"`
	Max int `yaml:"max" json:"max"`
}

// CheckpointConfig configures snapshot concurrency, compression level, and default retention.
type CheckpointConfig struct {
	Parallelism       int `yaml:"parallelism" json:"parallelism"`
	ZstdLevel         int `yaml:"zstd_level" json:"zstd_level"`
	KeepLastAuto      int `yaml:"keep_last_auto" json:"keep_last_auto"`
	KeepDaily         int `yaml:"keep_daily" json:"keep_daily"`
	KeepWeekly        int `yaml:"keep_weekly" json:"keep_weekly"`
	EvictTrashMinutes int `yaml:"evict_trash_minutes" json:"evict_trash_minutes"`
}

// GCConfig configures unreferenced chunk garbage collection retention and safety brakes.
type GCConfig struct {
	Grace                 Duration `yaml:"grace" json:"grace"`
	MinReferencedFraction float64  `yaml:"min_referenced_fraction" json:"min_referenced_fraction"`
	BatchSize             int      `yaml:"batch_size" json:"batch_size"`
	MaxDeletesPerSec      int      `yaml:"max_deletes_per_sec" json:"max_deletes_per_sec"`
}

// IdleConfig configures default sandbox idle timeouts.
type IdleConfig struct {
	Defaults IdleDefaultsConfig `yaml:"defaults" json:"defaults"`
}

// IdleDefaultsConfig specifies default idle freeze, stop, and eviction thresholds.
type IdleDefaultsConfig struct {
	FreezeAfterS int     `yaml:"freeze_after_s" json:"freeze_after_s"`
	StopAfterS   int     `yaml:"stop_after_s" json:"stop_after_s"`
	EvictAfterS  int     `yaml:"evict_after_s" json:"evict_after_s"`
	CPUPct       float64 `yaml:"cpu_pct" json:"cpu_pct"`
}

// CacheConfig configures the local encrypted-chunk LRU cache.
type CacheConfig struct {
	MaxGB int `yaml:"max_gb" json:"max_gb"`
}

// AbuseConfig configures resource and network abuse detection thresholds.
type AbuseConfig struct {
	Enabled            bool     `yaml:"enabled" json:"enabled"`
	CPUPct             float64  `yaml:"cpu_pct" json:"cpu_pct"`
	Window             Duration `yaml:"window" json:"window"`
	Cooldown           Duration `yaml:"cooldown" json:"cooldown"`
	ConnRatePerS       int      `yaml:"conn_rate_per_s" json:"conn_rate_per_s"`
	ScanPorts          int      `yaml:"scan_ports" json:"scan_ports"`
	BlockedPortHits    int64    `yaml:"blocked_port_hits" json:"blocked_port_hits"`
	BWPct              float64  `yaml:"bw_pct" json:"bw_pct"`
	AutoThrottle       bool     `yaml:"auto_throttle" json:"auto_throttle"`
	ThrottleCPUMillis  int64    `yaml:"throttle_cpu_millis" json:"throttle_cpu_millis"`
	ThrottleEgressKBps int64    `yaml:"throttle_egress_kbps" json:"throttle_egress_kbps"`
}

// HostConfig reserves host OS/daemon headroom subtracted from allocatable sandbox capacity.
type HostConfig struct {
	ReserveMemMB     int64 `yaml:"reserve_mem_mb" json:"reserve_mem_mb"`
	ReserveCPUMillis int64 `yaml:"reserve_cpu_millis" json:"reserve_cpu_millis"`
	ReserveDiskMB    int64 `yaml:"reserve_disk_mb" json:"reserve_disk_mb"`
}

// MetricsConfig configures the optional loopback Prometheus /metrics TCP listener.
type MetricsConfig struct {
	Listen           string `yaml:"listen" json:"listen"`
	BearerTokenFile  string `yaml:"bearer_token_file" json:"bearer_token_file"`
	MaxSandboxSeries int    `yaml:"max_sandbox_series" json:"max_sandbox_series"`
}

// EventsConfig configures the persisted event ring buffer size.
type EventsConfig struct {
	Ring int `yaml:"ring" json:"ring"`
}

// LogConfig configures structured logging behavior.
type LogConfig struct {
	Level  string `yaml:"level" json:"level"`
	Format string `yaml:"format" json:"format"`
}

// HooksConfig configures lifecycle webhook behavior, secret resolution, retries, and SSRF policy (Appendix A.3).
type HooksConfig struct {
	Timeout                Duration `yaml:"timeout" json:"timeout"`
	MaxTimeout             Duration `yaml:"max_timeout" json:"max_timeout"`
	MaxAttempts            int      `yaml:"max_attempts" json:"max_attempts"`
	BackoffBase            Duration `yaml:"backoff_base" json:"backoff_base"`
	SecretsDir             string   `yaml:"secrets_dir" json:"secrets_dir"`
	CAFile                 string   `yaml:"ca_file" json:"ca_file"`
	AllowCIDRs             []string `yaml:"allow_cidrs" json:"allow_cidrs"`
	AllowHosts             []string `yaml:"allow_hosts" json:"allow_hosts"`
	MaxConcurrent          int      `yaml:"max_concurrent" json:"max_concurrent"`
	MaxPerSandboxPerMinute int      `yaml:"max_per_sandbox_per_minute" json:"max_per_sandbox_per_minute"`
	MaxResponseBytes       int64    `yaml:"max_response_bytes" json:"max_response_bytes"`
}

// ExperimentalConfig toggles opt-in experimental daemon capabilities (default false).
type ExperimentalConfig struct {
	Rebase bool `yaml:"rebase" json:"rebase"`
}

// Default returns a Config populated with Strata's safe production defaults.
func Default() *Config {
	return &Config{
		DataDir: "/var/lib/strata",
		Listen: ListenConfig{
			Unix:                 "/run/strata/strata.sock",
			UnixGroup:            "strata",
			TCP:                  "",
			MaxRequestBytes:      1 << 20, // 1 MiB
			RateLimitReadRPS:     120,
			RateLimitReadBurst:   240,
			RateLimitMutateRPS:   20,
			RateLimitMutateBurst: 40,
		},
		Runtime: RuntimeConfig{
			Driver: "crun",
			Binary: "",
			Root:   "/run/strata/runtime",
		},
		Userns: UsernsConfig{
			Pool: UsernsPoolConfig{
				Base:  200000,
				Size:  65536,
				Count: 4096,
			},
		},
		Net: NetConfig{
			Bridge:       "strata0",
			CIDR:         "10.88.0.0/16",
			DNSUpstreams: []string{"1.1.1.1", "8.8.8.8"},
			BlockedPorts: []int{25, 465, 587},
			AllowPrivate: nil,
		},
		Quota: QuotaConfig{
			Mode:       "xfs-prjquota",
			ProjIDBase: 10000,
		},
		Limits: LimitsConfig{
			Max: SandboxLimitsConfig{
				MemoryMB:       16384,
				CPUMillis:      4000,
				CPUBurstMillis: 8000,
				PIDs:           2048,
				DiskMB:         51200,
				NetEgressKBps:  100000,
			},
		},
		Sched: SchedConfig{
			MemCommitRatio:       0.9,
			CPUOvercommit:        4.0,
			DiskFreeWatermarkPct: 10,
			MaxSandboxes:         200,
		},
		BlobStore: BlobStoreConfig{
			Type: "localfs",
			LocalFS: LocalFSBlobStoreConfig{
				Path: "",
			},
		},
		Keys: KeysConfig{
			Type: "local",
			Local: LocalKeysConfig{
				MasterKeyFile: "/etc/strata/master.key",
			},
		},
		Crypto: CryptoConfig{
			Cipher: "xchacha20poly1305",
		},
		Chunk: ChunkConfig{
			Min: 256 * 1024,
			Avg: 1024 * 1024,
			Max: 4 * 1024 * 1024,
		},
		Checkpoint: CheckpointConfig{
			Parallelism:       4,
			ZstdLevel:         3,
			KeepLastAuto:      5,
			KeepDaily:         0,
			KeepWeekly:        0,
			EvictTrashMinutes: 10,
		},
		GC: GCConfig{
			Grace:                 Duration(24 * time.Hour),
			MinReferencedFraction: 0.10,
			BatchSize:             64,
			MaxDeletesPerSec:      200,
		},
		Idle: IdleConfig{
			Defaults: IdleDefaultsConfig{
				FreezeAfterS: 300,
				StopAfterS:   1800,
				EvictAfterS:  21600,
				CPUPct:       2.0,
			},
		},
		Cache: CacheConfig{
			MaxGB: 20,
		},
		Abuse: AbuseConfig{
			CPUPct:       95.0,
			Window:       Duration(5 * time.Minute),
			ConnRatePerS: 100,
			ScanPorts:    25,
			AutoThrottle: false,
		},
		Events: EventsConfig{
			Ring: 10000,
		},
		Log: LogConfig{
			Level:  "info",
			Format: "json",
		},
		Hooks: HooksConfig{
			Timeout:                Duration(120 * time.Second),
			MaxTimeout:             Duration(300 * time.Second),
			MaxAttempts:            5,
			BackoffBase:            Duration(2 * time.Second),
			SecretsDir:             "/etc/strata/hook-secrets", // #nosec G101 -- default root-owned secret directory path, not a credential
			CAFile:                 "",
			AllowCIDRs:             nil,
			AllowHosts:             nil,
			MaxConcurrent:          8,
			MaxPerSandboxPerMinute: 30,
			MaxResponseBytes:       64 * 1024,
		},
		Experimental: ExperimentalConfig{
			Rebase: false,
		},
	}
}

// LayersDir returns the immutable layer storage root under DataDir.
func (c *Config) LayersDir() string { return filepath.Join(c.DataDir, "layers") }

// ImagesDir returns the image manifest directory under DataDir.
func (c *Config) ImagesDir() string { return filepath.Join(c.DataDir, "images") }

// SandboxesDir returns the per-sandbox state root under DataDir.
func (c *Config) SandboxesDir() string { return filepath.Join(c.DataDir, "sandboxes") }

// CacheChunksDir returns the local encrypted-chunk LRU cache directory.
func (c *Config) CacheChunksDir() string { return filepath.Join(c.DataDir, "cache", "chunks") }

// TmpDir returns the staging directory on the same filesystem as SandboxesDir.
func (c *Config) TmpDir() string { return filepath.Join(c.DataDir, "tmp") }

// DBPath returns the SQLite database path under DataDir.
func (c *Config) DBPath() string { return filepath.Join(c.DataDir, "strata.db") }
