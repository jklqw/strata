package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Load reads configuration from path (if non-empty), overlays STRATA_* environment
// variables from os.LookupEnv, normalizes derived defaults, and validates all fields.
func Load(path string) (*Config, error) {
	return LoadWithEnv(path, os.LookupEnv)
}

// LoadWithEnv loads configuration from path (if non-empty) using a custom env lookup function.
func LoadWithEnv(path string, lookup func(string) (string, bool)) (*Config, error) {
	if path == "" {
		return LoadFromReader(nil, lookup)
	}
	clean := filepath.Clean(path)
	data, err := os.ReadFile(clean)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", clean, err)
	}
	return LoadFromReader(bytes.NewReader(data), lookup)
}

// LoadFromReader decodes YAML from r onto Default(), applies STRATA_* env overrides,
// normalizes derived paths, and runs Validate.
func LoadFromReader(r io.Reader, lookup func(string) (string, bool)) (*Config, error) {
	cfg := Default()
	if r != nil {
		raw, err := io.ReadAll(io.LimitReader(r, 1<<20))
		if err != nil {
			return nil, fmt.Errorf("read config stream: %w", err)
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			dec := yaml.NewDecoder(bytes.NewReader(raw))
			dec.KnownFields(true)
			if err := dec.Decode(cfg); err != nil {
				return nil, fmt.Errorf("parse yaml config: %w", err)
			}
			var trailing any
			if err := dec.Decode(&trailing); err == nil {
				return nil, errors.New("parse yaml config: multiple YAML documents are not allowed")
			} else if !errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("parse yaml config trailing content: %w", err)
			}
		}
	}

	if lookup != nil {
		if err := cfg.ApplyEnv(lookup); err != nil {
			return nil, err
		}
	}

	cfg.normalize()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) normalize() {
	c.DataDir = cleanIfNonEmpty(c.DataDir)
	c.Listen.Unix = cleanIfNonEmpty(c.Listen.Unix)
	c.Listen.BearerTokenFile = cleanIfNonEmpty(c.Listen.BearerTokenFile)
	c.TLS.Cert = cleanIfNonEmpty(c.TLS.Cert)
	c.TLS.Key = cleanIfNonEmpty(c.TLS.Key)
	c.TLS.ClientCA = cleanIfNonEmpty(c.TLS.ClientCA)
	c.Runtime.Driver = strings.ToLower(strings.TrimSpace(c.Runtime.Driver))
	c.Runtime.Binary = cleanIfNonEmpty(c.Runtime.Binary)
	c.Runtime.Root = cleanIfNonEmpty(c.Runtime.Root)
	c.Quota.Mode = strings.ToLower(strings.TrimSpace(c.Quota.Mode))
	c.BlobStore.Type = strings.ToLower(strings.TrimSpace(c.BlobStore.Type))
	c.BlobStore.LocalFS.Path = cleanIfNonEmpty(c.BlobStore.LocalFS.Path)
	if c.BlobStore.Type == "localfs" && c.BlobStore.LocalFS.Path == "" && c.DataDir != "" {
		c.BlobStore.LocalFS.Path = filepath.Join(c.DataDir, "blobs")
	}
	c.BlobStore.HTTP.TokenFile = cleanIfNonEmpty(c.BlobStore.HTTP.TokenFile)
	c.BlobStore.HTTP.CA = cleanIfNonEmpty(c.BlobStore.HTTP.CA)
	c.Keys.Type = strings.ToLower(strings.TrimSpace(c.Keys.Type))
	c.Keys.Local.MasterKeyFile = cleanIfNonEmpty(c.Keys.Local.MasterKeyFile)
	c.Keys.HTTP.TokenFile = cleanIfNonEmpty(c.Keys.HTTP.TokenFile)
	c.Keys.HTTP.CA = cleanIfNonEmpty(c.Keys.HTTP.CA)
	c.Crypto.Cipher = strings.ToLower(strings.TrimSpace(c.Crypto.Cipher))
	c.Log.Level = strings.ToLower(strings.TrimSpace(c.Log.Level))
	c.Log.Format = strings.ToLower(strings.TrimSpace(c.Log.Format))
}

func cleanIfNonEmpty(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	return filepath.Clean(p)
}

// ApplyEnv overlays STRATA_* environment variables onto Config.
func (c *Config) ApplyEnv(lookup func(string) (string, bool)) error {
	var errs []error

	setStr := func(name string, dst *string) {
		if v, ok := lookup(name); ok {
			*dst = v
		}
	}
	setInt := func(name string, dst *int) {
		v, ok := lookup(name)
		if !ok {
			return
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			errs = append(errs, fmt.Errorf("env %s: invalid integer %q: %w", name, v, err))
			return
		}
		*dst = parsed
	}
	setInt64 := func(name string, dst *int64) {
		v, ok := lookup(name)
		if !ok {
			return
		}
		parsed, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			errs = append(errs, fmt.Errorf("env %s: invalid int64 %q: %w", name, v, err))
			return
		}
		*dst = parsed
	}
	setUint32 := func(name string, dst *uint32) {
		v, ok := lookup(name)
		if !ok {
			return
		}
		parsed, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
		if err != nil {
			errs = append(errs, fmt.Errorf("env %s: invalid uint32 %q: %w", name, v, err))
			return
		}
		*dst = uint32(parsed)
	}
	setFloat64 := func(name string, dst *float64) {
		v, ok := lookup(name)
		if !ok {
			return
		}
		parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			errs = append(errs, fmt.Errorf("env %s: invalid float %q: %w", name, v, err))
			return
		}
		*dst = parsed
	}
	setBool := func(name string, dst *bool) {
		v, ok := lookup(name)
		if !ok {
			return
		}
		parsed, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			errs = append(errs, fmt.Errorf("env %s: invalid bool %q: %w", name, v, err))
			return
		}
		*dst = parsed
	}
	setDuration := func(name string, dst *Duration) {
		v, ok := lookup(name)
		if !ok {
			return
		}
		parsed, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			errs = append(errs, fmt.Errorf("env %s: invalid duration %q: %w", name, v, err))
			return
		}
		*dst = Duration(parsed)
	}
	setCSV := func(name string, dst *[]string) {
		v, ok := lookup(name)
		if !ok {
			return
		}
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			*dst = nil
			return
		}
		parts := strings.Split(trimmed, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}
		*dst = out
	}
	setIntCSV := func(name string, dst *[]int) {
		v, ok := lookup(name)
		if !ok {
			return
		}
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			*dst = nil
			return
		}
		parts := strings.Split(trimmed, ",")
		out := make([]int, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			n, err := strconv.Atoi(p)
			if err != nil {
				errs = append(errs, fmt.Errorf("env %s: invalid integer item %q: %w", name, p, err))
				return
			}
			out = append(out, n)
		}
		*dst = out
	}

	setStr("STRATA_DATA_DIR", &c.DataDir)
	setStr("STRATA_LISTEN_UNIX", &c.Listen.Unix)
	setStr("STRATA_LISTEN_UNIX_GROUP", &c.Listen.UnixGroup)
	setStr("STRATA_LISTEN_TCP", &c.Listen.TCP)
	setStr("STRATA_LISTEN_BEARER_TOKEN_FILE", &c.Listen.BearerTokenFile)
	setInt64("STRATA_LISTEN_MAX_REQUEST_BYTES", &c.Listen.MaxRequestBytes)

	setStr("STRATA_TLS_CERT", &c.TLS.Cert)
	setStr("STRATA_TLS_KEY", &c.TLS.Key)
	setStr("STRATA_TLS_CLIENT_CA", &c.TLS.ClientCA)

	setStr("STRATA_RUNTIME_DRIVER", &c.Runtime.Driver)
	setStr("STRATA_RUNTIME_BINARY", &c.Runtime.Binary)
	setStr("STRATA_RUNTIME_ROOT", &c.Runtime.Root)

	setUint32("STRATA_USERNS_POOL_BASE", &c.Userns.Pool.Base)
	setUint32("STRATA_USERNS_POOL_SIZE", &c.Userns.Pool.Size)
	setUint32("STRATA_USERNS_POOL_COUNT", &c.Userns.Pool.Count)

	setStr("STRATA_NET_BRIDGE", &c.Net.Bridge)
	setStr("STRATA_NET_CIDR", &c.Net.CIDR)
	setCSV("STRATA_NET_DNS_UPSTREAMS", &c.Net.DNSUpstreams)
	setIntCSV("STRATA_NET_BLOCKED_PORTS", &c.Net.BlockedPorts)
	setCSV("STRATA_NET_ALLOW_PRIVATE", &c.Net.AllowPrivate)

	setStr("STRATA_QUOTA_MODE", &c.Quota.Mode)
	setUint32("STRATA_QUOTA_PROJ_ID_BASE", &c.Quota.ProjIDBase)

	setInt64("STRATA_LIMITS_MAX_MEMORY_MB", &c.Limits.Max.MemoryMB)
	setInt64("STRATA_LIMITS_MAX_CPU_MILLIS", &c.Limits.Max.CPUMillis)
	setInt64("STRATA_LIMITS_MAX_CPU_BURST_MILLIS", &c.Limits.Max.CPUBurstMillis)
	setInt64("STRATA_LIMITS_MAX_PIDS", &c.Limits.Max.PIDs)
	setInt64("STRATA_LIMITS_MAX_DISK_MB", &c.Limits.Max.DiskMB)
	setInt64("STRATA_LIMITS_MAX_NET_EGRESS_KBPS", &c.Limits.Max.NetEgressKBps)

	setFloat64("STRATA_SCHED_MEM_COMMIT_RATIO", &c.Sched.MemCommitRatio)
	setFloat64("STRATA_SCHED_CPU_OVERCOMMIT", &c.Sched.CPUOvercommit)
	setInt("STRATA_SCHED_DISK_FREE_WATERMARK_PCT", &c.Sched.DiskFreeWatermarkPct)
	setInt("STRATA_SCHED_MAX_SANDBOXES", &c.Sched.MaxSandboxes)

	setStr("STRATA_BLOBSTORE_TYPE", &c.BlobStore.Type)
	setStr("STRATA_BLOBSTORE_LOCALFS_PATH", &c.BlobStore.LocalFS.Path)
	setStr("STRATA_BLOBSTORE_HTTP_URL", &c.BlobStore.HTTP.URL)
	setStr("STRATA_BLOBSTORE_HTTP_TOKEN_FILE", &c.BlobStore.HTTP.TokenFile)
	setStr("STRATA_BLOBSTORE_HTTP_CA", &c.BlobStore.HTTP.CA)

	setStr("STRATA_KEYS_TYPE", &c.Keys.Type)
	setStr("STRATA_KEYS_LOCAL_MASTER_KEY_FILE", &c.Keys.Local.MasterKeyFile)
	setStr("STRATA_KEYS_HTTP_URL", &c.Keys.HTTP.URL)
	setStr("STRATA_KEYS_HTTP_TOKEN_FILE", &c.Keys.HTTP.TokenFile)
	setStr("STRATA_KEYS_HTTP_CA", &c.Keys.HTTP.CA)

	setStr("STRATA_CRYPTO_CIPHER", &c.Crypto.Cipher)

	setInt("STRATA_CHUNK_MIN", &c.Chunk.Min)
	setInt("STRATA_CHUNK_AVG", &c.Chunk.Avg)
	setInt("STRATA_CHUNK_MAX", &c.Chunk.Max)

	setInt("STRATA_CHECKPOINT_PARALLELISM", &c.Checkpoint.Parallelism)
	setInt("STRATA_CHECKPOINT_ZSTD_LEVEL", &c.Checkpoint.ZstdLevel)
	setInt("STRATA_CHECKPOINT_KEEP_LAST_AUTO", &c.Checkpoint.KeepLastAuto)
	setInt("STRATA_CHECKPOINT_KEEP_DAILY", &c.Checkpoint.KeepDaily)
	setInt("STRATA_CHECKPOINT_KEEP_WEEKLY", &c.Checkpoint.KeepWeekly)
	setInt("STRATA_CHECKPOINT_EVICT_TRASH_MINUTES", &c.Checkpoint.EvictTrashMinutes)

	setDuration("STRATA_GC_GRACE", &c.GC.Grace)
	setFloat64("STRATA_GC_MIN_REFERENCED_FRACTION", &c.GC.MinReferencedFraction)
	setInt("STRATA_GC_BATCH_SIZE", &c.GC.BatchSize)
	setInt("STRATA_GC_MAX_DELETES_PER_SEC", &c.GC.MaxDeletesPerSec)

	setInt("STRATA_IDLE_DEFAULTS_FREEZE_AFTER_S", &c.Idle.Defaults.FreezeAfterS)
	setInt("STRATA_IDLE_DEFAULTS_STOP_AFTER_S", &c.Idle.Defaults.StopAfterS)
	setInt("STRATA_IDLE_DEFAULTS_EVICT_AFTER_S", &c.Idle.Defaults.EvictAfterS)
	setFloat64("STRATA_IDLE_DEFAULTS_CPU_PCT", &c.Idle.Defaults.CPUPct)

	setInt("STRATA_CACHE_MAX_GB", &c.Cache.MaxGB)

	setFloat64("STRATA_ABUSE_CPU_PCT", &c.Abuse.CPUPct)
	setDuration("STRATA_ABUSE_WINDOW", &c.Abuse.Window)
	setInt("STRATA_ABUSE_CONN_RATE_PER_S", &c.Abuse.ConnRatePerS)
	setInt("STRATA_ABUSE_SCAN_PORTS", &c.Abuse.ScanPorts)
	setBool("STRATA_ABUSE_AUTO_THROTTLE", &c.Abuse.AutoThrottle)

	setInt("STRATA_EVENTS_RING", &c.Events.Ring)
	setStr("STRATA_LOG_LEVEL", &c.Log.Level)
	setStr("STRATA_LOG_FORMAT", &c.Log.Format)
	setDuration("STRATA_HOOKS_TIMEOUT", &c.Hooks.Timeout)
	setDuration("STRATA_HOOKS_MAX_TIMEOUT", &c.Hooks.MaxTimeout)
	setInt("STRATA_HOOKS_MAX_ATTEMPTS", &c.Hooks.MaxAttempts)
	setDuration("STRATA_HOOKS_BACKOFF_BASE", &c.Hooks.BackoffBase)
	setStr("STRATA_HOOKS_SECRETS_DIR", &c.Hooks.SecretsDir)
	setStr("STRATA_HOOKS_CA_FILE", &c.Hooks.CAFile)
	setCSV("STRATA_HOOKS_ALLOW_CIDRS", &c.Hooks.AllowCIDRs)
	setCSV("STRATA_HOOKS_ALLOW_HOSTS", &c.Hooks.AllowHosts)
	setInt("STRATA_HOOKS_MAX_CONCURRENT", &c.Hooks.MaxConcurrent)
	setInt("STRATA_HOOKS_MAX_PER_SANDBOX_PER_MINUTE", &c.Hooks.MaxPerSandboxPerMinute)
	setInt64("STRATA_HOOKS_MAX_RESPONSE_BYTES", &c.Hooks.MaxResponseBytes)
	setBool("STRATA_EXPERIMENTAL_REBASE", &c.Experimental.Rebase)

	return errors.Join(errs...)
}
