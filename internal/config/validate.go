package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const maxBlobSizeBytes = 16 * 1024 * 1024 // Appendix A.1: <= 16 MiB per blob

// Validate checks every configuration section and returns a joined error with
// actionable field-level diagnostics if anything is invalid.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	c.validatePathsAndListen(add)
	c.validateRuntimeAndQuota(add)
	c.validateNetwork(add)
	c.validateLimitsAndSched(add)
	c.validateStorageAndCrypto(add)
	c.validateOps(add)

	return errors.Join(errs...)
}

func (c *Config) validatePathsAndListen(add func(string, ...any)) {
	if c.DataDir == "" {
		add("data_dir must not be empty")
	} else if !isAbsPOSIXOrOS(c.DataDir) {
		add("data_dir must be an absolute path (got %q)", c.DataDir)
	}

	if c.Listen.Unix == "" && c.Listen.TCP == "" {
		add("at least one listener must be enabled (listen.unix or listen.tcp)")
	}
	if c.Listen.Unix != "" && !isAbsPOSIXOrOS(c.Listen.Unix) {
		add("listen.unix must be an absolute path (got %q)", c.Listen.Unix)
	}
	if c.Listen.MaxRequestBytes <= 0 {
		add("listen.max_request_bytes must be > 0 (got %d)", c.Listen.MaxRequestBytes)
	}
	if c.Listen.TCP != "" {
		if _, _, err := net.SplitHostPort(c.Listen.TCP); err != nil {
			add("listen.tcp must be host:port (got %q): %v", c.Listen.TCP, err)
		}
		if c.TLS.Cert == "" || c.TLS.Key == "" {
			add("listen.tcp requires tls.cert and tls.key (plain HTTP TCP is disallowed)")
		}
		if c.TLS.ClientCA == "" && c.Listen.BearerTokenFile == "" {
			add("listen.tcp requires authentication via tls.client_ca (mTLS) or listen.bearer_token_file (deny-by-default)")
		}
	}
	if (c.TLS.Cert == "") != (c.TLS.Key == "") {
		add("tls.cert and tls.key must both be set when TLS is configured")
	}
}

func (c *Config) validateRuntimeAndQuota(add func(string, ...any)) {
	switch c.Runtime.Driver {
	case "crun", "runc", "runsc":
	default:
		add("runtime.driver must be one of crun, runc, runsc (got %q)", c.Runtime.Driver)
	}
	if c.Runtime.Root != "" && !isAbsPOSIXOrOS(c.Runtime.Root) {
		add("runtime.root must be an absolute path (got %q)", c.Runtime.Root)
	}

	if c.Userns.Pool.Base < 1000 {
		add("userns.pool.base must be >= 1000 to avoid host system UIDs (got %d)", c.Userns.Pool.Base)
	}
	if c.Userns.Pool.Size < 65536 {
		add("userns.pool.size must be >= 65536 to cover 0..65535 UIDs per sandbox (got %d)", c.Userns.Pool.Size)
	}
	if c.Userns.Pool.Count == 0 {
		add("userns.pool.count must be >= 1")
	}
	if uint64(c.Userns.Pool.Base)+uint64(c.Userns.Pool.Size)*uint64(c.Userns.Pool.Count) > uint64(^uint32(0)) {
		add("userns.pool range overflows 32-bit UID space (base=%d size=%d count=%d)", c.Userns.Pool.Base, c.Userns.Pool.Size, c.Userns.Pool.Count)
	}

	switch c.Quota.Mode {
	case "xfs-prjquota", "ext4-prjquota", "soft-du":
	default:
		add("quota.mode must be one of xfs-prjquota, ext4-prjquota, soft-du (got %q)", c.Quota.Mode)
	}
	if c.Quota.ProjIDBase < 1000 {
		add("quota.proj_id_base must be >= 1000 (got %d)", c.Quota.ProjIDBase)
	}
}

func (c *Config) validateNetwork(add func(string, ...any)) {
	if c.Net.Bridge == "" || len(c.Net.Bridge) > 15 || strings.ContainsAny(c.Net.Bridge, " /\t\n") {
		add("net.bridge must be a valid 1..15 char Linux interface name (got %q)", c.Net.Bridge)
	}
	prefix, err := netip.ParsePrefix(c.Net.CIDR)
	if err != nil {
		add("net.cidr is invalid (%q): %v", c.Net.CIDR, err)
	} else {
		if !prefix.Addr().Is4() {
			add("net.cidr must be IPv4 in v0.1 (got %q)", c.Net.CIDR)
		}
		if prefix.Bits() > 28 {
			add("net.cidr prefix /%d is too small; require /28 or larger", prefix.Bits())
		}
	}
	if len(c.Net.DNSUpstreams) == 0 {
		add("net.dns_upstreams must contain at least one IP")
	}
	for _, rawIP := range c.Net.DNSUpstreams {
		if _, err := netip.ParseAddr(rawIP); err != nil {
			add("net.dns_upstreams contains invalid IP %q: %v", rawIP, err)
		}
	}
	for _, port := range c.Net.BlockedPorts {
		if port < 1 || port > 65535 {
			add("net.blocked_ports contains invalid port %d (must be 1..65535)", port)
		}
	}
	for _, rawPrefix := range c.Net.AllowPrivate {
		if _, err := netip.ParsePrefix(rawPrefix); err != nil {
			add("net.allow_private contains invalid CIDR %q: %v", rawPrefix, err)
		}
	}
}

func (c *Config) validateLimitsAndSched(add func(string, ...any)) {
	if c.Limits.Max.MemoryMB <= 0 {
		add("limits.max.memory_mb must be > 0 (got %d)", c.Limits.Max.MemoryMB)
	}
	if c.Limits.Max.CPUMillis <= 0 {
		add("limits.max.cpu_millis must be > 0 (got %d)", c.Limits.Max.CPUMillis)
	}
	if c.Limits.Max.CPUBurstMillis < 0 {
		add("limits.max.cpu_burst_millis must be >= 0 (got %d)", c.Limits.Max.CPUBurstMillis)
	}
	if c.Limits.Max.PIDs <= 0 {
		add("limits.max.pids must be > 0 (got %d)", c.Limits.Max.PIDs)
	}
	if c.Limits.Max.DiskMB <= 0 {
		add("limits.max.disk_mb must be > 0 (got %d)", c.Limits.Max.DiskMB)
	}
	if c.Limits.Max.NetEgressKBps <= 0 {
		add("limits.max.net_egress_kbps must be > 0 (got %d)", c.Limits.Max.NetEgressKBps)
	}

	if c.Sched.MemCommitRatio <= 0 || c.Sched.MemCommitRatio > 1.0 {
		add("sched.mem_commit_ratio must be in (0, 1.0] (no memory overcommit; got %v)", c.Sched.MemCommitRatio)
	}
	if c.Sched.CPUOvercommit < 1.0 {
		add("sched.cpu_overcommit must be >= 1.0 (got %v)", c.Sched.CPUOvercommit)
	}
	if c.Sched.DiskFreeWatermarkPct < 1 || c.Sched.DiskFreeWatermarkPct >= 100 {
		add("sched.disk_free_watermark_pct must be in 1..99 (got %d)", c.Sched.DiskFreeWatermarkPct)
	}
	if c.Sched.MaxSandboxes < 1 {
		add("sched.max_sandboxes must be >= 1 (got %d)", c.Sched.MaxSandboxes)
	}
}

func (c *Config) validateStorageAndCrypto(add func(string, ...any)) {
	switch c.BlobStore.Type {
	case "localfs":
		if c.BlobStore.LocalFS.Path == "" {
			add("blobstore.localfs.path must not be empty when blobstore.type=localfs")
		} else if !isAbsPOSIXOrOS(c.BlobStore.LocalFS.Path) {
			add("blobstore.localfs.path must be an absolute path (got %q)", c.BlobStore.LocalFS.Path)
		}
	case "http":
		validateHTTPURL("blobstore.http.url", c.BlobStore.HTTP.URL, add)
		if c.BlobStore.HTTP.TokenFile == "" {
			add("blobstore.http.token_file must be set when blobstore.type=http")
		}
	default:
		add("blobstore.type must be localfs or http (got %q)", c.BlobStore.Type)
	}

	switch c.Keys.Type {
	case "local":
		if c.Keys.Local.MasterKeyFile == "" {
			add("keys.local.master_key_file must be set when keys.type=local")
		} else if !isAbsPOSIXOrOS(c.Keys.Local.MasterKeyFile) {
			add("keys.local.master_key_file must be an absolute path (got %q)", c.Keys.Local.MasterKeyFile)
		}
	case "http":
		validateHTTPURL("keys.http.url", c.Keys.HTTP.URL, add)
		if c.Keys.HTTP.TokenFile == "" {
			add("keys.http.token_file must be set when keys.type=http")
		}
	default:
		add("keys.type must be local or http (got %q)", c.Keys.Type)
	}

	switch c.Crypto.Cipher {
	case "xchacha20poly1305", "aes256gcm":
	default:
		add("crypto.cipher must be xchacha20poly1305 or aes256gcm (got %q)", c.Crypto.Cipher)
	}

	if c.Chunk.Min < 4096 {
		add("chunk.min must be >= 4096 bytes (got %d)", c.Chunk.Min)
	}
	if c.Chunk.Avg <= c.Chunk.Min {
		add("chunk.avg (%d) must be > chunk.min (%d)", c.Chunk.Avg, c.Chunk.Min)
	}
	if c.Chunk.Max <= c.Chunk.Avg {
		add("chunk.max (%d) must be > chunk.avg (%d)", c.Chunk.Max, c.Chunk.Avg)
	}
	if c.Chunk.Max > maxBlobSizeBytes {
		add("chunk.max (%d) must be <= %d bytes (Appendix A 16 MiB blob cap)", c.Chunk.Max, maxBlobSizeBytes)
	}
	if c.Checkpoint.Parallelism < 1 || c.Checkpoint.Parallelism > 64 {
		add("checkpoint.parallelism must be in 1..64 (got %d)", c.Checkpoint.Parallelism)
	}
	if c.Checkpoint.ZstdLevel < 1 || c.Checkpoint.ZstdLevel > 22 {
		add("checkpoint.zstd_level must be in 1..22 (got %d)", c.Checkpoint.ZstdLevel)
	}
	if c.Checkpoint.KeepLastAuto < 0 {
		add("checkpoint.keep_last_auto must be >= 0 (got %d)", c.Checkpoint.KeepLastAuto)
	}
	if c.Checkpoint.KeepDaily < 0 {
		add("checkpoint.keep_daily must be >= 0 (got %d)", c.Checkpoint.KeepDaily)
	}
	if c.Checkpoint.KeepWeekly < 0 {
		add("checkpoint.keep_weekly must be >= 0 (got %d)", c.Checkpoint.KeepWeekly)
	}
	if c.Checkpoint.EvictTrashMinutes < 0 {
		add("checkpoint.evict_trash_minutes must be >= 0 (got %d)", c.Checkpoint.EvictTrashMinutes)
	}
}

func (c *Config) validateOps(add func(string, ...any)) {
	if c.GC.Grace.Std() < time.Hour {
		add("gc.grace must be >= 1h (got %s)", c.GC.Grace.Std())
	}
	if c.GC.MinReferencedFraction < 0 || c.GC.MinReferencedFraction > 1 {
		add("gc.min_referenced_fraction must be in [0, 1] (got %v)", c.GC.MinReferencedFraction)
	}
	if c.GC.BatchSize < 0 {
		add("gc.batch_size must be >= 0 (got %d)", c.GC.BatchSize)
	}
	if c.GC.MaxDeletesPerSec < 0 {
		add("gc.max_deletes_per_sec must be >= 0 (got %d)", c.GC.MaxDeletesPerSec)
	}
	if c.Idle.Defaults.FreezeAfterS < 0 {
		add("idle.defaults.freeze_after_s must be >= 0 (got %d)", c.Idle.Defaults.FreezeAfterS)
	}
	if c.Idle.Defaults.StopAfterS < 0 {
		add("idle.defaults.stop_after_s must be >= 0 (got %d)", c.Idle.Defaults.StopAfterS)
	}
	if c.Idle.Defaults.EvictAfterS < 0 {
		add("idle.defaults.evict_after_s must be >= 0 (got %d)", c.Idle.Defaults.EvictAfterS)
	}
	if c.Idle.Defaults.CPUPct < 0 || c.Idle.Defaults.CPUPct > 100 {
		add("idle.defaults.cpu_pct must be in [0, 100] (got %v)", c.Idle.Defaults.CPUPct)
	}
	if c.Cache.MaxGB < 0 {
		add("cache.max_gb must be >= 0 (got %d)", c.Cache.MaxGB)
	}
	if c.Abuse.CPUPct <= 0 || c.Abuse.CPUPct > 100 {
		add("abuse.cpu_pct must be in (0, 100] (got %v)", c.Abuse.CPUPct)
	}
	if c.Abuse.Window.Std() <= 0 {
		add("abuse.window must be > 0 (got %s)", c.Abuse.Window.Std())
	}
	if c.Abuse.ConnRatePerS <= 0 {
		add("abuse.conn_rate_per_s must be > 0 (got %d)", c.Abuse.ConnRatePerS)
	}
	if c.Abuse.ScanPorts <= 0 {
		add("abuse.scan_ports must be > 0 (got %d)", c.Abuse.ScanPorts)
	}
	if c.Events.Ring < 100 {
		add("events.ring must be >= 100 (got %d)", c.Events.Ring)
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		add("log.level must be debug, info, warn, or error (got %q)", c.Log.Level)
	}
	switch c.Log.Format {
	case "json", "text":
	default:
		add("log.format must be json or text (got %q)", c.Log.Format)
	}
	if c.Hooks.Timeout.Std() <= 0 {
		add("hooks.timeout must be > 0 (got %s)", c.Hooks.Timeout.Std())
	}
	if c.Hooks.MaxTimeout.Std() <= 0 || c.Hooks.MaxTimeout.Std() > 15*time.Minute {
		add("hooks.max_timeout must be within (0s, 15m] (got %s)", c.Hooks.MaxTimeout.Std())
	} else if c.Hooks.Timeout.Std() > c.Hooks.MaxTimeout.Std() {
		add("hooks.timeout (%s) must not exceed hooks.max_timeout (%s)", c.Hooks.Timeout.Std(), c.Hooks.MaxTimeout.Std())
	}
	if c.Hooks.MaxAttempts < 1 || c.Hooks.MaxAttempts > 20 {
		add("hooks.max_attempts must be in [1, 20] (got %d)", c.Hooks.MaxAttempts)
	}
	if c.Hooks.BackoffBase.Std() <= 0 || c.Hooks.BackoffBase.Std() > time.Minute {
		add("hooks.backoff_base must be within (0s, 60s] (got %s)", c.Hooks.BackoffBase.Std())
	}
	if c.Hooks.SecretsDir != "" && !isAbsPOSIXOrOS(c.Hooks.SecretsDir) {
		add("hooks.secrets_dir must be an absolute path when set (got %q)", c.Hooks.SecretsDir)
	}
	if c.Hooks.CAFile != "" && !isAbsPOSIXOrOS(c.Hooks.CAFile) {
		add("hooks.ca_file must be an absolute path when set (got %q)", c.Hooks.CAFile)
	}
	for _, err := range ValidateHooksAllowlist(c.Hooks.AllowCIDRs, c.Hooks.AllowHosts, c.Net.CIDR) {
		add("%s", err.Error())
	}
	if c.Hooks.MaxConcurrent < 1 || c.Hooks.MaxConcurrent > 128 {
		add("hooks.max_concurrent must be in [1, 128] (got %d)", c.Hooks.MaxConcurrent)
	}
	if c.Hooks.MaxPerSandboxPerMinute < 1 || c.Hooks.MaxPerSandboxPerMinute > 1000 {
		add("hooks.max_per_sandbox_per_minute must be in [1, 1000] (got %d)", c.Hooks.MaxPerSandboxPerMinute)
	}
	if c.Hooks.MaxResponseBytes < 1024 || c.Hooks.MaxResponseBytes > 4*1024*1024 {
		add("hooks.max_response_bytes must be in [1024, 4194304] (got %d)", c.Hooks.MaxResponseBytes)
	}
}

var (
	forbiddenHookCIDRs = []struct {
		name   string
		prefix netip.Prefix
	}{
		{"IPv4 this-network (0.0.0.0/8)", netip.MustParsePrefix("0.0.0.0/8")},
		{"IPv4 link-local / metadata (169.254.0.0/16)", netip.MustParsePrefix("169.254.0.0/16")},
		{"cloud metadata (100.100.100.200/32)", netip.MustParsePrefix("100.100.100.200/32")},
		{"IPv4 multicast (224.0.0.0/4)", netip.MustParsePrefix("224.0.0.0/4")},
		{"IPv6 unspecified (::/128)", netip.MustParsePrefix("::/128")},
		{"IPv6 discard (100::/64)", netip.MustParsePrefix("100::/64")},
		{"IPv6 link-local (fe80::/10)", netip.MustParsePrefix("fe80::/10")},
		{"AWS IMDSv2 IPv6 metadata (fd00:ec2::254/128)", netip.MustParsePrefix("fd00:ec2::254/128")},
		{"IPv6 multicast (ff00::/8)", netip.MustParsePrefix("ff00::/8")},
	}
	forbiddenMetadataHosts = map[string]struct{}{
		"metadata":                 {},
		"metadata.google.internal": {},
		"metadata.goog":            {},
		"instance-data":            {},
		"169.254.169.254":          {},
		"100.100.100.200":          {},
		"fd00:ec2::254":            {},
	}
)

// ValidateHooksAllowlist enforces security bounds on hooks.allow_cidrs and hooks.allow_hosts
// at startup and config reload: rejecting link-local, metadata, multicast, 0.0.0.0/8,
// unspecified/discard ranges, Strata bridge CIDRs, overly broad masks, and non-canonical IP literals.
func ValidateHooksAllowlist(allowCIDRs, allowHosts []string, bridgeCIDRs ...string) []error {
	var errs []error
	var bridges []netip.Prefix
	for _, bRaw := range bridgeCIDRs {
		bTrim := strings.TrimSpace(bRaw)
		if bTrim == "" {
			continue
		}
		if bp, err := netip.ParsePrefix(bTrim); err == nil {
			bridges = append(bridges, normalizePrefixUnmap(bp))
		}
	}

	for _, raw := range allowCIDRs {
		if err := validateAllowCIDREntry(raw, bridges); err != nil {
			errs = append(errs, err)
		}
	}
	for _, raw := range allowHosts {
		if err := validateAllowHostEntry(raw, bridges); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

func normalizePrefixUnmap(p netip.Prefix) netip.Prefix {
	p = p.Masked()
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p
}

func validateAllowCIDREntry(raw string, bridges []netip.Prefix) error {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("hooks.allow_cidrs contains invalid CIDR %q: %w", raw, err)
	}
	if pfx.Addr().Is4In6() && pfx.Bits() < 96 {
		return fmt.Errorf("hooks.allow_cidrs %q spans beyond IPv4-mapped IPv6 prefix", raw)
	}
	pfx = normalizePrefixUnmap(pfx)

	for _, fb := range forbiddenHookCIDRs {
		if pfx.Overlaps(fb.prefix) {
			return fmt.Errorf("hooks.allow_cidrs %q overlaps prohibited %s range", raw, fb.name)
		}
	}
	for _, b := range bridges {
		if pfx.Overlaps(b) {
			return fmt.Errorf("hooks.allow_cidrs %q overlaps Strata bridge CIDR %s", raw, b)
		}
	}
	if pfx.Addr().Is4() && pfx.Bits() < 8 {
		return fmt.Errorf("hooks.allow_cidrs %q is broader than /8", raw)
	}
	if pfx.Addr().Is6() && pfx.Bits() < 32 {
		return fmt.Errorf("hooks.allow_cidrs %q is broader than /32", raw)
	}
	return nil
}

func validateAllowHostEntry(raw string, bridges []netip.Prefix) error {
	h := strings.TrimSpace(strings.ToLower(raw))
	h = strings.TrimSuffix(h, ".")
	if h == "" || strings.ContainsAny(h, " /\t\r\n\x00@") {
		return fmt.Errorf("hooks.allow_hosts contains invalid host %q", raw)
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	}
	if _, blocked := forbiddenMetadataHosts[h]; blocked {
		return fmt.Errorf("hooks.allow_hosts cannot allow reserved metadata host %q", raw)
	}
	if IsNonCanonicalIPLiteral(h) {
		return fmt.Errorf("hooks.allow_hosts %q uses non-canonical IPv4 spelling", raw)
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		for _, fb := range forbiddenHookCIDRs {
			if fb.prefix.Contains(addr) {
				return fmt.Errorf("hooks.allow_hosts %q falls inside prohibited %s range", raw, fb.name)
			}
		}
		for _, b := range bridges {
			if b.Contains(addr) {
				return fmt.Errorf("hooks.allow_hosts %q falls inside Strata bridge CIDR %s", raw, b)
			}
		}
	}
	return nil
}

// IsNonCanonicalIPLiteral reports true for non-standard IPv4 host spellings such as
// single-integer decimal ("2130706433"), hex ("0x7f000001"), octal ("0177.0.0.1"),
// or shorthand dotted numbers ("127.1") that netip.ParseAddr does not accept as IPs.
func IsNonCanonicalIPLiteral(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	h = strings.TrimSuffix(h, ".")
	if h == "" || strings.Contains(h, ":") {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	parts := strings.Split(h, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return false
	}
	for _, seg := range parts {
		if seg == "" {
			return false
		}
		if _, err := strconv.ParseUint(seg, 0, 64); err != nil {
			return false
		}
	}
	return true
}

func validateHTTPURL(field, raw string, add func(string, ...any)) {
	if raw == "" {
		add("%s must not be empty", field)
		return
	}
	u, err := url.Parse(raw)
	if err != nil {
		add("%s is invalid URL %q: %v", field, raw, err)
		return
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		add("%s must be an http:// or https:// URL with host (got %q)", field, raw)
	}
}

func isAbsPOSIXOrOS(p string) bool {
	return strings.HasPrefix(p, "/") || filepath.IsAbs(p)
}
