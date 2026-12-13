package sandbox

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/jklqw/strata/internal/config"
)

const (
	// MinExplicitUID is the lowest user-configurable container UID (§9.1 avoids system UIDs < 1000).
	MinExplicitUID = 1000
	// MaxExplicitUID avoids nobody (65534) and fits comfortably in 65536-ID userns ranges.
	MaxExplicitUID = 60000
	// DefaultOwnerStartUID is the starting UID assigned automatically per owner.
	DefaultOwnerStartUID = 10000
)

var (
	nameRegex     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	usernameRegex = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	envKeyRegex   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	sandboxIDRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
)

var reservedUsernames = map[string]struct{}{
	"root":     {},
	"daemon":   {},
	"bin":      {},
	"sys":      {},
	"sync":     {},
	"games":    {},
	"man":      {},
	"lp":       {},
	"mail":     {},
	"news":     {},
	"uucp":     {},
	"proxy":    {},
	"www-data": {},
	"backup":   {},
	"list":     {},
	"irc":      {},
	"gnats":    {},
	"nobody":   {},
	"_apt":     {},
	"sshd":     {},
	"ubuntu":   {},
	"strata":   {},
}

// ValidateID checks that id cannot escape filesystem paths.
func ValidateID(id string) error {
	if !sandboxIDRe.MatchString(id) || strings.Contains(id, "..") {
		return fmt.Errorf("%w: invalid sandbox id %q", ErrInvalidSpec, id)
	}
	return nil
}

// ValidateOwnerID validates an opaque caller owner identifier.
func ValidateOwnerID(ownerID string) error {
	if ownerID == "" || len(ownerID) > 128 {
		return fmt.Errorf("%w: owner_id must be 1..128 characters", ErrInvalidSpec)
	}
	if strings.ContainsAny(ownerID, "/\\\x00 \t\r\n") || ownerID == "." || ownerID == ".." {
		return fmt.Errorf("%w: invalid owner_id %q", ErrInvalidSpec, ownerID)
	}
	return nil
}

// ValidateName enforces §9.1 sandbox naming rules: ^[a-z0-9][a-z0-9-]{0,62}$.
func ValidateName(name string) error {
	if !nameRegex.MatchString(name) {
		return fmt.Errorf("%w: name %q must match ^[a-z0-9][a-z0-9-]{0,62}$", ErrInvalidSpec, name)
	}
	return nil
}

// ValidateUsername enforces §9.1 Linux username rules and reserved-name bans.
func ValidateUsername(username string) error {
	if !usernameRegex.MatchString(username) {
		return fmt.Errorf("%w: username %q must match ^[a-z_][a-z0-9_-]{0,31}$", ErrInvalidSpec, username)
	}
	if _, reserved := reservedUsernames[username]; reserved {
		return fmt.Errorf("%w: username %q is reserved", ErrInvalidSpec, username)
	}
	if strings.HasPrefix(username, "systemd-") || strings.HasPrefix(username, "strata") {
		return fmt.Errorf("%w: username %q uses reserved prefix", ErrInvalidSpec, username)
	}
	return nil
}

// ValidateUID validates an optional explicit UID inside the sandbox user namespace.
func ValidateUID(uid uint32) error {
	if uid < MinExplicitUID || uid > MaxExplicitUID {
		return fmt.Errorf("%w: uid %d must be between %d and %d", ErrInvalidSpec, uid, MinExplicitUID, MaxExplicitUID)
	}
	return nil
}

// DefaultLimits returns baseline §9.1 sandbox limits clamped to host maxima.
func DefaultLimits(maxCfg config.SandboxLimitsConfig) Limits {
	clamp := func(def, capVal int64) int64 {
		if capVal > 0 && def > capVal {
			return capVal
		}
		return def
	}
	mem := clamp(1024, maxCfg.MemoryMB)
	cpu := clamp(500, maxCfg.CPUMillis)
	burst := clamp(1000, maxCfg.CPUBurstMillis)
	if burst < cpu {
		burst = cpu
	}
	return Limits{
		MemoryMB:       mem,
		CPUMillis:      cpu,
		CPUBurstMillis: burst,
		PIDs:           clamp(512, maxCfg.PIDs),
		DiskMB:         clamp(2048, maxCfg.DiskMB),
		SwapMB:         0,
		NetEgressKBps:  clamp(20000, maxCfg.NetEgressKBps),
	}
}

// ValidateLimits validates limits against positivity, swap-off, and host hard maxima.
func ValidateLimits(l Limits, maxCfg config.SandboxLimitsConfig) (Limits, error) {
	if l.MemoryMB <= 0 {
		return Limits{}, fmt.Errorf("%w: limits.memory_mb must be > 0", ErrInvalidSpec)
	}
	if l.CPUMillis <= 0 {
		return Limits{}, fmt.Errorf("%w: limits.cpu_millis must be > 0", ErrInvalidSpec)
	}
	if l.CPUBurstMillis == 0 {
		l.CPUBurstMillis = l.CPUMillis * 2
		if maxCfg.CPUBurstMillis > 0 && l.CPUBurstMillis > maxCfg.CPUBurstMillis {
			l.CPUBurstMillis = maxCfg.CPUBurstMillis
		}
	}
	if l.CPUBurstMillis < l.CPUMillis {
		return Limits{}, fmt.Errorf("%w: limits.cpu_burst_millis (%d) must be >= limits.cpu_millis (%d)", ErrInvalidSpec, l.CPUBurstMillis, l.CPUMillis)
	}
	if l.PIDs <= 0 {
		return Limits{}, fmt.Errorf("%w: limits.pids must be > 0", ErrInvalidSpec)
	}
	if l.DiskMB <= 0 {
		return Limits{}, fmt.Errorf("%w: limits.disk_mb must be > 0", ErrInvalidSpec)
	}
	if l.SwapMB != 0 {
		return Limits{}, fmt.Errorf("%w: limits.swap_mb must be 0 (swap disabled)", ErrInvalidSpec)
	}
	if l.NetEgressKBps < 0 {
		return Limits{}, fmt.Errorf("%w: limits.net_egress_kbps must be >= 0", ErrInvalidSpec)
	}

	if maxCfg.MemoryMB > 0 && l.MemoryMB > maxCfg.MemoryMB {
		return Limits{}, fmt.Errorf("%w: limits.memory_mb %d exceeds host max %d", ErrLimitExceeded, l.MemoryMB, maxCfg.MemoryMB)
	}
	if maxCfg.CPUMillis > 0 && l.CPUMillis > maxCfg.CPUMillis {
		return Limits{}, fmt.Errorf("%w: limits.cpu_millis %d exceeds host max %d", ErrLimitExceeded, l.CPUMillis, maxCfg.CPUMillis)
	}
	if maxCfg.CPUBurstMillis > 0 && l.CPUBurstMillis > maxCfg.CPUBurstMillis {
		return Limits{}, fmt.Errorf("%w: limits.cpu_burst_millis %d exceeds host max %d", ErrLimitExceeded, l.CPUBurstMillis, maxCfg.CPUBurstMillis)
	}
	if maxCfg.PIDs > 0 && l.PIDs > maxCfg.PIDs {
		return Limits{}, fmt.Errorf("%w: limits.pids %d exceeds host max %d", ErrLimitExceeded, l.PIDs, maxCfg.PIDs)
	}
	if maxCfg.DiskMB > 0 && l.DiskMB > maxCfg.DiskMB {
		return Limits{}, fmt.Errorf("%w: limits.disk_mb %d exceeds host max %d", ErrLimitExceeded, l.DiskMB, maxCfg.DiskMB)
	}
	if maxCfg.NetEgressKBps > 0 && l.NetEgressKBps > maxCfg.NetEgressKBps {
		return Limits{}, fmt.Errorf("%w: limits.net_egress_kbps %d exceeds host max %d", ErrLimitExceeded, l.NetEgressKBps, maxCfg.NetEgressKBps)
	}
	return l, nil
}

// ValidateIdlePolicy verifies non-negative idle timeout thresholds.
func ValidateIdlePolicy(p IdlePolicy) error {
	if p.FreezeAfterS < 0 || p.StopAfterS < 0 || p.EvictAfterS < 0 {
		return fmt.Errorf("%w: idle_policy timeouts must be >= 0", ErrInvalidSpec)
	}
	return nil
}

// ValidateCheckpointPolicy verifies non-negative checkpoint retention counts.
func ValidateCheckpointPolicy(p CheckpointPolicy) error {
	if p.KeepLastAuto < 0 || p.KeepDaily < 0 || p.KeepWeekly < 0 {
		return fmt.Errorf("%w: checkpoint_policy keep counts must be >= 0", ErrInvalidSpec)
	}
	return nil
}

// ValidateEnv validates environment variable keys and rejects NUL bytes.
func ValidateEnv(env map[string]string) error {
	for k, v := range env {
		if !envKeyRegex.MatchString(k) {
			return fmt.Errorf("%w: invalid env variable name %q", ErrInvalidSpec, k)
		}
		if strings.ContainsRune(v, '\x00') {
			return fmt.Errorf("%w: env %q contains null byte", ErrInvalidSpec, k)
		}
	}
	return nil
}

// ValidateHooks verifies webhook URLs use http/https without userinfo or control chars,
// requires secret_ref when a hook URL is configured, and rejects path traversal in secret_ref.
func ValidateHooks(h Hooks) error {
	for _, pair := range []struct {
		field string
		val   string
	}{
		{"hooks.pre_start", h.PreStart},
		{"hooks.post_stop", h.PostStop},
	} {
		if pair.val == "" {
			continue
		}
		if pair.val != strings.TrimSpace(pair.val) || strings.ContainsAny(pair.val, "\x00\r\n\t") {
			return fmt.Errorf("%w: %s contains invalid whitespace or control characters", ErrInvalidSpec, pair.field)
		}
		u, err := url.Parse(pair.val)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return fmt.Errorf("%w: %s must be a valid http(s) URL without userinfo", ErrInvalidSpec, pair.field)
		}
	}
	if strings.ContainsAny(h.SecretRef, "\x00\r\n\t") {
		return fmt.Errorf("%w: hooks.secret_ref contains control characters", ErrInvalidSpec)
	}
	if strings.Contains(h.SecretRef, "..") {
		return fmt.Errorf("%w: hooks.secret_ref must not contain '..'", ErrInvalidSpec)
	}
	if (h.PreStart != "" || h.PostStop != "") && strings.TrimSpace(h.SecretRef) == "" {
		return fmt.Errorf("%w: hooks.secret_ref is required when hook URLs are set", ErrInvalidSpec)
	}
	return nil
}

// ValidateToolchainsList checks uniqueness and trims blank entries.
func ValidateToolchainsList(list []string) ([]string, error) {
	if len(list) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(list))
	for _, tc := range list {
		trimmed := strings.TrimSpace(tc)
		if trimmed == "" {
			return nil, fmt.Errorf("%w: empty toolchain name", ErrInvalidSpec)
		}
		if slices.Contains(out, trimmed) {
			return nil, fmt.Errorf("%w: duplicate toolchain %q", ErrInvalidSpec, trimmed)
		}
		out = append(out, trimmed)
	}
	return out, nil
}
