package oci

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/jklqw/strata/internal/sandbox"
)

const (
	// DefaultEntrypointBin is the static PID 1 init binary baked into Strata base images (§9.3).
	DefaultEntrypointBin = "/sbin/strata-init"

	// DefaultDNSServer is the bridge DNS forwarder IP configured in §9.6.
	DefaultDNSServer = "10.88.0.1"

	// MaxTmpfsBytes caps /tmp size at 512 MiB per §9.2.
	MaxTmpfsBytes int64 = 512 * 1024 * 1024
	// MinTmpfsBytes ensures tiny memory sandboxes still get a usable /tmp.
	MinTmpfsBytes int64 = 16 * 1024 * 1024
	// MaxShmBytes caps /dev/shm at 64 MiB.
	MaxShmBytes int64 = 64 * 1024 * 1024
	// DevTmpfsBytes caps /dev tmpfs metadata/device nodes at 64 MiB.
	DevTmpfsBytes int64 = 64 * 1024 * 1024
)

var (
	// ErrInvalidBundleInput indicates invalid or unsafe bundle generation arguments.
	ErrInvalidBundleInput = errors.New("invalid OCI bundle input")
)

// BundleInput supplies all resolved paths, namespace IDs, limits, and overrides needed to render
// a hardened Strata sandbox OCI bundle and /etc bind files.
type BundleInput struct {
	SandboxID    string
	SandboxDir   string
	Username     string
	UID          uint32
	Hostname     string
	UIDBase      uint32
	UIDRangeSize uint32
	Limits       sandbox.Limits
	Env          map[string]string
	ProcessArgs  []string
	Cwd          string
	NetnsPath    string
	CgroupsPath  string
	DNSServers   []string
	Sysctl       map[string]string
	Seccomp      *Seccomp
}

// DefaultInitArgs builds the default PID 1 strata-init argument vector for a sandbox user.
func DefaultInitArgs(username string, uid uint32, hostname string) []string {
	return []string{
		DefaultEntrypointBin,
		"--username", username,
		"--uid", strconv.FormatUint(uint64(uid), 10),
		"--hostname", hostname,
	}
}

// GeneratedBundle describes the rendered OCI bundle and materialized host files under SandboxDir.
type GeneratedBundle struct {
	BundleDir      string
	ConfigPath     string
	RootfsPath     string
	HomePath       string
	HostnamePath   string
	HostsPath      string
	ResolvConfPath string
	Spec           *Spec
	ConfigJSON     []byte
}

// TmpfsSizeBytes computes /tmp tmpfs size per §9.2: min(25% of memory_mb, 512 MiB).
func TmpfsSizeBytes(memoryMB int64) int64 {
	if memoryMB <= 0 {
		return MinTmpfsBytes
	}
	quarter := (memoryMB * 1024 * 1024) / 4
	if quarter < MinTmpfsBytes {
		return MinTmpfsBytes
	}
	if quarter > MaxTmpfsBytes {
		return MaxTmpfsBytes
	}
	return quarter
}

// ShmSizeBytes computes /dev/shm size capped at 64 MiB.
func ShmSizeBytes(memoryMB int64) int64 {
	if memoryMB <= 0 {
		return MinTmpfsBytes
	}
	quarter := (memoryMB * 1024 * 1024) / 4
	if quarter < MinTmpfsBytes {
		return MinTmpfsBytes
	}
	if quarter > MaxShmBytes {
		return MaxShmBytes
	}
	return quarter
}

// BuildSpec validates input and constructs a deterministic, hardened OCI v1.0.2 Spec.
func BuildSpec(in BundleInput) (*Spec, error) {
	if err := validateBundleInput(&in); err != nil {
		return nil, err
	}

	seccomp := in.Seccomp
	if seccomp == nil {
		var err error
		seccomp, err = LoadDefaultSeccomp()
		if err != nil {
			return nil, fmt.Errorf("load default seccomp: %w", err)
		}
	} else if err := ValidateSeccomp(seccomp); err != nil {
		return nil, err
	}

	cleanDir := filepath.Clean(in.SandboxDir)
	rootfsPath := filepath.Join(cleanDir, "rootfs")
	homeHostPath := filepath.Join(cleanDir, "home")
	etcHostDir := filepath.Join(cleanDir, "etc")

	rangeSize := in.UIDRangeSize
	if rangeSize == 0 {
		rangeSize = 65536
	}

	args := slices.Clone(in.ProcessArgs)
	if len(args) == 0 {
		args = DefaultInitArgs(in.Username, in.UID, in.Hostname)
	}
	cwd := strings.TrimSpace(in.Cwd)
	if cwd == "" {
		cwd = "/"
	}

	caps := DefaultCapabilities()
	envList, err := BuildProcessEnv(in.Env)
	if err != nil {
		return nil, err
	}

	namespaces := []Namespace{
		{Type: "pid"},
		{Type: "ipc"},
		{Type: "uts"},
		{Type: "mount"},
		{Type: "user"},
	}
	if strings.TrimSpace(in.NetnsPath) != "" {
		namespaces = append(namespaces, Namespace{Type: "network", Path: filepath.Clean(in.NetnsPath)})
	} else {
		namespaces = append(namespaces, Namespace{Type: "network"})
	}

	tmpSize := TmpfsSizeBytes(in.Limits.MemoryMB)
	shmSize := ShmSizeBytes(in.Limits.MemoryMB)

	mounts := []Mount{
		{
			Destination: "/proc",
			Type:        "proc",
			Source:      "proc",
		},
		{
			Destination: "/dev",
			Type:        "tmpfs",
			Source:      "tmpfs",
			Options:     []string{"nosuid", "strictatime", "mode=755", fmt.Sprintf("size=%d", DevTmpfsBytes)},
		},
		{
			Destination: "/dev/pts",
			Type:        "devpts",
			Source:      "devpts",
			Options:     []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"},
		},
		{
			Destination: "/dev/shm",
			Type:        "tmpfs",
			Source:      "tmpfs",
			Options:     []string{"nosuid", "noexec", "nodev", "mode=1777", fmt.Sprintf("size=%d", shmSize)},
		},
		{
			Destination: "/tmp",
			Type:        "tmpfs",
			Source:      "tmpfs",
			Options:     []string{"nosuid", "nodev", "mode=1777", fmt.Sprintf("size=%d", tmpSize)},
		},
		{
			Destination: "/sys",
			Type:        "sysfs",
			Source:      "sysfs",
			Options:     []string{"nosuid", "noexec", "nodev", "ro"},
		},
		{
			Destination: "/home/" + in.Username,
			Type:        "bind",
			Source:      homeHostPath,
			Options:     []string{"rbind", "rw"},
		},
		{
			Destination: "/etc/hostname",
			Type:        "bind",
			Source:      filepath.Join(etcHostDir, "hostname"),
			Options:     []string{"rbind", "ro"},
		},
		{
			Destination: "/etc/hosts",
			Type:        "bind",
			Source:      filepath.Join(etcHostDir, "hosts"),
			Options:     []string{"rbind", "ro"},
		},
		{
			Destination: "/etc/resolv.conf",
			Type:        "bind",
			Source:      filepath.Join(etcHostDir, "resolv.conf"),
			Options:     []string{"rbind", "ro"},
		},
	}

	resources := &Resources{
		Devices: DefaultDeviceRules(),
	}
	if in.Limits.PIDs > 0 {
		resources.Pids = &Pids{Limit: in.Limits.PIDs}
	}

	spec := &Spec{
		OCIVersion: SpecVersion,
		Hostname:   in.Hostname,
		Root: &Root{
			Path:     rootfsPath,
			Readonly: false,
		},
		Process: &Process{
			Terminal: false,
			User: User{
				UID: 0,
				GID: 0,
			},
			Args: args,
			Env:  envList,
			Cwd:  cwd,
			Capabilities: &Capabilities{
				Bounding:    slices.Clone(caps),
				Effective:   slices.Clone(caps),
				Inheritable: slices.Clone(caps),
				Permitted:   slices.Clone(caps),
				Ambient:     slices.Clone(caps),
			},
			Rlimits: []Rlimit{
				{Type: "RLIMIT_NOFILE", Hard: 65536, Soft: 16384},
				{Type: "RLIMIT_CORE", Hard: 0, Soft: 0},
			},
			// Required by §9.4 so setuid sudo works inside the sandbox; compensated by
			// unique userns mapping, capability drops, seccomp allowlist, and device eBPF rules.
			NoNewPrivileges: false,
		},
		Mounts: mounts,
		Linux: &Linux{
			UIDMappings:   []IDMapping{{ContainerID: 0, HostID: in.UIDBase, Size: rangeSize}},
			GIDMappings:   []IDMapping{{ContainerID: 0, HostID: in.UIDBase, Size: rangeSize}},
			Namespaces:    namespaces,
			CgroupsPath:   strings.TrimSpace(in.CgroupsPath),
			Resources:     resources,
			Sysctl:        cloneSysctl(in.Sysctl),
			MaskedPaths:   DefaultMaskedPaths(),
			ReadonlyPaths: DefaultReadonlyPaths(),
			Seccomp:       seccomp,
		},
	}

	return spec, nil
}

// Generate materializes etc/{hostname,hosts,resolv.conf} and bundle/config.json beneath
// in.SandboxDir using openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) atomic writes.
func Generate(in BundleInput) (*GeneratedBundle, error) {
	spec, err := BuildSpec(in)
	if err != nil {
		return nil, err
	}

	dnsServers, err := resolveDNSServers(in.DNSServers)
	if err != nil {
		return nil, err
	}

	hostnameContent := []byte(in.Hostname + "\n")
	hostsContent := []byte(fmt.Sprintf(
		"127.0.0.1 localhost\n127.0.1.1 %s\n::1 localhost ip6-localhost ip6-loopback\n",
		in.Hostname,
	))
	var resolvBuf strings.Builder
	for _, ns := range dnsServers {
		resolvBuf.WriteString("nameserver ")
		resolvBuf.WriteString(ns)
		resolvBuf.WriteByte('\n')
	}
	resolvContent := []byte(resolvBuf.String())

	cleanDir := filepath.Clean(in.SandboxDir)
	hostnamePath, err := writeSandboxFileRooted(cleanDir, "etc", "hostname", hostnameContent, 0o644, in.UIDBase)
	if err != nil {
		return nil, fmt.Errorf("write sandbox /etc/hostname: %w", err)
	}
	hostsPath, err := writeSandboxFileRooted(cleanDir, "etc", "hosts", hostsContent, 0o644, in.UIDBase)
	if err != nil {
		return nil, fmt.Errorf("write sandbox /etc/hosts: %w", err)
	}
	resolvPath, err := writeSandboxFileRooted(cleanDir, "etc", "resolv.conf", resolvContent, 0o644, in.UIDBase)
	if err != nil {
		return nil, fmt.Errorf("write sandbox /etc/resolv.conf: %w", err)
	}

	rawJSON, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal OCI config.json: %w", err)
	}
	rawJSON = append(rawJSON, '\n')

	configPath, err := writeSandboxFileRooted(cleanDir, "bundle", "config.json", rawJSON, 0o644, 0)
	if err != nil {
		return nil, fmt.Errorf("write OCI bundle/config.json: %w", err)
	}

	return &GeneratedBundle{
		BundleDir:      filepath.Join(cleanDir, "bundle"),
		ConfigPath:     configPath,
		RootfsPath:     filepath.Join(cleanDir, "rootfs"),
		HomePath:       filepath.Join(cleanDir, "home"),
		HostnamePath:   hostnamePath,
		HostsPath:      hostsPath,
		ResolvConfPath: resolvPath,
		Spec:           spec,
		ConfigJSON:     rawJSON,
	}, nil
}

// BuildProcessEnv produces a deterministic sorted OCI process.env slice merging defaults with userEnv.
func BuildProcessEnv(userEnv map[string]string) ([]string, error) {
	if err := sandbox.ValidateEnv(userEnv); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBundleInput, err)
	}
	merged := map[string]string{
		"PATH":            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"TERM":            "xterm-256color",
		"LANG":            "C.UTF-8",
		"LC_ALL":          "C.UTF-8",
		"HOME":            "/root",
		"DEBIAN_FRONTEND": "noninteractive",
	}
	for k, v := range userEnv {
		merged[k] = v
	}

	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+merged[k])
	}
	return out, nil
}

func validateBundleInput(in *BundleInput) error {
	if err := sandbox.ValidateID(in.SandboxID); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidBundleInput, err)
	}
	cleanDir := filepath.Clean(strings.TrimSpace(in.SandboxDir))
	if !filepath.IsAbs(cleanDir) || strings.ContainsRune(in.SandboxDir, '\x00') {
		return fmt.Errorf("%w: sandbox_dir must be an absolute path (%q)", ErrInvalidBundleInput, in.SandboxDir)
	}
	in.SandboxDir = cleanDir

	if err := sandbox.ValidateUsername(in.Username); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidBundleInput, err)
	}
	if in.UID == 0 {
		in.UID = sandbox.DefaultOwnerStartUID
	} else if err := sandbox.ValidateUID(in.UID); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidBundleInput, err)
	}
	if strings.TrimSpace(in.Hostname) == "" {
		in.Hostname = in.SandboxID
	}
	if err := sandbox.ValidateName(in.Hostname); err != nil {
		return fmt.Errorf("%w: invalid hostname %q: %w", ErrInvalidBundleInput, in.Hostname, err)
	}
	if in.UIDBase < 1000 {
		return fmt.Errorf("%w: uid_base %d must be >= 1000 (host root mapping prohibited)", ErrInvalidBundleInput, in.UIDBase)
	}
	if in.NetnsPath != "" {
		if !filepath.IsAbs(in.NetnsPath) || strings.Contains(in.NetnsPath, "..") || strings.ContainsRune(in.NetnsPath, '\x00') {
			return fmt.Errorf("%w: invalid netns path %q", ErrInvalidBundleInput, in.NetnsPath)
		}
	}
	if in.CgroupsPath != "" && strings.Contains(in.CgroupsPath, "..") {
		return fmt.Errorf("%w: invalid cgroupsPath %q", ErrInvalidBundleInput, in.CgroupsPath)
	}
	for k, v := range in.Sysctl {
		if strings.TrimSpace(k) == "" || strings.ContainsAny(k, "\x00\r\n") || strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("%w: invalid sysctl entry %q", ErrInvalidBundleInput, k)
		}
	}
	return nil
}

func cloneSysctl(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func resolveDNSServers(servers []string) ([]string, error) {
	if len(servers) == 0 {
		return []string{DefaultDNSServer}, nil
	}
	out := make([]string, 0, len(servers))
	for _, raw := range servers {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("%w: invalid DNS server IP %q: %w", ErrInvalidBundleInput, raw, err)
		}
		out = append(out, addr.String())
	}
	return out, nil
}
