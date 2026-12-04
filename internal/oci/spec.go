package oci

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/jklqw/strata/deploy"
)

const (
	// SpecVersion is the OCI runtime specification version targeted by generated bundles.
	SpecVersion = "1.0.2"
)

// Spec models an OCI Runtime Specification config.json (v1.0.2) without external runtime-spec deps.
type Spec struct {
	OCIVersion string   `json:"ociVersion"`
	Process    *Process `json:"process,omitempty"`
	Root       *Root    `json:"root,omitempty"`
	Hostname   string   `json:"hostname,omitempty"`
	Mounts     []Mount  `json:"mounts,omitempty"`
	Linux      *Linux   `json:"linux,omitempty"`
}

// Process configures the initial container process.
type Process struct {
	Terminal        bool          `json:"terminal"`
	User            User          `json:"user"`
	Args            []string      `json:"args"`
	Env             []string      `json:"env,omitempty"`
	Cwd             string        `json:"cwd"`
	Capabilities    *Capabilities `json:"capabilities,omitempty"`
	Rlimits         []Rlimit      `json:"rlimits,omitempty"`
	NoNewPrivileges bool          `json:"noNewPrivileges"`
}

// User specifies process UID/GID inside the container namespace.
type User struct {
	UID            uint32   `json:"uid"`
	GID            uint32   `json:"gid"`
	AdditionalGids []uint32 `json:"additionalGids,omitempty"`
}

// Capabilities specifies Linux capability sets for the container process.
type Capabilities struct {
	Bounding    []string `json:"bounding,omitempty"`
	Effective   []string `json:"effective,omitempty"`
	Inheritable []string `json:"inheritable,omitempty"`
	Permitted   []string `json:"permitted,omitempty"`
	Ambient     []string `json:"ambient,omitempty"`
}

// Rlimit configures a POSIX resource limit entry.
type Rlimit struct {
	Type string `json:"type"`
	Hard uint64 `json:"hard"`
	Soft uint64 `json:"soft"`
}

// Root points to the mounted container rootfs directory.
type Root struct {
	Path     string `json:"path"`
	Readonly bool   `json:"readonly"`
}

// Mount specifies a container filesystem mount.
type Mount struct {
	Destination string   `json:"destination"`
	Type        string   `json:"type,omitempty"`
	Source      string   `json:"source,omitempty"`
	Options     []string `json:"options,omitempty"`
}

// Linux configures Linux namespaces, userns ID mappings, cgroup limits, masked paths, sysctls, and seccomp.
type Linux struct {
	UIDMappings   []IDMapping       `json:"uidMappings,omitempty"`
	GIDMappings   []IDMapping       `json:"gidMappings,omitempty"`
	Namespaces    []Namespace       `json:"namespaces,omitempty"`
	CgroupsPath   string            `json:"cgroupsPath,omitempty"`
	Resources     *Resources        `json:"resources,omitempty"`
	Sysctl        map[string]string `json:"sysctl,omitempty"`
	MaskedPaths   []string          `json:"maskedPaths,omitempty"`
	ReadonlyPaths []string          `json:"readonlyPaths,omitempty"`
	Seccomp       *Seccomp          `json:"seccomp,omitempty"`
}

// IDMapping defines a user namespace UID or GID range mapping.
type IDMapping struct {
	ContainerID uint32 `json:"containerID"`
	HostID      uint32 `json:"hostID"`
	Size        uint32 `json:"size"`
}

// Namespace configures a Linux namespace for the container.
type Namespace struct {
	Type string `json:"type"`
	Path string `json:"path,omitempty"`
}

// Resources configures cgroup device allowlists and runtime limits.
type Resources struct {
	Devices []DeviceCgroup `json:"devices,omitempty"`
	Pids    *Pids          `json:"pids,omitempty"`
}

// DeviceCgroup defines a single cgroup device allow/deny rule.
type DeviceCgroup struct {
	Allow  bool   `json:"allow"`
	Type   string `json:"type,omitempty"`
	Major  *int64 `json:"major,omitempty"`
	Minor  *int64 `json:"minor,omitempty"`
	Access string `json:"access,omitempty"`
}

// Pids sets the container pids cgroup limit when managed via OCI.
type Pids struct {
	Limit int64 `json:"limit"`
}

// Seccomp defines an OCI seccomp syscall filter profile.
type Seccomp struct {
	DefaultAction   string    `json:"defaultAction"`
	DefaultErrnoRet *uint     `json:"defaultErrnoRet,omitempty"`
	Architectures   []string  `json:"architectures,omitempty"`
	Syscalls        []Syscall `json:"syscalls,omitempty"`
}

// Syscall matches a set of syscall names and optional argument predicates.
type Syscall struct {
	Names    []string     `json:"names"`
	Action   string       `json:"action"`
	ErrnoRet *uint        `json:"errnoRet,omitempty"`
	Args     []SeccompArg `json:"args,omitempty"`
}

// SeccompArg constrains a single syscall register argument.
type SeccompArg struct {
	Index    uint   `json:"index"`
	Value    uint64 `json:"value"`
	ValueTwo uint64 `json:"valueTwo,omitempty"`
	Op       string `json:"op"`
}

// DefaultCapabilities returns §9.4 exact capability list:
// Docker defaults minus CAP_NET_RAW, CAP_MKNOD, CAP_AUDIT_WRITE, and CAP_SETFCAP.
func DefaultCapabilities() []string {
	return []string{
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
}

// ForbiddenCapabilities lists privileged or removed capabilities that MUST NEVER appear in a sandbox spec.
func ForbiddenCapabilities() []string {
	return []string{
		"CAP_NET_RAW",
		"CAP_MKNOD",
		"CAP_AUDIT_WRITE",
		"CAP_SETFCAP",
		"CAP_SYS_ADMIN",
		"CAP_SYS_PTRACE",
		"CAP_NET_ADMIN",
		"CAP_SYS_MODULE",
		"CAP_SYS_RAWIO",
		"CAP_SYS_TIME",
		"CAP_BPF",
		"CAP_PERFMON",
		"CAP_SYS_BOOT",
		"CAP_MAC_ADMIN",
		"CAP_MAC_OVERRIDE",
		"CAP_DAC_READ_SEARCH",
		"CAP_LINUX_IMMUTABLE",
		"CAP_IPC_LOCK",
		"CAP_SYS_RESOURCE",
		"CAP_CHECKPOINT_RESTORE",
		"CAP_SYSLOG",
	}
}

// RequiredDeniedSyscalls lists dangerous syscalls that must be blocked by the seccomp policy.
func RequiredDeniedSyscalls() []string {
	return []string{
		"kexec_load",
		"kexec_file_load",
		"init_module",
		"finit_module",
		"delete_module",
		"bpf",
		"perf_event_open",
		"userfaultfd",
		"keyctl",
		"add_key",
		"request_key",
		"swapon",
		"swapoff",
		"reboot",
		"open_by_handle_at",
		"clock_settime",
		"clock_settime64",
		"mount",
		"umount2",
		"pivot_root",
		"unshare",
		"setns",
	}
}

// DefaultMaskedPaths returns host kernel paths masked inside every sandbox.
func DefaultMaskedPaths() []string {
	return []string{
		"/proc/acpi",
		"/proc/asound",
		"/proc/kcore",
		"/proc/keys",
		"/proc/latency_stats",
		"/proc/timer_list",
		"/proc/timer_stats",
		"/proc/sched_debug",
		"/proc/scsi",
		"/sys/firmware",
		"/sys/devices/virtual/powercap",
	}
}

// DefaultReadonlyPaths returns host kernel paths mounted read-only inside every sandbox.
func DefaultReadonlyPaths() []string {
	return []string{
		"/proc/bus",
		"/proc/fs",
		"/proc/irq",
		"/proc/sys",
		"/proc/sysrq-trigger",
	}
}

// DefaultDeviceRules returns §9.4's deny-all-by-default cgroup device rules permitting only
// null, zero, full, random, urandom, tty, ptmx, and pts/*.
func DefaultDeviceRules() []DeviceCgroup {
	intPtr := func(v int64) *int64 { return &v }
	return []DeviceCgroup{
		{Allow: false, Access: "rwm"},
		{Allow: true, Type: "c", Major: intPtr(1), Minor: intPtr(3), Access: "rwm"}, // /dev/null
		{Allow: true, Type: "c", Major: intPtr(1), Minor: intPtr(5), Access: "rwm"}, // /dev/zero
		{Allow: true, Type: "c", Major: intPtr(1), Minor: intPtr(7), Access: "rwm"}, // /dev/full
		{Allow: true, Type: "c", Major: intPtr(1), Minor: intPtr(8), Access: "rwm"}, // /dev/random
		{Allow: true, Type: "c", Major: intPtr(1), Minor: intPtr(9), Access: "rwm"}, // /dev/urandom
		{Allow: true, Type: "c", Major: intPtr(5), Minor: intPtr(0), Access: "rwm"}, // /dev/tty
		{Allow: true, Type: "c", Major: intPtr(5), Minor: intPtr(2), Access: "rwm"}, // /dev/ptmx
		{Allow: true, Type: "c", Major: intPtr(136), Access: "rwm"},                 // /dev/pts/*
	}
}

// LoadDefaultSeccomp parses and validates the embedded canonical deploy/seccomp.json profile.
func LoadDefaultSeccomp() (*Seccomp, error) {
	return ParseSeccomp(deploy.DefaultSeccompJSON)
}

// ParseSeccomp decodes and validates an OCI seccomp JSON profile.
func ParseSeccomp(raw []byte) (*Seccomp, error) {
	var sc Seccomp
	if err := json.Unmarshal(raw, &sc); err != nil {
		return nil, fmt.Errorf("parse seccomp profile: %w", err)
	}
	if err := ValidateSeccomp(&sc); err != nil {
		return nil, err
	}
	return &sc, nil
}

// ValidateSeccomp enforces Strata §9.4 invariants on an OCI seccomp profile.
func ValidateSeccomp(sc *Seccomp) error {
	if sc == nil {
		return fmt.Errorf("seccomp profile is nil")
	}
	if sc.DefaultAction != "SCMP_ACT_ERRNO" && sc.DefaultAction != "SCMP_ACT_KILL_PROCESS" && sc.DefaultAction != "SCMP_ACT_KILL" {
		return fmt.Errorf("seccomp defaultAction must deny by default, got %q", sc.DefaultAction)
	}
	if len(sc.Architectures) == 0 {
		return fmt.Errorf("seccomp architectures must not be empty")
	}

	allowed := make(map[string]bool)
	explicitlyDenied := make(map[string]bool)
	for _, rule := range sc.Syscalls {
		switch rule.Action {
		case "SCMP_ACT_ALLOW":
			for _, name := range rule.Names {
				allowed[name] = true
			}
		case "SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS":
			for _, name := range rule.Names {
				explicitlyDenied[name] = true
			}
		}
	}

	for _, denied := range RequiredDeniedSyscalls() {
		if allowed[denied] {
			return fmt.Errorf("dangerous syscall %q must not be allowed in seccomp profile", denied)
		}
		if !explicitlyDenied[denied] {
			return fmt.Errorf("dangerous syscall %q must be explicitly denied in seccomp profile", denied)
		}
	}

	// Ensure essential sandbox runtime/apt/dpkg/git/node syscalls are allowed without args conflicts.
	for _, needed := range []string{"openat", "read", "write", "execve", "clone", "clone3", "socket", "getdents64"} {
		if !allowed[needed] {
			return fmt.Errorf("required workload syscall %q missing from seccomp allowlist", needed)
		}
		if explicitlyDenied[needed] {
			return fmt.Errorf("required workload syscall %q must not appear in deny rule", needed)
		}
	}

	if !slices.Contains(sc.Architectures, "SCMP_ARCH_X86_64") || !slices.Contains(sc.Architectures, "SCMP_ARCH_AARCH64") {
		return fmt.Errorf("seccomp profile must support both SCMP_ARCH_X86_64 and SCMP_ARCH_AARCH64")
	}

	return nil
}
