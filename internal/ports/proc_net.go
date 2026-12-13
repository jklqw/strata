package ports

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/jklqw/strata/internal/sandbox"
)

const tcpListenState = "0A"

// DiscoverPorts reads /proc/<init-pid>/net/tcp and tcp6 inside the verified sandbox init PID netns.
func DiscoverPorts(procRoot string, initPID int, sb *sandbox.Sandbox) ([]ListeningPort, error) {
	if procRoot == "" {
		procRoot = "/proc"
	}
	if err := VerifyInitProcess(procRoot, initPID, sb); err != nil {
		return nil, err
	}

	var all []ListeningPort
	for _, spec := range []struct {
		file  string
		proto string
	}{
		{file: "tcp", proto: "tcp"},
		{file: "tcp6", proto: "tcp6"},
	} {
		p := filepath.Join(procRoot, strconv.Itoa(initPID), "net", spec.file)
		raw, err := os.ReadFile(p) // #nosec G304,G703 -- path built solely from trusted procRoot, verified integer initPID, and constant filename
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		all = append(all, ParseProcNetTCP(string(raw), spec.proto)...)
	}

	sort.Slice(all, func(i, j int) bool {
		if all[i].Port != all[j].Port {
			return all[i].Port < all[j].Port
		}
		if all[i].Protocol != all[j].Protocol {
			return all[i].Protocol < all[j].Protocol
		}
		return all[i].Address < all[j].Address
	})
	return all, nil
}

// VerifyInitProcess verifies that pid inside procRoot is genuinely this sandbox's strata-init PID 1,
// guarding against PID reuse races or spoofing another host/sandbox process.
func VerifyInitProcess(procRoot string, pid int, sb *sandbox.Sandbox) error {
	if procRoot == "" {
		procRoot = "/proc"
	}
	if pid <= 0 {
		return fmt.Errorf("%w: invalid init pid %d", ErrSandboxNotRunning, pid)
	}
	if sb == nil {
		return fmt.Errorf("%w: nil sandbox", ErrSandboxNotRunning)
	}

	pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
	commRaw, err := os.ReadFile(filepath.Join(pidDir, "comm")) // #nosec G304,G703 -- procRoot + integer pid + constant "comm"
	if err != nil {
		return fmt.Errorf("%w: read init comm: %w", ErrSandboxNotRunning, err)
	}
	if strings.TrimSpace(string(commRaw)) != "strata-init" {
		return fmt.Errorf("%w: pid %d comm %q is not strata-init", ErrSandboxNotRunning, pid, strings.TrimSpace(string(commRaw)))
	}

	cmdRaw, err := os.ReadFile(filepath.Join(pidDir, "cmdline")) // #nosec G304,G703 -- procRoot + integer pid + constant "cmdline"
	if err != nil {
		return fmt.Errorf("%w: read init cmdline: %w", ErrSandboxNotRunning, err)
	}
	args := splitProcCmdline(cmdRaw)
	if len(args) == 0 || filepath.Base(args[0]) != "strata-init" {
		return fmt.Errorf("%w: pid %d cmdline %v is not strata-init", ErrSandboxNotRunning, pid, args)
	}
	if !hasFlagPair(args, "--username", sb.Username) || !hasFlagPair(args, "--uid", strconv.FormatUint(uint64(sb.UID), 10)) {
		return fmt.Errorf("%w: pid %d does not match sandbox %s (%s/%d)", ErrSandboxNotRunning, pid, sb.ID, sb.Username, sb.UID)
	}
	return nil
}

func splitProcCmdline(raw []byte) []string {
	parts := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func hasFlagPair(args []string, flagName, want string) bool {
	prefix := flagName + "=" + want
	for i := 0; i < len(args); i++ {
		if i+1 < len(args) && args[i] == flagName && args[i+1] == want {
			return true
		}
		if args[i] == prefix {
			return true
		}
	}
	return false
}

// ParseProcNetTCP parses Linux /proc/<pid>/net/tcp or /proc/<pid>/net/tcp6 content,
// returning only LISTEN ("0A") sockets sorted cleanly by the caller.
func ParseProcNetTCP(raw string, proto string) []ListeningPort {
	var out []ListeningPort
	seen := make(map[string]struct{})
	sc := bufio.NewScanner(strings.NewReader(raw))
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			if strings.HasPrefix(line, "sl ") || strings.HasPrefix(line, "sl\t") {
				continue
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		stateHex := strings.ToUpper(fields[3])
		if stateHex != tcpListenState {
			continue
		}
		addrStr, port, ok := parseLocalAddrPort(fields[1], proto == "tcp6")
		if !ok || port == 0 {
			continue
		}
		uid64, _ := strconv.ParseUint(fields[7], 10, 32)
		ino, _ := strconv.ParseUint(fields[9], 10, 64)
		dedupKey := fmt.Sprintf("%s|%s|%d", proto, addrStr, port)
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}
		out = append(out, ListeningPort{
			Port:     port,
			Protocol: proto,
			Address:  addrStr,
			State:    "LISTEN",
			Inode:    ino,
			UID:      uint32(uid64), // #nosec G115 -- ParseUint(..., 32)
		})
	}
	return out
}

func parseLocalAddrPort(tok string, isV6 bool) (string, uint16, bool) {
	hexIP, hexPort, ok := strings.Cut(tok, ":")
	if !ok {
		return "", 0, false
	}
	port64, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return "", 0, false
	}
	ipBytes, err := hex.DecodeString(hexIP)
	if err != nil {
		return "", 0, false
	}
	if !isV6 {
		if len(ipBytes) != 4 {
			return "", 0, false
		}
		// /proc/net/tcp encodes IPv4 as one 32-bit little-endian integer on x86_64/arm64.
		addr := netip.AddrFrom4([4]byte{ipBytes[3], ipBytes[2], ipBytes[1], ipBytes[0]})
		return addr.String(), uint16(port64), true // #nosec G115 -- ParseUint(..., 16)
	}
	if len(ipBytes) != 16 {
		return "", 0, false
	}
	// /proc/net/tcp6 encodes IPv6 as four 32-bit little-endian words on little-endian hosts.
	var v6 [16]byte
	for w := 0; w < 4; w++ {
		off := w * 4
		v6[off+0] = ipBytes[off+3]
		v6[off+1] = ipBytes[off+2]
		v6[off+2] = ipBytes[off+1]
		v6[off+3] = ipBytes[off+0]
	}
	addr := netip.AddrFrom16(v6).Unmap()
	return addr.String(), uint16(port64), true // #nosec G115 -- ParseUint(..., 16)
}
