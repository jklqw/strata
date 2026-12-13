package net

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

var (
	// ErrInvalidConfig is returned when network configuration parameters are malformed.
	ErrInvalidConfig = errors.New("invalid network configuration")
	// ErrIPAMExhausted is returned when no allocatable host IPs remain in the configured CIDR.
	ErrIPAMExhausted = errors.New("ipam pool exhausted")
	// ErrSandboxDataExists is returned if ReleaseIP is attempted while sandbox data still exists.
	ErrSandboxDataExists = errors.New("cannot release ipam allocation while sandbox data exists")
)

// IPAllocation represents one persisted IPAM assignment.
type IPAllocation struct {
	IP          string
	SandboxID   string
	AllocatedAt time.Time
}

// NetworkRange describes parsed IPv4 addressing boundaries derived from net.cidr.
type NetworkRange struct {
	Prefix      netip.Prefix
	NetworkIP   netip.Addr
	GatewayIP   netip.Addr
	FirstHostIP netip.Addr
	LastHostIP  netip.Addr
	BroadcastIP netip.Addr
	UsableCount uint32
}

// ParseNetworkCIDR validates cidr and derives gateway (.1), usable host bounds, and broadcast IPs.
func ParseNetworkCIDR(cidr string) (NetworkRange, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return NetworkRange{}, fmt.Errorf("%w: invalid net.cidr %q: %w", ErrInvalidConfig, cidr, err)
	}
	if !prefix.Addr().Is4() {
		return NetworkRange{}, fmt.Errorf("%w: net.cidr %q must be IPv4", ErrInvalidConfig, cidr)
	}
	bits := prefix.Bits()
	if bits < 8 || bits > 28 {
		return NetworkRange{}, fmt.Errorf("%w: net.cidr prefix /%d must be in /8../28", ErrInvalidConfig, bits)
	}
	masked := prefix.Masked()
	netU32 := addrToU32(masked.Addr())
	mask := uint32(0xFFFFFFFF) << uint(32-bits) // #nosec G115 -- bits bounded in 8..28
	bcastU32 := netU32 | ^mask
	gwU32 := netU32 + 1
	firstU32 := netU32 + 2
	lastU32 := bcastU32 - 1
	if lastU32 < firstU32 {
		return NetworkRange{}, fmt.Errorf("%w: net.cidr %q has no allocatable host IPs", ErrInvalidConfig, cidr)
	}
	return NetworkRange{
		Prefix:      masked,
		NetworkIP:   u32ToAddr(netU32),
		GatewayIP:   u32ToAddr(gwU32),
		FirstHostIP: u32ToAddr(firstU32),
		LastHostIP:  u32ToAddr(lastU32),
		BroadcastIP: u32ToAddr(bcastU32),
		UsableCount: lastU32 - firstU32 + 1,
	}, nil
}

// ContainsAllocatable reports whether ip lies inside the allocatable sandbox IP range [FirstHostIP..LastHostIP].
func (r NetworkRange) ContainsAllocatable(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	u := addrToU32(ip)
	return u >= addrToU32(r.FirstHostIP) && u <= addrToU32(r.LastHostIP)
}

// IPAM allocates persistent per-sandbox IPv4 addresses stored in SQLite.
// Addresses are never reused while any sandbox directory or database record remains.
type IPAM struct {
	db           *store.Store
	netRange     NetworkRange
	sandboxesDir string
	mu           sync.Mutex
	cursor       uint32
}

// IPAMOptions configures an IPAM allocator.
type IPAMOptions struct {
	DB           *store.Store
	CIDR         string
	SandboxesDir string
}

// NewIPAM constructs an IPAM allocator validated against opts.CIDR.
func NewIPAM(opts IPAMOptions) (*IPAM, error) {
	if opts.DB == nil {
		return nil, errors.New("ipam requires non-nil sqlite store")
	}
	nr, err := ParseNetworkCIDR(opts.CIDR)
	if err != nil {
		return nil, err
	}
	return &IPAM{
		db:           opts.DB,
		netRange:     nr,
		sandboxesDir: strings.TrimSpace(opts.SandboxesDir),
		cursor:       addrToU32(nr.FirstHostIP),
	}, nil
}

// Range returns the parsed NetworkRange boundaries.
func (p *IPAM) Range() NetworkRange {
	return p.netRange
}

// AllocateIP returns the existing IP for sandboxID or atomically reserves the next unused IP in SQLite.
func (p *IPAM) AllocateIP(ctx context.Context, sandboxID string) (string, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return "", err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	var allocated string
	err := p.db.Tx(ctx, func(tx *sql.Tx) error {
		var existing string
		err := tx.QueryRowContext(ctx, `SELECT ip FROM ipam WHERE sandbox_id = ?`, sandboxID).Scan(&existing)
		if err == nil {
			allocated = existing
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("query existing ipam allocation: %w", err)
		}

		rows, err := tx.QueryContext(ctx, `SELECT ip FROM ipam`)
		if err != nil {
			return fmt.Errorf("list allocated ips: %w", err)
		}
		defer func() { _ = rows.Close() }()

		used := make(map[uint32]bool)
		for rows.Next() {
			var ipStr string
			if err := rows.Scan(&ipStr); err != nil {
				return fmt.Errorf("scan ipam row: %w", err)
			}
			addr, parseErr := netip.ParseAddr(ipStr)
			if parseErr == nil && addr.Is4() {
				used[addrToU32(addr)] = true
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}

		firstU := addrToU32(p.netRange.FirstHostIP)
		lastU := addrToU32(p.netRange.LastHostIP)
		cand := p.cursor
		if cand < firstU || cand > lastU {
			cand = firstU
		}

		var chosen uint32
		found := false
		for i := uint32(0); i < p.netRange.UsableCount; i++ {
			if !used[cand] {
				chosen = cand
				found = true
				break
			}
			if cand == lastU {
				cand = firstU
			} else {
				cand++
			}
		}
		if !found {
			return fmt.Errorf("%w: all %d addresses in %s assigned", ErrIPAMExhausted, p.netRange.UsableCount, p.netRange.Prefix.String())
		}

		ipStr := u32ToAddr(chosen).String()
		nowNS := time.Now().UTC().UnixNano()
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO ipam (ip, sandbox_id, allocated_at) VALUES (?, ?, ?)`,
			ipStr, sandboxID, nowNS,
		); err != nil {
			return fmt.Errorf("insert ipam allocation: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE sandboxes SET ip_addr = ? WHERE id = ? AND ip_addr = ''`,
			ipStr, sandboxID,
		); err != nil {
			return fmt.Errorf("sync sandbox ip_addr: %w", err)
		}

		if chosen == lastU {
			p.cursor = firstU
		} else {
			p.cursor = chosen + 1
		}
		allocated = ipStr
		return nil
	})
	if err != nil {
		return "", err
	}
	return allocated, nil
}

// ReleaseIP frees the IP reservation for sandboxID only after all local disk and DB state has been purged.
func (p *IPAM) ReleaseIP(ctx context.Context, sandboxID string) error {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.sandboxesDir != "" {
		sbDir := filepath.Join(filepath.Clean(p.sandboxesDir), sandboxID)
		if _, err := os.Stat(sbDir); err == nil {
			return fmt.Errorf("%w: directory %s still exists", ErrSandboxDataExists, sbDir)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat sandbox dir before ipam release: %w", err)
		}
	}

	return p.db.Tx(ctx, func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sandboxes WHERE id = ?`, sandboxID).Scan(&count); err != nil {
			return fmt.Errorf("check sandbox row before ipam release: %w", err)
		}
		if count > 0 {
			return fmt.Errorf("%w: sandbox %s still exists in database", ErrSandboxDataExists, sandboxID)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM ipam WHERE sandbox_id = ?`, sandboxID); err != nil {
			return fmt.Errorf("delete ipam allocation: %w", err)
		}
		return nil
	})
}

// LookupIP returns the assigned IP address for sandboxID, or "" if none exists.
func (p *IPAM) LookupIP(ctx context.Context, sandboxID string) (string, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return "", err
	}
	var ip string
	err := p.db.DB().QueryRowContext(ctx, `SELECT ip FROM ipam WHERE sandbox_id = ?`, sandboxID).Scan(&ip)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return ip, err
}

// ListAllocations returns all persisted IPAM assignments ordered by allocation time.
func (p *IPAM) ListAllocations(ctx context.Context) ([]IPAllocation, error) {
	rows, err := p.db.DB().QueryContext(ctx, `SELECT ip, sandbox_id, allocated_at FROM ipam ORDER BY allocated_at ASC`)
	if err != nil {
		return nil, fmt.Errorf("list ipam allocations: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []IPAllocation
	for rows.Next() {
		var (
			rec  IPAllocation
			tsNS int64
		)
		if err := rows.Scan(&rec.IP, &rec.SandboxID, &tsNS); err != nil {
			return nil, fmt.Errorf("scan ipam allocation: %w", err)
		}
		rec.AllocatedAt = time.Unix(0, tsNS).UTC()
		out = append(out, rec)
	}
	return out, rows.Err()
}

func addrToU32(a netip.Addr) uint32 {
	b := a.Unmap().As4()
	return binary.BigEndian.Uint32(b[:])
}

func u32ToAddr(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}
