package userns

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/store"
)

const (
	// DefaultRangeSize is the mandatory 65,536-ID span per sandbox user namespace.
	DefaultRangeSize uint32 = 65536
	// DefaultPoolBase is the default host UID/GID start avoiding system IDs and /etc/subuid defaults.
	DefaultPoolBase uint32 = 200000
	// DefaultPoolCount is the default number of sandbox slots.
	DefaultPoolCount uint32 = 4096
)

var (
	// ErrPoolExhausted is returned when all non-overlapping subid slots in the configured pool are used or reserved.
	ErrPoolExhausted = errors.New("userns subid pool exhausted")
	// ErrInvalidConfig is returned when pool configuration violates safety/alignment invariants.
	ErrInvalidConfig = errors.New("invalid userns pool configuration")
	// ErrSandboxDataExists is returned if Release is called while sandbox directories still remain on disk.
	ErrSandboxDataExists = errors.New("cannot release userns allocation while sandbox data exists")
)

// IDRange represents a half-open UID/GID interval [Start, End).
type IDRange struct {
	Start uint64
	End   uint64
}

// Overlaps reports whether two half-open ID intervals intersect.
func (r IDRange) Overlaps(other IDRange) bool {
	return r.Start < other.End && other.Start < r.End
}

// Allocation represents one persisted slot assigned to a sandbox.
type Allocation struct {
	Slot        int64     `json:"slot"`
	SandboxID   string    `json:"sandbox_id"`
	UIDBase     uint32    `json:"uid_base"`
	Size        uint32    `json:"size"`
	AllocatedAt time.Time `json:"allocated_at"`
}

// PoolOptions configures an atomic SQLite-backed subid Pool.
type PoolOptions struct {
	DB           *store.Store
	Pool         config.UsernsPoolConfig
	SandboxesDir string
	SubUIDPath   string // defaults to /etc/subuid
	SubGIDPath   string // defaults to /etc/subgid
	DaemonIDs    []uint32
}

// Pool allocates persistent, non-overlapping 65,536-ID UID/GID ranges per sandbox in SQLite.
type Pool struct {
	db           *store.Store
	base         uint32
	size         uint32
	count        uint32
	sandboxesDir string
	reserved     []IDRange
	mu           sync.Mutex
}

// NewPool validates pool geometry, loads host /etc/subuid and /etc/subgid ranges plus daemon IDs
// to forbid overlap, and returns an initialized Pool.
func NewPool(opts PoolOptions) (*Pool, error) {
	if opts.DB == nil {
		return nil, errors.New("userns pool requires non-nil sqlite store")
	}
	base := opts.Pool.Base
	size := opts.Pool.Size
	count := opts.Pool.Count
	if base == 0 {
		base = DefaultPoolBase
	}
	if size == 0 {
		size = DefaultRangeSize
	}
	if count == 0 {
		count = DefaultPoolCount
	}
	if size < DefaultRangeSize {
		return nil, fmt.Errorf("%w: size %d must be >= %d", ErrInvalidConfig, size, DefaultRangeSize)
	}
	if base < 1000 {
		return nil, fmt.Errorf("%w: base %d overlaps system UIDs (<1000)", ErrInvalidConfig, base)
	}
	if uint64(base)+uint64(size)*uint64(count) > 0xFFFFFFFF {
		return nil, fmt.Errorf("%w: pool exceeds 32-bit kernel UID range", ErrInvalidConfig)
	}

	subUIDPath := opts.SubUIDPath
	if subUIDPath == "" {
		subUIDPath = "/etc/subuid"
	}
	subGIDPath := opts.SubGIDPath
	if subGIDPath == "" {
		subGIDPath = "/etc/subgid"
	}

	reserved := []IDRange{
		{Start: 0, End: 1000},      // system accounts
		{Start: 65534, End: 65535}, // nobody / nogroup
	}
	daemonIDs := opts.DaemonIDs
	if len(daemonIDs) == 0 {
		daemonIDs = []uint32{
			uint32(max(os.Getuid(), 0)),  // #nosec G115 -- non-negative uid
			uint32(max(os.Geteuid(), 0)), // #nosec G115 -- non-negative euid
			uint32(max(os.Getgid(), 0)),  // #nosec G115 -- non-negative gid
			uint32(max(os.Getegid(), 0)), // #nosec G115 -- non-negative egid
		}
	}
	for _, id := range daemonIDs {
		reserved = append(reserved, IDRange{Start: uint64(id), End: uint64(id) + 1})
	}

	for _, p := range []string{subUIDPath, subGIDPath} {
		ranges, err := ParseSubIDFile(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("load %s: %w", p, err)
		}
		reserved = append(reserved, ranges...)
	}

	return &Pool{
		db:           opts.DB,
		base:         base,
		size:         size,
		count:        count,
		sandboxesDir: strings.TrimSpace(opts.SandboxesDir),
		reserved:     reserved,
	}, nil
}

// ParseSubIDFile parses /etc/subuid or /etc/subgid lines (name:start:count).
func ParseSubIDFile(path string) ([]IDRange, error) {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- reading configured subuid/subgid database
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var out []IDRange
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 3 {
			continue
		}
		start, err1 := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 64)
		cnt, err2 := strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64)
		if err1 != nil || err2 != nil || cnt == 0 {
			continue
		}
		out = append(out, IDRange{Start: start, End: start + cnt})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Allocate atomically assigns a persistent non-overlapping (slot, uid_base) range to sandboxID.
// Calling Allocate repeatedly for the same sandboxID is idempotent.
func (p *Pool) Allocate(ctx context.Context, sandboxID string) (int64, uint32, error) {
	if strings.TrimSpace(sandboxID) == "" || strings.ContainsAny(sandboxID, "/\\\x00") {
		return 0, 0, fmt.Errorf("%w: invalid sandbox id %q", ErrInvalidConfig, sandboxID)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	var (
		chosenSlot int64
		chosenBase uint32
	)

	err := p.db.Tx(ctx, func(tx *sql.Tx) error {
		var existingSlot int64
		var existingBase int64
		err := tx.QueryRowContext(ctx,
			`SELECT slot, uid_base FROM subid_allocations WHERE sandbox_id = ?`,
			sandboxID,
		).Scan(&existingSlot, &existingBase)
		if err == nil {
			chosenSlot = existingSlot
			chosenBase = uint32(max(existingBase, 0)) // #nosec G115 -- validated range base
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}

		// Load all occupied slots (including any soft-deleted sandboxes still tracked in DB).
		usedSlots := make(map[int64]bool)
		usedRanges := make([]IDRange, len(p.reserved))
		copy(usedRanges, p.reserved)

		rows, err := tx.QueryContext(ctx, `SELECT slot, uid_base, size FROM subid_allocations`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var s, b, sz int64
			if err := rows.Scan(&s, &b, &sz); err != nil {
				_ = rows.Close()
				return err
			}
			usedSlots[s] = true
			if b >= 0 && sz > 0 {
				usedRanges = append(usedRanges, IDRange{Start: uint64(b), End: uint64(b) + uint64(sz)})
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()

		// Also check sandboxes table directly in case legacy/placeholder rows exist.
		sbRows, err := tx.QueryContext(ctx, `SELECT userns_slot, userns_uid_base FROM sandboxes WHERE userns_slot IS NOT NULL OR userns_uid_base > 0`)
		if err != nil {
			return err
		}
		for sbRows.Next() {
			var slot sql.NullInt64
			var b int64
			if err := sbRows.Scan(&slot, &b); err != nil {
				_ = sbRows.Close()
				return err
			}
			if slot.Valid {
				usedSlots[slot.Int64] = true
			}
			if b > 0 {
				usedRanges = append(usedRanges, IDRange{Start: uint64(b), End: uint64(b) + uint64(p.size)})
			}
		}
		if err := sbRows.Err(); err != nil {
			_ = sbRows.Close()
			return err
		}
		_ = sbRows.Close()

		found := false
		for slot := int64(0); slot < int64(p.count); slot++ {
			if usedSlots[slot] {
				continue
			}
			uidBase64 := uint64(p.base) + uint64(slot)*uint64(p.size)
			cand := IDRange{Start: uidBase64, End: uidBase64 + uint64(p.size)}
			conflict := false
			for _, r := range usedRanges {
				if cand.Overlaps(r) {
					conflict = true
					break
				}
			}
			if conflict {
				continue
			}
			chosenSlot = slot
			chosenBase = uint32(uidBase64) // #nosec G115 -- NewPool validated 32-bit fit
			found = true
			break
		}
		if !found {
			return fmt.Errorf("%w: no free non-overlapping %d-ID slice in [%d, +%d*%d)",
				ErrPoolExhausted, p.size, p.base, p.size, p.count)
		}

		now := time.Now().UTC().UnixNano()
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO subid_allocations (slot, sandbox_id, uid_base, size, allocated_at)
			VALUES (?, ?, ?, ?, ?)`,
			chosenSlot, sandboxID, chosenBase, p.size, now,
		); err != nil {
			return fmt.Errorf("persist subid allocation: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return chosenSlot, chosenBase, nil
}

// Release releases sandboxID's subid allocation ONLY if no sandbox directory data remains on disk.
func (p *Pool) Release(ctx context.Context, sandboxID string) error {
	if strings.TrimSpace(sandboxID) == "" || strings.ContainsAny(sandboxID, "/\\\x00") {
		return fmt.Errorf("%w: invalid sandbox id %q", ErrInvalidConfig, sandboxID)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.sandboxesDir != "" {
		sbPath := filepath.Join(filepath.Clean(p.sandboxesDir), sandboxID)
		if _, err := os.Lstat(sbPath); err == nil {
			return fmt.Errorf("%w: directory %s still present", ErrSandboxDataExists, sbPath)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("check sandbox data %s before subid release: %w", sbPath, err)
		}
	}

	_, err := p.db.DB().ExecContext(ctx, `DELETE FROM subid_allocations WHERE sandbox_id = ?`, sandboxID)
	return err
}

// List returns all currently held subid allocations ordered by slot ascending.
func (p *Pool) List(ctx context.Context) ([]Allocation, error) {
	rows, err := p.db.DB().QueryContext(ctx, `
		SELECT slot, sandbox_id, uid_base, size, allocated_at
		FROM subid_allocations
		ORDER BY slot ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []Allocation
	for rows.Next() {
		var a Allocation
		var base, sz, ts int64
		if err := rows.Scan(&a.Slot, &a.SandboxID, &base, &sz, &ts); err != nil {
			return nil, err
		}
		a.UIDBase = uint32(max(base, 0)) // #nosec G115 -- validated range base
		a.Size = uint32(max(sz, 0))      // #nosec G115 -- validated size
		a.AllocatedAt = time.Unix(0, ts).UTC()
		out = append(out, a)
	}
	return out, rows.Err()
}
