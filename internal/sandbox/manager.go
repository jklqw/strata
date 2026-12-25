package sandbox

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/store"
)

// Options configures a sandbox Manager.
type Options struct {
	Config            *config.Config
	DB                *store.Store
	Registry          *images.Registry
	Bus               *events.Bus
	Userns            UIDRangeAllocator
	IPAM              IPAllocator
	Quota             QuotaAllocator
	LimitsApplier     LiveLimitsApplier
	DiskLimitsApplier LiveLimitsApplier
	HookValidator     func(Hooks) error
}

// Manager manages sandbox persistence, §9.1 validation, rooted directory layouts, and CRUD lifecycle.
type Manager struct {
	cfg               *config.Config
	db                *store.Store
	registry          *images.Registry
	bus               *events.Bus
	userns            UIDRangeAllocator
	ipam              IPAllocator
	quota             QuotaAllocator
	limitsApplier     LiveLimitsApplier
	diskLimitsApplier LiveLimitsApplier
	liveLimitsApplier func(ctx context.Context, sb *Sandbox, prevLimits, nextLimits Limits) error
	hookValidator     func(Hooks) error
	fsLocks           *FSWriterLocks
}

// NewManager constructs a sandbox Manager.
func NewManager(opts Options) (*Manager, error) {
	if opts.Config == nil {
		return nil, errors.New("sandbox manager requires non-nil config")
	}
	if opts.DB == nil {
		return nil, errors.New("sandbox manager requires non-nil sqlite store")
	}
	return &Manager{
		cfg:               opts.Config,
		db:                opts.DB,
		registry:          opts.Registry,
		bus:               opts.Bus,
		userns:            opts.Userns,
		ipam:              opts.IPAM,
		quota:             opts.Quota,
		limitsApplier:     opts.LimitsApplier,
		diskLimitsApplier: opts.DiskLimitsApplier,
		hookValidator:     opts.HookValidator,
		fsLocks:           NewFSWriterLocks(),
	}, nil
}

// SetUsernsAllocator sets the subid range allocator (used when wiring S031 pool after Manager creation).
func (m *Manager) SetUsernsAllocator(alloc UIDRangeAllocator) {
	m.userns = alloc
}

// SetIPAllocator sets the persistent IPAM allocator (used when wiring S037 net Manager).
func (m *Manager) SetIPAllocator(alloc IPAllocator) {
	m.ipam = alloc
}

// SetQuotaAllocator sets the persistent dual project-ID quota allocator (S042).
func (m *Manager) SetQuotaAllocator(alloc QuotaAllocator) {
	m.quota = alloc
}

// SetLimitsApplier sets the live cgroup limits applier (used when wiring S035 cgroup Manager).
func (m *Manager) SetLimitsApplier(applier LiveLimitsApplier) {
	m.limitsApplier = applier
}

// SetDiskLimitsApplier sets the persistent disk quota limits applier (applied on stopped/paused/running PATCH).
func (m *Manager) SetDiskLimitsApplier(applier LiveLimitsApplier) {
	m.diskLimitsApplier = applier
}

// SetLiveLimitsApplier registers the atomic live-limits coordinator (e.g. runtime.Controller.ApplyLiveLimits)
// used when PATCH /v1/sandboxes/{id} updates limits on a running or paused sandbox.
func (m *Manager) SetLiveLimitsApplier(fn func(ctx context.Context, sb *Sandbox, prevLimits, nextLimits Limits) error) {
	m.liveLimitsApplier = fn
}

// SetHookValidator attaches optional SSRF/secret_ref validation enforced during Create and PATCH.
func (m *Manager) SetHookValidator(fn func(Hooks) error) {
	m.hookValidator = fn
}

// SandboxDir returns the host root directory path for sandbox id.
func (m *Manager) SandboxDir(id string) (string, error) {
	if err := ValidateID(id); err != nil {
		return "", err
	}
	return filepath.Join(m.cfg.SandboxesDir(), id), nil
}

// Create validates req against §9.1 and host config maxima, allocates UID, userns slot, and
// dual XFS project ID placeholders (ADR-0004), creates the directory layout via openat2, and persists in SQLite.
func (m *Manager) Create(ctx context.Context, req CreateRequest) (*Sandbox, error) {
	if err := ValidateOwnerID(req.OwnerID); err != nil {
		return nil, err
	}
	if err := ValidateName(req.Name); err != nil {
		return nil, err
	}
	if err := ValidateUsername(req.Username); err != nil {
		return nil, err
	}
	if req.UID != nil {
		if err := ValidateUID(*req.UID); err != nil {
			return nil, err
		}
	}

	toolchains, err := ValidateToolchainsList(req.Toolchains)
	if err != nil {
		return nil, err
	}

	resolvedImage := strings.TrimSpace(req.Image)
	if resolvedImage == "" {
		return nil, fmt.Errorf("%w: image is required", ErrInvalidSpec)
	}
	if m.registry != nil {
		manifest, err := m.registry.Resolve(ctx, resolvedImage)
		if err != nil {
			if errors.Is(err, images.ErrNotFound) || errors.Is(err, images.ErrInvalidRef) {
				return nil, fmt.Errorf("%w: image %q: %w", ErrInvalidSpec, resolvedImage, err)
			}
			return nil, err
		}
		if len(manifest.Layers)+len(toolchains) > images.MaxLayers {
			return nil, fmt.Errorf("%w: total layers (%d) exceed max %d", ErrInvalidSpec, len(manifest.Layers)+len(toolchains), images.MaxLayers)
		}
		for _, tc := range toolchains {
			if _, tcErr := m.registry.ResolveToolchain(ctx, tc); tcErr != nil {
				return nil, fmt.Errorf("%w: unknown toolchain %q: %w", ErrInvalidSpec, tc, tcErr)
			}
		}
		resolvedImage = manifest.Reference()
	} else if len(toolchains)+1 > images.MaxLayers {
		return nil, fmt.Errorf("%w: total layers exceed max %d", ErrInvalidSpec, images.MaxLayers)
	}

	limits := DefaultLimits(m.cfg.Limits.Max)
	if req.Limits != nil {
		limits, err = ValidateLimits(*req.Limits, m.cfg.Limits.Max)
		if err != nil {
			return nil, err
		}
	}

	idle := IdlePolicy{
		FreezeAfterS: m.cfg.Idle.Defaults.FreezeAfterS,
		StopAfterS:   m.cfg.Idle.Defaults.StopAfterS,
		EvictAfterS:  m.cfg.Idle.Defaults.EvictAfterS,
	}
	if req.IdlePolicy != nil {
		if err := ValidateIdlePolicy(*req.IdlePolicy); err != nil {
			return nil, err
		}
		idle = *req.IdlePolicy
	}

	cpPolicy := CheckpointPolicy{
		KeepLastAuto: m.cfg.Checkpoint.KeepLastAuto,
		KeepDaily:    m.cfg.Checkpoint.KeepDaily,
		KeepWeekly:   m.cfg.Checkpoint.KeepWeekly,
	}
	if req.CheckpointPolicy != nil {
		if err := ValidateCheckpointPolicy(*req.CheckpointPolicy); err != nil {
			return nil, err
		}
		cpPolicy = *req.CheckpointPolicy
	}

	if err := ValidateEnv(req.Env); err != nil {
		return nil, err
	}
	var hooks Hooks
	if req.Hooks != nil {
		if err := ValidateHooks(*req.Hooks); err != nil {
			return nil, err
		}
		if m.hookValidator != nil {
			if err := m.hookValidator(*req.Hooks); err != nil {
				return nil, err
			}
		}
		hooks = *req.Hooks
	}

	sbID, err := newSandboxID()
	if err != nil {
		return nil, fmt.Errorf("generate sandbox id: %w", err)
	}

	now := time.Now().UTC()
	nowNS := now.UnixNano()

	var (
		slotPtr    *int64
		uidBase    uint32
		needUserns bool
	)
	if m.userns != nil {
		slot, base, allocErr := m.userns.Allocate(ctx, sbID)
		if allocErr != nil {
			return nil, fmt.Errorf("allocate userns range: %w", allocErr)
		}
		slotPtr = &slot
		uidBase = base
		needUserns = true
	}

	rollbackUserns := func() {
		if needUserns && m.userns != nil {
			_ = m.userns.Release(context.WithoutCancel(ctx), sbID)
		}
	}

	var ipAddr string
	if m.ipam != nil {
		ipAddr, err = m.ipam.AllocateIP(ctx, sbID)
		if err != nil {
			rollbackUserns()
			return nil, fmt.Errorf("allocate sandbox IP: %w", err)
		}
	}
	rollbackIP := func() {
		if ipAddr != "" && m.ipam != nil {
			_ = m.ipam.ReleaseIP(context.WithoutCancel(ctx), sbID)
		}
	}

	var (
		allocProjSys  uint32
		allocProjHome uint32
		needQuota     bool
	)
	if m.quota != nil {
		allocProjSys, allocProjHome, err = m.quota.Allocate(ctx, sbID)
		if err != nil {
			rollbackIP()
			rollbackUserns()
			return nil, fmt.Errorf("allocate sandbox quota project ids: %w", err)
		}
		needQuota = true
	}
	rollbackQuota := func() {
		if needQuota && m.quota != nil {
			_ = m.quota.Release(context.WithoutCancel(ctx), sbID)
		}
	}

	var sb *Sandbox
	txErr := m.db.Tx(ctx, func(tx *sql.Tx) error {
		var dup int
		if err := tx.QueryRowContext(
			ctx,
			`SELECT COUNT(*) FROM sandboxes WHERE owner_id = ? AND name = ? AND deleted_at IS NULL`,
			req.OwnerID, req.Name,
		).Scan(&dup); err != nil {
			return err
		}
		if dup > 0 {
			return fmt.Errorf("%w: owner %q already has active sandbox %q", ErrAlreadyExists, req.OwnerID, req.Name)
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO owners (id, next_uid, key_version, created_at, updated_at)
			VALUES (?, ?, 1, ?, ?)
			ON CONFLICT(id) DO NOTHING`,
			req.OwnerID, DefaultOwnerStartUID, nowNS, nowNS,
		); err != nil {
			return fmt.Errorf("ensure owner record: %w", err)
		}

		var assignedUID uint32
		if req.UID != nil {
			assignedUID = *req.UID
		} else {
			var nextUID int64
			if err := tx.QueryRowContext(ctx, `SELECT next_uid FROM owners WHERE id = ?`, req.OwnerID).Scan(&nextUID); err != nil {
				return fmt.Errorf("query owner next_uid: %w", err)
			}
			if nextUID < DefaultOwnerStartUID {
				nextUID = DefaultOwnerStartUID
			}
			assignedUID = uint32(nextUID) // #nosec G115 -- bounded monotonic UID
			if _, err := tx.ExecContext(ctx, `UPDATE owners SET next_uid = ?, updated_at = ? WHERE id = ?`, nextUID+1, nowNS, req.OwnerID); err != nil {
				return fmt.Errorf("advance owner next_uid: %w", err)
			}
		}

		projSys := allocProjSys
		projHome := allocProjHome
		if !needQuota {
			// Fallback placeholder when QuotaAllocator is not wired.
			var maxProj int64
			if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(MAX(proj_id_sys, proj_id_home)), 0) FROM sandboxes`).Scan(&maxProj); err != nil {
				return fmt.Errorf("query max proj id: %w", err)
			}
			baseProj := int64(m.cfg.Quota.ProjIDBase)
			if baseProj < 1 {
				baseProj = 10000
			}
			nextProj := maxProj + 1
			if nextProj < baseProj {
				nextProj = baseProj
			}
			projSys = uint32(nextProj)      // #nosec G115 -- monotonic positive quota proj id
			projHome = uint32(nextProj + 1) // #nosec G115 -- monotonic positive quota proj id
		}

		if !needUserns {
			// Fallback placeholder before S031 pool is wired (deterministic non-overlapping slot offset).
			var maxSlot sql.NullInt64
			if err := tx.QueryRowContext(ctx, `SELECT MAX(userns_slot) FROM sandboxes WHERE userns_slot IS NOT NULL`).Scan(&maxSlot); err != nil {
				return err
			}
			var slotVal int64
			if maxSlot.Valid {
				slotVal = maxSlot.Int64 + 1
			}
			slotPtr = &slotVal
			poolBase := m.cfg.Userns.Pool.Base
			poolSize := m.cfg.Userns.Pool.Size
			if poolBase == 0 {
				poolBase = 200000
			}
			if poolSize == 0 {
				poolSize = 65536
			}
			uidBase = poolBase + uint32(slotVal)*poolSize // #nosec G115 -- slot bounded in tests
		}

		tcJSON, err := json.Marshal(nonNilSlice(toolchains))
		if err != nil {
			return err
		}
		limitsJSON, err := json.Marshal(limits)
		if err != nil {
			return err
		}
		idleJSON, err := json.Marshal(idle)
		if err != nil {
			return err
		}
		cpPolicyJSON, err := json.Marshal(cpPolicy)
		if err != nil {
			return err
		}
		envJSON, err := json.Marshal(nonNilMap(req.Env))
		if err != nil {
			return err
		}
		hooksJSON, err := json.Marshal(hooks)
		if err != nil {
			return err
		}

		keepAlive := 0
		if req.KeepAlive {
			keepAlive = 1
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO sandboxes (
				id, owner_id, name, username, uid, image, toolchains_json,
				limits_json, idle_policy_json, checkpoint_policy_json, env_json, hooks_json,
				state, userns_slot, userns_uid_base, proj_id_sys, proj_id_home,
				ip_addr, keep_alive, last_checkpoint_id, created_at, updated_at, deleted_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, NULL)`,
			sbID, req.OwnerID, req.Name, req.Username, assignedUID, resolvedImage, string(tcJSON),
			string(limitsJSON), string(idleJSON), string(cpPolicyJSON), string(envJSON), string(hooksJSON),
			string(StateStopped), *slotPtr, uidBase, projSys, projHome,
			ipAddr, keepAlive, nowNS, nowNS,
		); err != nil {
			return fmt.Errorf("insert sandbox: %w", err)
		}

		sb = &Sandbox{
			ID:               sbID,
			OwnerID:          req.OwnerID,
			Name:             req.Name,
			Username:         req.Username,
			UID:              assignedUID,
			Image:            resolvedImage,
			Toolchains:       append([]string(nil), toolchains...),
			Limits:           limits,
			IdlePolicy:       idle,
			CheckpointPolicy: cpPolicy,
			Env:              cloneStringMap(req.Env),
			Hooks:            hooks,
			State:            StateStopped,
			UsernsSlot:       slotPtr,
			UsernsUIDBase:    uidBase,
			ProjIDSys:        projSys,
			ProjIDHome:       projHome,
			IPAddr:           ipAddr,
			KeepAlive:        req.KeepAlive,
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		return nil
	})
	if txErr != nil {
		rollbackQuota()
		rollbackIP()
		rollbackUserns()
		return nil, txErr
	}

	if err := ensureLayout(m.cfg.SandboxesDir(), sb.ID, sb.UsernsUIDBase, sb.UID); err != nil {
		_ = removeSandboxDir(m.cfg.SandboxesDir(), sb.ID)
		_, _ = m.db.DB().ExecContext(context.WithoutCancel(ctx), `DELETE FROM sandboxes WHERE id = ?`, sb.ID)
		rollbackQuota()
		rollbackIP()
		rollbackUserns()
		return nil, fmt.Errorf("create sandbox layout: %w", err)
	}
	if err := m.syncDiskFiles(sb); err != nil {
		_ = removeSandboxDir(m.cfg.SandboxesDir(), sb.ID)
		_, _ = m.db.DB().ExecContext(context.WithoutCancel(ctx), `DELETE FROM sandboxes WHERE id = ?`, sb.ID)
		rollbackQuota()
		rollbackIP()
		rollbackUserns()
		return nil, fmt.Errorf("write sandbox spec/state files: %w", err)
	}
	if m.diskLimitsApplier != nil {
		if qErr := m.diskLimitsApplier.ApplyLimits(ctx, sb.ID, sb.Limits); qErr != nil {
			_ = removeSandboxDir(m.cfg.SandboxesDir(), sb.ID)
			_, _ = m.db.DB().ExecContext(context.WithoutCancel(ctx), `DELETE FROM sandboxes WHERE id = ?`, sb.ID)
			rollbackQuota()
			rollbackIP()
			rollbackUserns()
			return nil, fmt.Errorf("initialize sandbox disk quota: %w", qErr)
		}
	}

	if m.bus != nil {
		payload, _ := json.Marshal(map[string]any{"state": sb.State})
		_, _ = m.bus.Publish(ctx, events.Event{
			Type:      events.EventSandboxStateChanged,
			OwnerID:   sb.OwnerID,
			SandboxID: sb.ID,
			Payload:   payload,
		})
	}
	return sb, nil
}

// Get retrieves an active (non-deleted) sandbox by ID.
func (m *Manager) Get(ctx context.Context, id string) (*Sandbox, error) {
	if err := ValidateID(id); err != nil {
		return nil, err
	}
	row := m.db.DB().QueryRowContext(ctx, selectSandboxBase+` WHERE id = ? AND deleted_at IS NULL`, id)
	sb, err := scanSandboxRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		return nil, err
	}
	return sb, nil
}

// List returns active sandboxes, optionally filtered by owner_id.
func (m *Manager) List(ctx context.Context, filter ListFilter) ([]*Sandbox, error) {
	query := selectSandboxBase + ` WHERE deleted_at IS NULL`
	var args []any
	if strings.TrimSpace(filter.OwnerID) != "" {
		query += ` AND owner_id = ?`
		args = append(args, strings.TrimSpace(filter.OwnerID))
	}
	query += ` ORDER BY created_at DESC`

	rows, err := m.db.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list sandboxes: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []*Sandbox
	for rows.Next() {
		sb, err := scanSandboxRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sb)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ListAll returns all sandbox rows including soft-deleted ones (used by crash-recovery Reconcile).
func (m *Manager) ListAll(ctx context.Context) ([]*Sandbox, error) {
	rows, err := m.db.DB().QueryContext(ctx, selectSandboxBase+` ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list all sandboxes: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []*Sandbox
	for rows.Next() {
		sb, err := scanSandboxRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sb)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Update modifies mutable sandbox fields (§14 PATCH). Username and Image changes are refused.
func (m *Manager) Update(ctx context.Context, id string, req UpdateRequest) (*Sandbox, error) {
	if err := ValidateID(id); err != nil {
		return nil, err
	}
	if req.Username != nil {
		return nil, fmt.Errorf("%w: username cannot be modified", ErrImmutableField)
	}
	if req.Image != nil {
		return nil, fmt.Errorf("%w: image cannot be modified via PATCH (use rebase)", ErrImmutableField)
	}

	var updated *Sandbox
	var prevLimits Limits
	var prevUpdatedAt time.Time
	err := m.db.Tx(ctx, func(tx *sql.Tx) error {
		sb, err := scanSandboxRow(tx.QueryRowContext(ctx, selectSandboxBase+` WHERE id = ? AND deleted_at IS NULL`, id))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: %s", ErrNotFound, id)
			}
			return err
		}
		prevLimits = sb.Limits
		prevUpdatedAt = sb.UpdatedAt

		if req.Name != nil {
			if err := ValidateName(*req.Name); err != nil {
				return err
			}
			if *req.Name != sb.Name {
				var dup int
				if err := tx.QueryRowContext(
					ctx,
					`SELECT COUNT(*) FROM sandboxes WHERE owner_id = ? AND name = ? AND id != ? AND deleted_at IS NULL`,
					sb.OwnerID, *req.Name, sb.ID,
				).Scan(&dup); err != nil {
					return err
				}
				if dup > 0 {
					return fmt.Errorf("%w: owner %q already has active sandbox %q", ErrAlreadyExists, sb.OwnerID, *req.Name)
				}
				sb.Name = *req.Name
			}
		}

		if req.Toolchains != nil {
			if sb.State == StateRunning || sb.State == StatePaused {
				return fmt.Errorf("%w: changing toolchains requires sandbox to be stopped", ErrConflict)
			}
			tcs, tcErr := ValidateToolchainsList(*req.Toolchains)
			if tcErr != nil {
				return tcErr
			}
			if m.registry != nil {
				manifest, rErr := m.registry.Resolve(ctx, sb.Image)
				if rErr != nil {
					return rErr
				}
				if len(manifest.Layers)+len(tcs) > images.MaxLayers {
					return fmt.Errorf("%w: total layers exceed max %d", ErrInvalidSpec, images.MaxLayers)
				}
				for _, tc := range tcs {
					if _, err := m.registry.ResolveToolchain(ctx, tc); err != nil {
						return fmt.Errorf("%w: unknown toolchain %q: %w", ErrInvalidSpec, tc, err)
					}
				}
			}
			sb.Toolchains = tcs
		}

		if req.Limits != nil {
			validLimits, lErr := ValidateLimits(*req.Limits, m.cfg.Limits.Max)
			if lErr != nil {
				return lErr
			}
			sb.Limits = validLimits
		}

		if req.IdlePolicy != nil {
			if iErr := ValidateIdlePolicy(*req.IdlePolicy); iErr != nil {
				return iErr
			}
			sb.IdlePolicy = *req.IdlePolicy
		}

		if req.CheckpointPolicy != nil {
			if cErr := ValidateCheckpointPolicy(*req.CheckpointPolicy); cErr != nil {
				return cErr
			}
			sb.CheckpointPolicy = *req.CheckpointPolicy
		}

		if req.Env != nil {
			if eErr := ValidateEnv(req.Env); eErr != nil {
				return eErr
			}
			sb.Env = cloneStringMap(req.Env)
		}

		if req.Hooks != nil {
			if hErr := ValidateHooks(*req.Hooks); hErr != nil {
				return hErr
			}
			if m.hookValidator != nil {
				if hErr := m.hookValidator(*req.Hooks); hErr != nil {
					return hErr
				}
			}
			sb.Hooks = *req.Hooks
		}

		if req.KeepAlive != nil {
			sb.KeepAlive = *req.KeepAlive
		}

		sb.UpdatedAt = time.Now().UTC()

		tcJSON, _ := json.Marshal(nonNilSlice(sb.Toolchains))
		limitsJSON, _ := json.Marshal(sb.Limits)
		idleJSON, _ := json.Marshal(sb.IdlePolicy)
		cpPolicyJSON, _ := json.Marshal(sb.CheckpointPolicy)
		envJSON, _ := json.Marshal(nonNilMap(sb.Env))
		hooksJSON, _ := json.Marshal(sb.Hooks)
		ka := 0
		if sb.KeepAlive {
			ka = 1
		}

		if _, err := tx.ExecContext(ctx, `
			UPDATE sandboxes
			SET name = ?, toolchains_json = ?, limits_json = ?, idle_policy_json = ?,
			    checkpoint_policy_json = ?, env_json = ?, hooks_json = ?, keep_alive = ?, updated_at = ?
			WHERE id = ?`,
			sb.Name, string(tcJSON), string(limitsJSON), string(idleJSON),
			string(cpPolicyJSON), string(envJSON), string(hooksJSON), ka, sb.UpdatedAt.UnixNano(), sb.ID,
		); err != nil {
			return fmt.Errorf("update sandbox: %w", err)
		}
		updated = sb
		return nil
	})
	if err != nil {
		return nil, err
	}
	if req.Limits != nil {
		rollbackLimits := func() {
			prevJSON, _ := json.Marshal(prevLimits)
			_ = m.db.Tx(context.WithoutCancel(ctx), func(tx *sql.Tx) error {
				_, rErr := tx.ExecContext(context.WithoutCancel(ctx),
					`UPDATE sandboxes SET limits_json = ?, updated_at = ? WHERE id = ?`,
					string(prevJSON), prevUpdatedAt.UnixNano(), updated.ID)
				return rErr
			})
		}
		isActive := updated.State == StateRunning || updated.State == StatePaused
		if m.liveLimitsApplier != nil && isActive {
			if lErr := m.liveLimitsApplier(ctx, updated, prevLimits, updated.Limits); lErr != nil {
				rollbackLimits()
				return nil, fmt.Errorf("apply live limits: %w", lErr)
			}
		} else {
			if m.limitsApplier != nil && isActive {
				if lErr := m.limitsApplier.ApplyLimits(ctx, updated.ID, updated.Limits); lErr != nil {
					rollbackLimits()
					return nil, fmt.Errorf("apply live limits: %w", lErr)
				}
			}
			if m.diskLimitsApplier != nil && (isActive || updated.State == StateStopped) {
				if qErr := m.diskLimitsApplier.ApplyLimits(ctx, updated.ID, updated.Limits); qErr != nil {
					if m.limitsApplier != nil && isActive {
						_ = m.limitsApplier.ApplyLimits(context.WithoutCancel(ctx), updated.ID, prevLimits)
					}
					rollbackLimits()
					return nil, fmt.Errorf("apply disk quota limits: %w", qErr)
				}
			}
		}
		detailsJSON, _ := json.Marshal(map[string]any{
			"prev":  prevLimits,
			"next":  updated.Limits,
			"state": updated.State,
		})
		_ = m.db.Tx(ctx, func(tx *sql.Tx) error {
			_, aErr := tx.ExecContext(ctx, `
				INSERT INTO audit (actor, owner_id, sandbox_id, action, resource, outcome, details_json, created_at)
				VALUES (?, ?, ?, 'sandbox.limits_updated', ?, 'ok', ?, ?)`,
				"api", updated.OwnerID, updated.ID, updated.ID, string(detailsJSON), time.Now().UTC().UnixNano(),
			)
			return aErr
		})
	}
	_ = m.syncDiskFiles(updated)
	return updated, nil
}

// TransitionState atomically transitions id from expectedFrom to newState using SQLite CAS
// and strict §11.1 state-machine validation, mirrors to state.json, and emits sandbox.state_changed.
func (m *Manager) TransitionState(ctx context.Context, id string, expectedFrom, newState State) (*Sandbox, error) {
	if err := ValidateID(id); err != nil {
		return nil, err
	}
	if !CanTransition(expectedFrom, newState) {
		return nil, fmt.Errorf("%w: transition %s -> %s not permitted", ErrConflict, expectedFrom, newState)
	}
	var updated *Sandbox
	err := m.db.Tx(ctx, func(tx *sql.Tx) error {
		sb, err := scanSandboxRow(tx.QueryRowContext(ctx, selectSandboxBase+` WHERE id = ?`, id))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: %s", ErrNotFound, id)
			}
			return err
		}
		if sb.State != expectedFrom {
			return fmt.Errorf("%w: sandbox %s is in state %q (expected %q)", ErrConflict, id, sb.State, expectedFrom)
		}
		sb.State = newState
		sb.UpdatedAt = time.Now().UTC()
		res, err := tx.ExecContext(ctx, `UPDATE sandboxes SET state = ?, updated_at = ? WHERE id = ? AND state = ?`,
			string(newState), sb.UpdatedAt.UnixNano(), sb.ID, string(expectedFrom))
		if err != nil {
			return err
		}
		rowsAffected, _ := res.RowsAffected()
		if rowsAffected != 1 {
			return fmt.Errorf("%w: concurrent state change on sandbox %s", ErrConflict, id)
		}
		updated = sb
		return nil
	})
	if err != nil {
		return nil, err
	}
	_ = m.syncDiskFiles(updated)
	if m.bus != nil {
		payload, _ := json.Marshal(map[string]any{"from": expectedFrom, "to": newState})
		_, _ = m.bus.Publish(ctx, events.Event{
			Type:      events.EventSandboxStateChanged,
			OwnerID:   updated.OwnerID,
			SandboxID: updated.ID,
			Payload:   payload,
		})
	}
	return updated, nil
}

// UpdateState updates persisted sandbox runtime state while enforcing §11.1 state transitions,
// mirrors it into state.json, and emits sandbox.state_changed.
func (m *Manager) UpdateState(ctx context.Context, id string, newState State) (*Sandbox, error) {
	if err := ValidateID(id); err != nil {
		return nil, err
	}
	var (
		updated  *Sandbox
		oldState State
	)
	err := m.db.Tx(ctx, func(tx *sql.Tx) error {
		sb, err := scanSandboxRow(tx.QueryRowContext(ctx, selectSandboxBase+` WHERE id = ?`, id))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: %s", ErrNotFound, id)
			}
			return err
		}
		oldState = sb.State
		if oldState == newState {
			updated = sb
			return nil
		}
		if !CanTransition(oldState, newState) {
			return fmt.Errorf("%w: transition %s -> %s not permitted", ErrConflict, oldState, newState)
		}
		sb.State = newState
		sb.UpdatedAt = time.Now().UTC()
		res, err := tx.ExecContext(ctx, `UPDATE sandboxes SET state = ?, updated_at = ? WHERE id = ? AND state = ?`,
			string(newState), sb.UpdatedAt.UnixNano(), sb.ID, string(oldState))
		if err != nil {
			return err
		}
		rowsAffected, _ := res.RowsAffected()
		if rowsAffected != 1 {
			return fmt.Errorf("%w: concurrent state change on sandbox %s", ErrConflict, id)
		}
		updated = sb
		return nil
	})
	if err != nil {
		return nil, err
	}
	if oldState != newState {
		_ = m.syncDiskFiles(updated)
		if m.bus != nil {
			payload, _ := json.Marshal(map[string]any{"from": oldState, "to": newState})
			_, _ = m.bus.Publish(ctx, events.Event{
				Type:      events.EventSandboxStateChanged,
				OwnerID:   updated.OwnerID,
				SandboxID: updated.ID,
				Payload:   payload,
			})
		}
	}
	return updated, nil
}

// Delete performs either a soft delete (purge=false: preserves local files & DB row with deleted_at)
// or hard purge (purge=true: removes sandbox directory tree, releases subid slot, writes audit entry, deletes DB row).
func (m *Manager) Delete(ctx context.Context, id string, purge bool) (*Sandbox, error) {
	if err := ValidateID(id); err != nil {
		return nil, err
	}
	unlockFS := m.LockFSWriter(id)
	defer unlockFS()
	now := time.Now().UTC()
	nowNS := now.UnixNano()

	var target *Sandbox
	err := m.db.Tx(ctx, func(tx *sql.Tx) error {
		// Allow purge on an already soft-deleted sandbox; reject soft-delete twice unless idempotent.
		sb, err := scanSandboxRow(tx.QueryRowContext(ctx, selectSandboxBase+` WHERE id = ?`, id))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: %s", ErrNotFound, id)
			}
			return err
		}
		if !purge && sb.DeletedAt != nil {
			return fmt.Errorf("%w: %s", ErrNotFound, id)
		}

		switch sb.State {
		case StateRunning, StatePaused, StateStarting, StatePausing, StateStopping, StateEvicting, StateHydrating:
			return fmt.Errorf("%w: cannot delete sandbox in state %q (stop it first)", ErrConflict, sb.State)
		}

		if !purge {
			sb.State = StateDeleting
			sb.DeletedAt = &now
			sb.UpdatedAt = now
			if _, err := tx.ExecContext(ctx, `
				UPDATE sandboxes SET state = ?, deleted_at = ?, updated_at = ? WHERE id = ?`,
				string(StateDeleting), nowNS, nowNS, sb.ID,
			); err != nil {
				return fmt.Errorf("soft delete sandbox: %w", err)
			}
		} else {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO audit (actor, owner_id, sandbox_id, action, resource, outcome, details_json, created_at)
				VALUES ('stratad', ?, ?, 'sandbox.purge', ?, 'allowed', '{}', ?)`,
				sb.OwnerID, sb.ID, "sandbox/"+sb.ID, nowNS,
			); err != nil {
				return fmt.Errorf("record purge audit event: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM sandboxes WHERE id = ?`, sb.ID); err != nil {
				return fmt.Errorf("delete sandbox row: %w", err)
			}
			sb.State = StateDeleting
			sb.DeletedAt = &now
			sb.UpdatedAt = now
		}
		target = sb
		return nil
	})
	if err != nil {
		return nil, err
	}

	if purge {
		if rmErr := removeSandboxDir(m.cfg.SandboxesDir(), target.ID); rmErr != nil {
			return nil, fmt.Errorf("remove sandbox directory on purge: %w", rmErr)
		}
		if m.userns != nil {
			if relErr := m.userns.Release(ctx, target.ID); relErr != nil {
				return nil, fmt.Errorf("release userns allocation on purge: %w", relErr)
			}
		}
		if m.ipam != nil {
			if ipErr := m.ipam.ReleaseIP(ctx, target.ID); ipErr != nil {
				return nil, fmt.Errorf("release ipam allocation on purge: %w", ipErr)
			}
		}
		if m.quota != nil {
			if qErr := m.quota.Release(ctx, target.ID); qErr != nil {
				return nil, fmt.Errorf("release quota allocation on purge: %w", qErr)
			}
		}
	} else {
		_ = m.syncDiskFiles(target)
	}

	if m.bus != nil {
		payload, _ := json.Marshal(map[string]any{"state": target.State, "purge": purge})
		_, _ = m.bus.Publish(ctx, events.Event{
			Type:      events.EventSandboxStateChanged,
			OwnerID:   target.OwnerID,
			SandboxID: target.ID,
			Payload:   payload,
		})
	}
	return target, nil
}

func (m *Manager) syncDiskFiles(sb *Sandbox) error {
	specRaw, err := json.MarshalIndent(sb, "", "  ")
	if err != nil {
		return err
	}
	specRaw = append(specRaw, '\n')
	if err := writeFileBeneath(m.cfg.SandboxesDir(), sb.ID, "spec.json", specRaw, 0o600); err != nil {
		return err
	}
	statePayload := struct {
		ID        string     `json:"id"`
		State     State      `json:"state"`
		IPAddr    string     `json:"ip_addr,omitempty"`
		UpdatedAt time.Time  `json:"updated_at"`
		DeletedAt *time.Time `json:"deleted_at,omitempty"`
	}{
		ID:        sb.ID,
		State:     sb.State,
		IPAddr:    sb.IPAddr,
		UpdatedAt: sb.UpdatedAt,
		DeletedAt: sb.DeletedAt,
	}
	stateRaw, err := json.MarshalIndent(statePayload, "", "  ")
	if err != nil {
		return err
	}
	stateRaw = append(stateRaw, '\n')
	return writeFileBeneath(m.cfg.SandboxesDir(), sb.ID, "state.json", stateRaw, 0o600)
}

// TouchActivity updates last_activity_at for an active sandbox (called by exec and PTY sessions).
func (m *Manager) TouchActivity(ctx context.Context, id string, at time.Time) error {
	if err := ValidateID(id); err != nil {
		return err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	res, err := m.db.DB().ExecContext(ctx,
		`UPDATE sandboxes SET last_activity_at = ? WHERE id = ? AND deleted_at IS NULL`,
		at.UTC().UnixNano(), id,
	)
	if err != nil {
		return err
	}
	if n, rErr := res.RowsAffected(); rErr == nil && n == 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return nil
}

const selectSandboxBase = `
	SELECT id, owner_id, name, username, uid, image, toolchains_json,
	       limits_json, idle_policy_json, checkpoint_policy_json, env_json, hooks_json,
	       state, userns_slot, userns_uid_base, proj_id_sys, proj_id_home,
	       ip_addr, keep_alive, last_checkpoint_id, rebase_status, last_activity_at, created_at, updated_at, deleted_at
	FROM sandboxes`

type scannable interface {
	Scan(dest ...any) error
}

func scanSandboxRow(row scannable) (*Sandbox, error) {
	var (
		sb                                      Sandbox
		uid                                     int64
		tcJSON, limJSON, idleJSON, cpPolicyJSON string
		envJSON, hooksJSON, stateStr            string
		slot                                    sql.NullInt64
		uidBase, projSys, projHome              int64
		keepAlive                               int
		lastActNS                               sql.NullInt64
		createdNS, updatedNS                    int64
		deletedNS                               sql.NullInt64
	)
	if err := row.Scan(
		&sb.ID, &sb.OwnerID, &sb.Name, &sb.Username, &uid, &sb.Image,
		&tcJSON, &limJSON, &idleJSON, &cpPolicyJSON, &envJSON, &hooksJSON,
		&stateStr, &slot, &uidBase, &projSys, &projHome,
		&sb.IPAddr, &keepAlive, &sb.LastCheckpointID, &sb.RebaseStatus, &lastActNS, &createdNS, &updatedNS, &deletedNS,
	); err != nil {
		return nil, err
	}
	sb.UID = uint32(max(uid, 0)) // #nosec G115 -- validated UID
	if err := json.Unmarshal([]byte(tcJSON), &sb.Toolchains); err != nil {
		return nil, fmt.Errorf("decode sandbox toolchains: %w", err)
	}
	if err := json.Unmarshal([]byte(limJSON), &sb.Limits); err != nil {
		return nil, fmt.Errorf("decode sandbox limits: %w", err)
	}
	if err := json.Unmarshal([]byte(idleJSON), &sb.IdlePolicy); err != nil {
		return nil, fmt.Errorf("decode sandbox idle policy: %w", err)
	}
	if strings.TrimSpace(cpPolicyJSON) == "" || strings.TrimSpace(cpPolicyJSON) == "{}" {
		sb.CheckpointPolicy = DefaultCheckpointPolicy()
	} else if err := json.Unmarshal([]byte(cpPolicyJSON), &sb.CheckpointPolicy); err != nil {
		return nil, fmt.Errorf("decode sandbox checkpoint policy: %w", err)
	}
	if err := json.Unmarshal([]byte(envJSON), &sb.Env); err != nil {
		return nil, fmt.Errorf("decode sandbox env: %w", err)
	}
	if err := json.Unmarshal([]byte(hooksJSON), &sb.Hooks); err != nil {
		return nil, fmt.Errorf("decode sandbox hooks: %w", err)
	}
	sb.State = State(stateStr)
	if slot.Valid {
		s := slot.Int64
		sb.UsernsSlot = &s
	}
	sb.UsernsUIDBase = uint32(max(uidBase, 0)) // #nosec G115 -- validated pool range
	sb.ProjIDSys = uint32(max(projSys, 0))     // #nosec G115 -- validated quota id
	sb.ProjIDHome = uint32(max(projHome, 0))   // #nosec G115 -- validated quota id
	sb.KeepAlive = keepAlive != 0
	if lastActNS.Valid {
		la := time.Unix(0, lastActNS.Int64).UTC()
		sb.LastActivityAt = &la
	}
	sb.CreatedAt = time.Unix(0, createdNS).UTC()
	sb.UpdatedAt = time.Unix(0, updatedNS).UTC()
	if deletedNS.Valid {
		dt := time.Unix(0, deletedNS.Int64).UTC()
		sb.DeletedAt = &dt
	}
	return &sb, nil
}

// SetRebaseStatus records the post-rebase readiness flag (”, 'ready', or 'rebase_failed') on sandboxID.
func (m *Manager) SetRebaseStatus(ctx context.Context, id, status string) error {
	nowNS := time.Now().UTC().UnixNano()
	res, err := m.db.DB().ExecContext(
		ctx,
		`UPDATE sandboxes SET rebase_status = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL`,
		status, nowNS, id,
	)
	if err != nil {
		return fmt.Errorf("update sandbox rebase status: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("%w: sandbox %s", ErrNotFound, id)
	}
	return nil
}

func newSandboxID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "sbx_" + hex.EncodeToString(b[:]), nil
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func cloneStringMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// CloneAllocations captures host resources reserved for a cold cloned sandbox prior to SQLite commit.
type CloneAllocations struct {
	SandboxID  string
	SlotPtr    *int64
	UIDBase    uint32
	IPAddr     string
	ProjIDSys  uint32
	ProjIDHome uint32
	NeedUserns bool
	NeedQuota  bool
}

// ValidateHooksWithPolicy validates hook URLs/secret_ref and invokes the daemon's configured HookValidator if set.
func (m *Manager) ValidateHooksWithPolicy(h Hooks) error {
	if err := ValidateHooks(h); err != nil {
		return err
	}
	if m.hookValidator != nil {
		return m.hookValidator(h)
	}
	return nil
}

// ValidateLimitsForCreate merges optional limit overrides against host defaults and enforces host maxima.
func (m *Manager) ValidateLimitsForCreate(override *Limits) (Limits, error) {
	limits := DefaultLimits(m.cfg.Limits.Max)
	if override != nil {
		return ValidateLimits(*override, m.cfg.Limits.Max)
	}
	return limits, nil
}

// CountActiveSandboxes returns the number of non-deleted sandboxes on this host.
func (m *Manager) CountActiveSandboxes(ctx context.Context) (int, error) {
	var cnt int
	if err := m.db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sandboxes WHERE deleted_at IS NULL`).Scan(&cnt); err != nil {
		return 0, err
	}
	return cnt, nil
}

// AllocateCloneTargetID generates a new unique sandbox ID for an upcoming clone.
func (m *Manager) AllocateCloneTargetID() (string, error) {
	return newSandboxID()
}

// AllocateCloneHostResources allocates userns, IPAM, and dual quota IDs for sbID without creating a DB row.
func (m *Manager) AllocateCloneHostResources(ctx context.Context, sbID string) (*CloneAllocations, error) {
	if err := ValidateID(sbID); err != nil {
		return nil, err
	}
	alloc := &CloneAllocations{SandboxID: sbID}
	if m.userns != nil {
		slot, base, err := m.userns.Allocate(ctx, sbID)
		if err != nil {
			return nil, fmt.Errorf("allocate clone userns range: %w", err)
		}
		alloc.SlotPtr = &slot
		alloc.UIDBase = base
		alloc.NeedUserns = true
	}
	if m.ipam != nil {
		ip, err := m.ipam.AllocateIP(ctx, sbID)
		if err != nil {
			m.ReleaseCloneHostResources(context.WithoutCancel(ctx), alloc)
			return nil, fmt.Errorf("allocate clone IP: %w", err)
		}
		alloc.IPAddr = ip
	}
	if m.quota != nil {
		sysID, homeID, err := m.quota.Allocate(ctx, sbID)
		if err != nil {
			m.ReleaseCloneHostResources(context.WithoutCancel(ctx), alloc)
			return nil, fmt.Errorf("allocate clone quota project ids: %w", err)
		}
		alloc.ProjIDSys = sysID
		alloc.ProjIDHome = homeID
		alloc.NeedQuota = true
	}
	return alloc, nil
}

// ReleaseCloneHostResources cleanly releases userns, IPAM, and quota allocations for sbID.
func (m *Manager) ReleaseCloneHostResources(ctx context.Context, alloc *CloneAllocations) {
	if alloc == nil {
		return
	}
	if alloc.SandboxID == "" {
		return
	}
	if alloc.NeedQuota && m.quota != nil {
		_ = m.quota.Release(ctx, alloc.SandboxID)
	}
	if alloc.IPAddr != "" && m.ipam != nil {
		_ = m.ipam.ReleaseIP(ctx, alloc.SandboxID)
	}
	if alloc.NeedUserns && m.userns != nil {
		_ = m.userns.Release(ctx, alloc.SandboxID)
	}
}

// ReleaseCloneTargetByID releases any userns, IPAM, quota, and directories owned by a rolled-back clone sandbox ID.
func (m *Manager) ReleaseCloneTargetByID(ctx context.Context, sbID string) {
	if sbID == "" {
		return
	}
	if m.quota != nil {
		_ = m.quota.Release(ctx, sbID)
	}
	if m.ipam != nil {
		_ = m.ipam.ReleaseIP(ctx, sbID)
	}
	if m.userns != nil {
		_ = m.userns.Release(ctx, sbID)
	}
	_ = removeSandboxDir(m.cfg.SandboxesDir(), sbID)
}

// InsertColdCloneTx persists a cloned cold sandbox row inside an existing SQLite transaction.
func (m *Manager) InsertColdCloneTx(ctx context.Context, tx *sql.Tx, sb *Sandbox, alloc *CloneAllocations) error {
	if sb == nil || alloc == nil {
		return errors.New("sandbox and allocations are required")
	}
	now := time.Now().UTC()
	nowNS := now.UnixNano()
	sb.CreatedAt = now
	sb.UpdatedAt = now
	sb.State = StateCold

	var dup int
	if err := tx.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM sandboxes WHERE owner_id = ? AND name = ? AND deleted_at IS NULL`,
		sb.OwnerID, sb.Name,
	).Scan(&dup); err != nil {
		return err
	}
	if dup > 0 {
		return fmt.Errorf("%w: owner %q already has active sandbox %q", ErrAlreadyExists, sb.OwnerID, sb.Name)
	}

	projSys := alloc.ProjIDSys
	projHome := alloc.ProjIDHome
	if !alloc.NeedQuota {
		var maxProj int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(MAX(proj_id_sys, proj_id_home)), 0) FROM sandboxes`).Scan(&maxProj); err != nil {
			return err
		}
		baseProj := max(int64(m.cfg.Quota.ProjIDBase), 10000)
		nextProj := max(maxProj+1, baseProj)
		projSys = uint32(nextProj)      // #nosec G115 -- monotonic quota proj id
		projHome = uint32(nextProj + 1) // #nosec G115 -- monotonic quota proj id
	}
	slotPtr := alloc.SlotPtr
	uidBase := alloc.UIDBase
	if !alloc.NeedUserns {
		var maxSlot sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT MAX(userns_slot) FROM sandboxes WHERE userns_slot IS NOT NULL`).Scan(&maxSlot); err != nil {
			return err
		}
		var slotVal int64
		if maxSlot.Valid {
			slotVal = maxSlot.Int64 + 1
		}
		slotPtr = &slotVal
		poolBase := m.cfg.Userns.Pool.Base
		poolSize := m.cfg.Userns.Pool.Size
		if poolBase == 0 {
			poolBase = 200000
		}
		if poolSize == 0 {
			poolSize = 65536
		}
		uidBase = poolBase + uint32(slotVal)*poolSize // #nosec G115 -- bounded slot
	}
	sb.UsernsSlot = slotPtr
	sb.UsernsUIDBase = uidBase
	sb.ProjIDSys = projSys
	sb.ProjIDHome = projHome
	sb.IPAddr = alloc.IPAddr

	tcJSON, _ := json.Marshal(nonNilSlice(sb.Toolchains))
	limitsJSON, _ := json.Marshal(sb.Limits)
	idleJSON, _ := json.Marshal(sb.IdlePolicy)
	cpPolicyJSON, _ := json.Marshal(sb.CheckpointPolicy)
	envJSON, _ := json.Marshal(nonNilMap(sb.Env))
	hooksJSON, _ := json.Marshal(sb.Hooks)
	ka := 0
	if sb.KeepAlive {
		ka = 1
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO sandboxes (
			id, owner_id, name, username, uid, image, toolchains_json,
			limits_json, idle_policy_json, checkpoint_policy_json, env_json, hooks_json,
			state, userns_slot, userns_uid_base, proj_id_sys, proj_id_home,
			ip_addr, keep_alive, last_checkpoint_id, created_at, updated_at, deleted_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
		sb.ID, sb.OwnerID, sb.Name, sb.Username, sb.UID, sb.Image, string(tcJSON),
		string(limitsJSON), string(idleJSON), string(cpPolicyJSON), string(envJSON), string(hooksJSON),
		string(StateCold), *slotPtr, uidBase, projSys, projHome,
		sb.IPAddr, ka, sb.LastCheckpointID, nowNS, nowNS,
	); err != nil {
		return fmt.Errorf("insert cloned sandbox: %w", err)
	}
	return nil
}

// FinalizeColdCloneLayout creates minimal cold directories (etc/logs/rootfs/bundle) and spec/state files for a committed clone.
func (m *Manager) FinalizeColdCloneLayout(sb *Sandbox) error {
	if err := ensureColdLayout(m.cfg.SandboxesDir(), sb.ID); err != nil {
		return fmt.Errorf("create cold clone layout: %w", err)
	}
	return m.syncDiskFiles(sb)
}

// FSWriterLocks returns the per-sandbox host filesystem writer lock domain managed by m.
func (m *Manager) FSWriterLocks() *FSWriterLocks {
	if m == nil {
		return nil
	}
	return m.fsLocks
}

// RLockFSWriter acquires shared host filesystem writer access for sandbox id.
func (m *Manager) RLockFSWriter(id string) func() {
	if m == nil || m.fsLocks == nil {
		return func() {}
	}
	return m.fsLocks.RLockFSWriter(id)
}

// LockFSWriter acquires exclusive host filesystem writer access for sandbox id.
func (m *Manager) LockFSWriter(id string) func() {
	if m == nil || m.fsLocks == nil {
		return func() {}
	}
	return m.fsLocks.LockFSWriter(id)
}

// MarkFSWrite records a host-side write epoch bump on sandbox id.
func (m *Manager) MarkFSWrite(id string) uint64 {
	if m == nil || m.fsLocks == nil {
		return 0
	}
	return m.fsLocks.MarkFSWrite(id)
}

// FSWriteGen returns the current host-side write generation for sandbox id.
func (m *Manager) FSWriteGen(id string) uint64 {
	if m == nil || m.fsLocks == nil {
		return 0
	}
	return m.fsLocks.FSWriteGen(id)
}

// HasActiveRestore reports whether a non-terminal restore_runs row exists for sandbox id.
func (m *Manager) HasActiveRestore(ctx context.Context, id string) (bool, error) {
	if m == nil || m.db == nil {
		return false, nil
	}
	var one int
	err := m.db.DB().QueryRowContext(
		ctx,
		`SELECT 1 FROM restore_runs WHERE sandbox_id = ? AND phase NOT IN ('completed', 'failed') LIMIT 1`,
		id,
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}
