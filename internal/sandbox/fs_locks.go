package sandbox

import (
	"context"
	"sync"
	"sync/atomic"
)

// FSWriterLocker coordinates host-side filesystem writers (shared RLockFSWriter for Home API
// writes and temp-file cleanup) against exclusive transitions that snapshot, swap, trash, or
// purge local upper/work/home trees (evict, restore, hydrate, delete).
type FSWriterLocker interface {
	RLockFSWriter(sandboxID string) func()
	LockFSWriter(sandboxID string) func()
}

// FSWriteTracker tracks per-sandbox host-side write epochs so checkpoint/evict flows can detect
// concurrent Home mutations accurately even within the same filesystem timestamp tick.
type FSWriteTracker interface {
	MarkFSWrite(sandboxID string) uint64
	FSWriteGen(sandboxID string) uint64
}

// RestoreActivityChecker reports whether an in-progress restore run currently targets sandboxID.
type RestoreActivityChecker interface {
	HasActiveRestore(ctx context.Context, sandboxID string) (bool, error)
}

type fsLockEntry struct {
	mu       sync.RWMutex
	writeGen atomic.Uint64
}

// FSWriterLocks implements per-sandbox shared/exclusive host filesystem locking and write-epoch tracking.
type FSWriterLocks struct {
	mu      sync.Mutex
	entries map[string]*fsLockEntry
}

// NewFSWriterLocks constructs an empty per-sandbox host filesystem lock registry.
func NewFSWriterLocks() *FSWriterLocks {
	return &FSWriterLocks{
		entries: make(map[string]*fsLockEntry),
	}
}

func (l *FSWriterLocks) entry(sandboxID string) *fsLockEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	ent, ok := l.entries[sandboxID]
	if !ok {
		ent = &fsLockEntry{}
		l.entries[sandboxID] = ent
	}
	return ent
}

// RLockFSWriter acquires shared writer access for host-side filesystem mutations on sandboxID.
func (l *FSWriterLocks) RLockFSWriter(sandboxID string) func() {
	if l == nil {
		return func() {}
	}
	ent := l.entry(sandboxID)
	ent.mu.RLock()
	return ent.mu.RUnlock
}

// LockFSWriter acquires exclusive writer access for evict, restore, hydrate, or purge on sandboxID.
func (l *FSWriterLocks) LockFSWriter(sandboxID string) func() {
	if l == nil {
		return func() {}
	}
	ent := l.entry(sandboxID)
	ent.mu.Lock()
	return ent.mu.Unlock
}

// MarkFSWrite increments and returns the monotonic write generation for sandboxID.
func (l *FSWriterLocks) MarkFSWrite(sandboxID string) uint64 {
	if l == nil {
		return 0
	}
	return l.entry(sandboxID).writeGen.Add(1)
}

// FSWriteGen returns the current monotonic write generation for sandboxID.
func (l *FSWriterLocks) FSWriteGen(sandboxID string) uint64 {
	if l == nil {
		return 0
	}
	return l.entry(sandboxID).writeGen.Load()
}
