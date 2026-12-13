package gc

import "sync"

// OwnerLocker coordinates per-owner shared/exclusive locking between checkpoint/restore/clone
// jobs (RLock) and garbage collection sweeps (exclusive Lock).
type OwnerLocker interface {
	RLockOwner(ownerID string) func()
	LockOwner(ownerID string) func()
}

// OwnerLocks implements OwnerLocker using per-owner sync.RWMutex instances.
type OwnerLocks struct {
	mu    sync.Mutex
	locks map[string]*sync.RWMutex
}

// NewOwnerLocks constructs a per-owner RWMutex registry.
func NewOwnerLocks() *OwnerLocks {
	return &OwnerLocks{
		locks: make(map[string]*sync.RWMutex),
	}
}

func (o *OwnerLocks) get(ownerID string) *sync.RWMutex {
	o.mu.Lock()
	defer o.mu.Unlock()
	rw, ok := o.locks[ownerID]
	if !ok {
		rw = &sync.RWMutex{}
		o.locks[ownerID] = rw
	}
	return rw
}

// RLockOwner acquires a shared owner lock for concurrent sandbox checkpoint/restore operations.
func (o *OwnerLocks) RLockOwner(ownerID string) func() {
	rw := o.get(ownerID)
	rw.RLock()
	return rw.RUnlock
}

// LockOwner acquires an exclusive owner lock for garbage collection.
func (o *OwnerLocks) LockOwner(ownerID string) func() {
	rw := o.get(ownerID)
	rw.Lock()
	return rw.Unlock
}
