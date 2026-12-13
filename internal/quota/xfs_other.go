//go:build !linux

package quota

import "fmt"

type otherBackend struct{}

func newKernelBackend() Backend {
	return &otherBackend{}
}

func (b *otherBackend) SetProjectIDRecursive(string, string, uint32) error {
	return fmt.Errorf("%w: Linux required for project quotas", ErrUnsupported)
}

func (b *otherBackend) GetProjectQuota(string, uint32) (ProjectQuotaState, error) {
	return ProjectQuotaState{}, fmt.Errorf("%w: Linux required for project quotas", ErrUnsupported)
}

func (b *otherBackend) SetProjectQuota(string, uint32, uint64, uint64, uint64, uint64) error {
	return fmt.Errorf("%w: Linux required for project quotas", ErrUnsupported)
}

func (b *otherBackend) ClearProjectQuota(string, uint32) error {
	return fmt.Errorf("%w: Linux required for project quotas", ErrUnsupported)
}

// MeasureTreeSoftDU is unsupported outside Linux.
func MeasureTreeSoftDU(string, string) (uint64, uint64, error) {
	return 0, 0, fmt.Errorf("%w: Linux required", ErrUnsupported)
}
