//go:build !linux

package cgroup

import (
	"context"
	"io/fs"
)

type oomWatchHandle struct {
	stopFn func()
}

func (h *oomWatchHandle) stop() {
	if h != nil && h.stopFn != nil {
		h.stopFn()
	}
}

func readFileInSubdir(_, _, _, _ string) ([]byte, error) {
	return nil, ErrUnsupportedOS
}

func writeFileInSubdir(_, _, _, _ string, _ []byte, _ bool) error {
	return ErrUnsupportedOS
}

func pathExistsInSubdir(_, _, _ string) (bool, error) {
	return false, ErrUnsupportedOS
}

func removeScopeAndProcesses(_ context.Context, _, _, _ string) error {
	return ErrUnsupportedOS
}

func listScopesInSlice(_, _ string) ([]string, error) {
	return nil, ErrUnsupportedOS
}

func removeDirIfEmpty(_, _ string) error {
	return ErrUnsupportedOS
}

func enableSliceControllers(_, _ string) error {
	return ErrUnsupportedOS
}

func discoverBlockDevice(_ string) (string, error) {
	return "", ErrUnsupportedOS
}

func moveCurrentProcessToSubdir(_, _ string, _ int64) (string, error) {
	return "", ErrUnsupportedOS
}

func restoreProcessCgroup(_, _ string) error {
	return ErrUnsupportedOS
}

func startMemoryEventsWatcher(
	_ context.Context,
	_, _, _, _ string,
	_ func(MemoryEvents, error),
) (*oomWatchHandle, error) {
	return nil, ErrUnsupportedOS
}

func isNotExistErr(err error) bool {
	return err == fs.ErrNotExist
}

func openTargetDirFD(_, _, _ string, _ bool) (int, error) {
	return -1, ErrUnsupportedOS
}

func closeFDImpl(_ int) error {
	return nil
}
