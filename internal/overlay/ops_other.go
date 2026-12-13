//go:build !linux

package overlay

import (
	"context"
	"errors"
)

var errLinuxOnly = errors.New("overlay mounts require Linux")

type stubMountOps struct{}

func defaultMountOps() MountOps {
	return &stubMountOps{}
}

func (s *stubMountOps) EnsureLayout(string) (LayoutPaths, error) { return LayoutPaths{}, errLinuxOnly }
func (s *stubMountOps) EnsureDirBeneath(string, string, uint32) (string, error) {
	return "", errLinuxOnly
}
func (s *stubMountOps) RemoveDirBeneath(string, string) error { return errLinuxOnly }
func (s *stubMountOps) MountIDMapBind(context.Context, string, string, uint32) error {
	return errLinuxOnly
}
func (s *stubMountOps) MountOverlay(string, string) error        { return errLinuxOnly }
func (s *stubMountOps) Unmount(string, bool) error               { return errLinuxOnly }
func (s *stubMountOps) ReadMountInfo() ([]MountInfoEntry, error) { return nil, errLinuxOnly }
