//go:build !linux

package imagebuild

import (
	"errors"
	"os/exec"
)

func syncFS() {}

func defaultIsRoot() bool {
	return false
}

func configureCmdGroup(cmd *exec.Cmd) {
	_ = cmd
}

func defaultMountBind(src, dst string) error {
	_, _ = src, dst
	return errors.New("bind mounts are only supported on Linux")
}

func defaultUnmount(target string) error {
	_ = target
	return nil
}

func isMounted(target string) (bool, error) {
	_ = target
	return false, nil
}

func listMountsUnder(root string) ([]string, error) {
	_ = root
	return nil, nil
}

func hasSecurityCapability(path string) (bool, error) {
	_ = path
	return false, nil
}
