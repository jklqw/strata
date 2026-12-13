//go:build !linux

package testharness

import "errors"

// SweepStaleTestDirs is unsupported on non-Linux hosts.
func SweepStaleTestDirs(string, string, uint32, uint32) error {
	return errors.New("testharness cleanup requires Linux")
}

// CleanupWorkRoot is unsupported on non-Linux hosts.
func CleanupWorkRoot(string, string, uint32, uint32) error {
	return errors.New("testharness cleanup requires Linux")
}

// ClearXFSProjectIDRange is a no-op on non-Linux hosts.
func ClearXFSProjectIDRange(string, uint32, uint32) {}
