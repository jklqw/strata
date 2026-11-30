//go:build !linux

package main

import (
	"errors"
	"os"
)

var errUnsupportedOS = errors.New("strata-init only supports Linux containers")

type fileMeta struct {
	exists bool
	mode   uint32
	uid    int
	gid    int
	data   []byte
}

type waitResult struct {
	pid        int
	exitCode   int
	terminated bool
	reaped     bool
}

func openRootDir(_ string) (int, error)                            { return -1, errUnsupportedOS }
func openDirRooted(_ int, _ string, _ uint32) (int, error)         { return -1, errUnsupportedOS }
func readFileMetaAt(_ int, _ string) (fileMeta, error)             { return fileMeta{}, errUnsupportedOS }
func writeFileAtomicAt(_ int, _ string, _ []byte, _ uint32, _, _ int) error {
	return errUnsupportedOS
}
func writeFileAtomicAtWithCheck(_ int, _ string, _ []byte, _ uint32, _, _ int, _ func(string) error) error {
	return errUnsupportedOS
}
func ensureTopLevelDirOwner(_, _ string, _, _ uint32) error { return errUnsupportedOS }
func unixSetHostname(_ string) error                         { return errUnsupportedOS }
func closeFD(_ int) error                                    { return nil }
func reapOneNonBlocking() (waitResult, error)                { return waitResult{}, os.ErrInvalid }
