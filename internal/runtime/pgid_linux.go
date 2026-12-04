//go:build linux

package runtime

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// killExecTree terminates execPID and all descendant processes inside the same container
// PID namespace as initPID (never signalling initPID itself or any host/other-sandbox PID).
func killExecTree(execPID, initPID int) {
	if execPID <= 0 || initPID <= 0 || execPID == initPID {
		return
	}
	initNS, err := os.Readlink("/proc/" + strconv.Itoa(initPID) + "/ns/pid")
	if err != nil || initNS == "" {
		return
	}
	sameContainerNS := func(pid int) bool {
		if pid <= 0 || pid == initPID {
			return false
		}
		ns, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/ns/pid")
		return err == nil && ns == initNS
	}
	if !sameContainerNS(execPID) {
		return
	}

	seen := map[int]bool{execPID: true}
	order := []int{execPID}
	queue := []int{execPID}

	for len(queue) > 0 && len(order) < 4096 {
		cur := queue[0]
		queue = queue[1:]
		for _, child := range directChildPIDs(cur) {
			if seen[child] || !sameContainerNS(child) {
				continue
			}
			seen[child] = true
			order = append(order, child)
			queue = append(queue, child)
		}
	}

	// Kill leaf descendants first, then parent exec process to avoid reparent races.
	for i := len(order) - 1; i >= 0; i-- {
		_ = syscall.Kill(order[i], syscall.SIGKILL)
	}
}

func directChildPIDs(pid int) []int {
	var children []int
	taskDir := filepath.Join("/proc", strconv.Itoa(pid), "task")
	tids, err := os.ReadDir(taskDir)
	if err == nil {
		for _, tid := range tids {
			// #nosec G304 -- procfs task directory entry under fixed /proc/<pid>/task
			raw, rErr := os.ReadFile(filepath.Join(taskDir, tid.Name(), "children"))
			if rErr != nil {
				continue
			}
			for _, f := range strings.Fields(string(raw)) {
				if cid, pErr := strconv.Atoi(f); pErr == nil && cid > 0 {
					children = append(children, cid)
				}
			}
		}
	}
	if len(children) > 0 {
		return children
	}
	// Fallback: scan /proc/<p>/stat for PPID match if task/*/children was empty/unavailable.
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	for _, ent := range procs {
		if !ent.IsDir() {
			continue
		}
		cid, pErr := strconv.Atoi(ent.Name())
		if pErr != nil || cid <= 0 {
			continue
		}
		// #nosec G304 -- fixed procfs stat file
		raw, rErr := os.ReadFile(filepath.Join("/proc", ent.Name(), "stat"))
		if rErr != nil {
			continue
		}
		rp := strings.LastIndexByte(string(raw), ')')
		if rp < 0 || rp+2 >= len(raw) {
			continue
		}
		fields := strings.Fields(string(raw[rp+2:]))
		if len(fields) >= 2 {
			if ppid, _ := strconv.Atoi(fields[1]); ppid == pid {
				children = append(children, cid)
			}
		}
	}
	return children
}

// signalProcessVerified sends sig to targetPID (or -targetPID when pgrp is true) only after verifying
// targetPID is alive inside the same PID namespace as initPID and never equals initPID.
func signalProcessVerified(targetPID, initPID int, pgrp bool, sig syscall.Signal) error {
	if targetPID <= 1 || initPID <= 1 || targetPID == initPID {
		return os.ErrInvalid
	}
	initNS, err := os.Readlink("/proc/" + strconv.Itoa(initPID) + "/ns/pid")
	if err != nil || initNS == "" {
		return err
	}
	targetNS, err := os.Readlink("/proc/" + strconv.Itoa(targetPID) + "/ns/pid")
	if err != nil || targetNS != initNS {
		return syscall.EPERM
	}
	dest := targetPID
	if pgrp {
		dest = -targetPID
	}
	return syscall.Kill(dest, sig)
}
