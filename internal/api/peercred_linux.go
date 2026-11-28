//go:build linux

package api

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func readUnixPeerCred(conn *net.UnixConn) (*PeerIdentity, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("access unix socket raw conn: %w", err)
	}
	var ucred *unix.Ucred
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		ucred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, fmt.Errorf("control unix socket: %w", err)
	}
	if sockErr != nil {
		return nil, fmt.Errorf("SO_PEERCRED failed: %w", sockErr)
	}
	return &PeerIdentity{
		Transport: "unix",
		Subject:   fmt.Sprintf("uid=%d,gid=%d,pid=%d", ucred.Uid, ucred.Gid, ucred.Pid),
		UID:       ucred.Uid,
		GID:       ucred.Gid,
		PID:       ucred.Pid,
		HasUnixID: true,
	}, nil
}
