//go:build !linux

package api

import (
	"errors"
	"net"
)

func readUnixPeerCred(_ *net.UnixConn) (*PeerIdentity, error) {
	return nil, errors.New("SO_PEERCRED unix socket authentication is only supported on Linux")
}
