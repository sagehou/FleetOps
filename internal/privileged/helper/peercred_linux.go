//go:build linux

package helper

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// peerCredentials reports SO_PEERCRED, the kernel-attested identity of the process that
// connected to the helper socket.
//
// The credential is read from the socket option rather than from anything the caller sends,
// so a process cannot claim to be the Agent account. It complements, and never replaces, the
// ML-DSA signature: the credential says which account called, the signature says which Agent
// identity authorized the exact operation.
type peerCredentials struct{}

// Peer implements PeerCredentials.
func (peerCredentials) Peer(conn *net.UnixConn) (Peer, error) {
	if conn == nil {
		return Peer{}, errors.New("helper: no unix connection")
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return Peer{}, fmt.Errorf("helper: access the socket: %w", err)
	}
	var credential *unix.Ucred
	var credentialErr error
	if controlErr := raw.Control(func(fd uintptr) {
		credential, credentialErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); controlErr != nil {
		return Peer{}, fmt.Errorf("helper: read peer credentials: %w", controlErr)
	}
	if credentialErr != nil {
		return Peer{}, fmt.Errorf("helper: read peer credentials: %w", credentialErr)
	}
	return Peer{UID: credential.Uid, GID: credential.Gid, PID: credential.Pid}, nil
}
