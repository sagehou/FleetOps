//go:build !linux

package helper

import (
	"errors"
	"net"
)

// peerCredentials is unavailable outside Linux: the helper targets the same Linux hosts the
// systemd unit and the Docker adapter target, and SO_PEERCRED is the mechanism that proves
// which local account connected.
type peerCredentials struct{}

// Peer implements PeerCredentials by failing closed.
func (peerCredentials) Peer(_ *net.UnixConn) (Peer, error) {
	return Peer{}, errors.New("helper: peer credentials are only available on Linux")
}
