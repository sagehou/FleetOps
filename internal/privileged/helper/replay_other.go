//go:build !linux

package helper

import (
	"time"

	"github.com/sagehou/FleetOps/internal/privileged/protocol"
)

// The privileged socket and its durable replay boundary require Linux.
func (*Journal) reserveInvocation(string, time.Time, time.Time) error {
	return protocol.ErrAuditUnavailable
}

// reserveConfirmation fails closed on platforms without the durable Linux replay boundary.
func (*Journal) reserveConfirmation(string, string, time.Time, time.Time) error {
	return protocol.ErrAuditUnavailable
}
