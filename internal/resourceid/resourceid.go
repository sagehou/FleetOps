// Package resourceid derives the stable Resource identities the Agent observes.
//
// The identities are name-based UUIDs over the tuple that identifies an observed object, so
// a rename is a metadata change while a rebuild is a new resource. The derivation lives in a
// shared package because three components must agree byte-for-byte on it: the Agent collector
// that reports a resource, the Control Plane that plans an operation against it, and the Agent
// executor that resolves the planned resource back to a live container or unit.
//
// This package deliberately holds no state and no I/O. The algorithm is a pure function of its
// input, which is what makes "the same observation always yields the same Resource ID" testable
// without a host.
package resourceid

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
)

// Domain separator and kind names. They are part of the wire identity: changing either breaks
// every previously stored Resource ID, so they are constants rather than function arguments.
const (
	prefix        = "fleetops-discovery\x00"
	kindContainer = "container"
	kindProject   = "compose_project"
	kindService   = "compose_service"
)

// Container returns the stable Resource ID of one container on one node.
func Container(nodeID domain.NodeID, containerID string) domain.ResourceID {
	return derived(kindContainer, nodeID, strings.TrimSpace(containerID))
}

// Project returns the stable Resource ID of one Compose project on one node.
func Project(nodeID domain.NodeID, project string) domain.ResourceID {
	return derived(kindProject, nodeID, strings.TrimSpace(project))
}

// Service returns the stable Resource ID of one Compose service on one node.
func Service(nodeID domain.NodeID, project, service string) domain.ResourceID {
	return derived(kindService, nodeID, strings.TrimSpace(project), strings.TrimSpace(service))
}

// Unit returns the stable Resource ID of one systemd unit on one node.
//
// The unit collector in #18 already published this value, and its derivation differs from the
// discovery tuple: it hashes one delimited name rather than a kind-prefixed tuple. The spelling
// is preserved here byte-for-byte so a stored unit resource keeps its identity; the shared
// function is what stops the Control Plane and the Agent from disagreeing about which resource
// a plan addresses.
func Unit(nodeID domain.NodeID, unitName string) domain.ResourceID {
	return unitDerived("fleetops:systemd-unit:" + nodeID + ":" + strings.TrimSpace(unitName))
}

// unitDerived reproduces the systemd collector's name-based UUID presentation.
func unitDerived(name string) domain.ResourceID {
	sum := sha256.Sum256([]byte(name))
	var raw [16]byte
	copy(raw[:], sum[:16])
	raw[6] = (raw[6] & 0x0f) | 0x50
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x",
		raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}

// derived builds a name-based UUID in the version-5 presentation shape.
//
// A SHA-256 digest is truncated to 16 bytes and stamped with the version and variant bits. The
// separator is a NUL byte, which cannot appear in any of the identity parts, so two different
// tuples cannot collide by concatenation.
func derived(kind string, parts ...string) domain.ResourceID {
	digest := sha256.New()
	digest.Write([]byte(prefix))
	digest.Write([]byte(kind))
	for _, part := range parts {
		digest.Write([]byte{0})
		digest.Write([]byte(part))
	}
	sum := digest.Sum(nil)

	var raw [16]byte
	copy(raw[:], sum[:16])
	raw[6] = (raw[6] & 0x0f) | 0x50
	raw[8] = (raw[8] & 0x3f) | 0x80

	hexed := make([]byte, 32)
	hex.Encode(hexed, raw[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hexed[0:8], hexed[8:12], hexed[12:16], hexed[16:20], hexed[20:32])
}
