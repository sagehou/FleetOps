// Package redaction implements the two-stage redaction, attachment validation, malware scanning
// and quarantine pipeline (Issue #45).
//
// It is shared by the Agent and the Control Plane because both stages are mandatory: the Agent
// scrubs while evidence is collected, and the Control Plane scrubs again immediately before
// packaging. Sharing one rule catalogue is what makes "the same rule set version ran twice" a fact
// rather than a coincidence, and the catalogue is versioned so a stored pass can be interpreted
// exactly as it was produced.
//
// # What this package never does
//
// It never stores, logs or returns a removed value. A result carries the rewritten text, the
// category counts and the contract rule identifiers; the record of a pass carries the same counts
// and identifiers and nothing else. It also never decides authorization: the Control Plane service
// in internal/controlplane/evidence does that, and it re-derives every attachment decision rather
// than trusting a caller's.
//
// # Where the pieces live
//
//	rules.go       the versioned rule catalogue and one-pass scrubbing
//	patterns.go    the compiled patterns behind the catalogue
//	collector.go   the Agent-side collection-stage entry point
//	pipeline.go    the two mandatory passes and the run record they produce
//	attachments.go the type allowlist, magic-byte detection, bounds and safe file opening
//	archive.go     the bounded recursive archive walk and its limits
//	scanner.go     the scanner contract and the explicit non-scanning states
//	clamav.go      the optional ClamAV adapter (disabled unless configured)
package redaction
