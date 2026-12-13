package domain

import "time"

// Timestamp is a UTC instant.
//
// The type is a straight alias of time.Time so that values pass through the header with no
// conversion, and so that the "always UTC" rule is enforced in exactly one place: NewTimestamp.
// Formatting for display is a client concern and never happens here.
type Timestamp = time.Time

// Seconds is a duration in whole seconds, used wherever the contract documents an interval
// in seconds (sampling tiers, approval windows, export lifetime).
type Seconds int

// Duration converts to a standard duration for comparisons and timers.
func (s Seconds) Duration() time.Duration {
	return time.Duration(s) * time.Second
}

// NewTimestamp normalizes an instant to UTC and refuses the zero value, which almost always
// means a missing field rather than a deliberate instant.
func NewTimestamp(t time.Time) (Timestamp, error) {
	if t.IsZero() {
		return Timestamp{}, errZeroTimestamp
	}
	return t.UTC(), nil
}

// Clock is the injectable time source. Tests use a fixed clock; production uses the system
// clock. Nothing in the domain calls time.Now directly, so every rule stays deterministic.
type Clock interface {
	Now() Timestamp
}

// SystemClock reads the host clock in UTC.
type SystemClock struct{}

// Now implements Clock.
func (SystemClock) Now() Timestamp { return time.Now().UTC() }

// NodeID is the stable Node identity.
type NodeID = string

// NodeGroupID is the stable Node Group identity.
type NodeGroupID = string

// AgentIdentityID is the stable Agent identity.
type AgentIdentityID = string

// CredentialID is the stable MCP Agent credential identity.
type CredentialID = string

// EnrollmentID is a one-time enrollment record.
type EnrollmentID = string

// UserID is a human user identity.
type UserID = string

// ResourceID is a stable Resource Graph identity.
type ResourceID = string

// TaskID is a durable task identity.
type TaskID = string

// PlanID is an immutable plan identity.
type PlanID = string

// ApprovalID is an approval record identity.
type ApprovalID = string

// EventID is an event identity.
type EventID = string

// AuditEventID is an append-only audit event identity.
type AuditEventID = string

// ExportID is an immutable evidence export identity.
type ExportID = string

// RequestID correlates one request across logs, problems and audit records.
type RequestID = string

// BatchID is a client-generated batch identity used for at-least-once deduplication.
type BatchID = string
