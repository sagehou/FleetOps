package domain

import "errors"

// AgentKeyStatus is the lifecycle of one public key in an Agent identity's history.
//
// The private key never leaves the Agent. This value describes only the public key record
// the Control Plane uses to verify a signature; `superseded` is deliberately not terminal
// until the overlap window closes, because a rotation keeps the previous key verifiable for
// a short, explicit period.
type AgentKeyStatus string

// Declared Agent key history states. The SQLite migration has the same allowlist.
const (
	AgentKeyStatusActive     AgentKeyStatus = "active"
	AgentKeyStatusSuperseded AgentKeyStatus = "superseded"
	AgentKeyStatusRevoked    AgentKeyStatus = "revoked"
)

// AgentKeyStatusValues lists every declared key history state once.
var AgentKeyStatusValues = []AgentKeyStatus{
	AgentKeyStatusActive,
	AgentKeyStatusSuperseded,
	AgentKeyStatusRevoked,
}

// AgentKeyStatusIsKnown reports whether a stored value is declared.
func AgentKeyStatusIsKnown(status AgentKeyStatus) bool {
	for _, candidate := range AgentKeyStatusValues {
		if candidate == status {
			return true
		}
	}
	return false
}

// AgentIdentityKey is one immutable public key record in an Agent identity's history.
//
// PublicKey is the canonical encoding accepted at enrollment or rotation. It is not a secret
// and is never returned by the REST contract. Fingerprint is a non-secret SHA-256 identifier
// used to bind a signature to exactly one key.
type AgentIdentityKey struct {
	AgentID      AgentIdentityID
	Fingerprint  string
	Algorithm    AgentKeyAlgorithm
	PublicKey    string
	Status       AgentKeyStatus
	CreatedAt    Timestamp
	SupersededAt *Timestamp
	RevokedAt    *Timestamp
	// OverlapUntil is the exclusive end of the verifier window after a rotation. It is nil
	// for an active key and for a key that was revoked before a rotation completed.
	OverlapUntil *Timestamp
}

// WasCreatedAtOrBefore reports whether the key existed when an authorization was issued.
// A signature cannot have been produced by a key before that key was registered.
func (k AgentIdentityKey) WasCreatedAtOrBefore(at Timestamp) bool {
	return !k.CreatedAt.After(at)
}

// IsVerifiableAt reports whether a signature made with this key may be accepted at instant
// `at`.
//
// An active key is always eligible. A superseded key is eligible only inside its overlap
// window. A revoked key is never eligible, regardless of the window: revocation is
// immediate and is not a schedule.
func (k AgentIdentityKey) IsVerifiableAt(at Timestamp) bool {
	switch k.Status {
	case AgentKeyStatusActive:
		return true
	case AgentKeyStatusSuperseded:
		return k.OverlapUntil != nil && k.OverlapUntil.After(at)
	case AgentKeyStatusRevoked:
		return false
	default:
		return false
	}
}

// Validate rejects an incoherent persisted key record. It is used by the storage adapter
// after a read so a corrupted row fails closed instead of being interpreted as active.
func (k AgentIdentityKey) Validate() error {
	if k.AgentID == "" {
		return errors.New("agent key agent id is required")
	}
	if k.Fingerprint == "" {
		return errors.New("agent key fingerprint is required")
	}
	if k.PublicKey == "" {
		return errors.New("agent key public key is required")
	}
	if !AgentKeyStatusIsKnown(k.Status) {
		return errors.New("agent key has an undeclared status")
	}
	if k.CreatedAt.IsZero() {
		return errors.New("agent key created_at is required")
	}
	if k.Status == AgentKeyStatusActive && (k.SupersededAt != nil || k.RevokedAt != nil) {
		return errors.New("an active agent key cannot carry a superseded or revoked instant")
	}
	if k.Status == AgentKeyStatusSuperseded {
		if k.SupersededAt == nil || k.OverlapUntil == nil {
			return errors.New("a superseded agent key requires superseded_at and overlap_until")
		}
		if !k.OverlapUntil.After(*k.SupersededAt) {
			return errors.New("a superseded agent key overlap must end after superseded_at")
		}
	}
	if k.Status == AgentKeyStatusRevoked && k.RevokedAt == nil {
		return errors.New("a revoked agent key requires revoked_at")
	}
	return nil
}

// AgentKeyRotation is the durable idempotency record of one accepted key rotation.
//
// The record binds an Idempotency-Key to the exact new fingerprint. A retry with the same key
// returns the accepted result; the same key with a different new public key is a conflict, not a
// second rotation.
type AgentKeyRotation struct {
	AgentID               AgentIdentityID
	IdempotencyKey        string
	NewFingerprint        string
	SupersededFingerprint string
	OverlapUntil          Timestamp
	CreatedAt             Timestamp
}

// Validate rejects an incoherent rotation record read from storage.
func (r AgentKeyRotation) Validate() error {
	if r.AgentID == "" || r.IdempotencyKey == "" {
		return errors.New("agent key rotation requires an identity and idempotency key")
	}
	if r.NewFingerprint == "" || r.SupersededFingerprint == "" {
		return errors.New("agent key rotation requires old and new fingerprints")
	}
	if r.OverlapUntil.IsZero() || r.CreatedAt.IsZero() {
		return errors.New("agent key rotation requires overlap and creation instants")
	}
	return nil
}

// Audit actions for Agent identity and key lifecycle events.
//
// Every one of these is written through the audit interface together with the state change it
// describes. A detail field may carry fingerprints, never key material or bootstrap tokens.
const (
	AuditActionAgentEnrolled   = "agent.identity.enrolled"
	AuditActionAgentKeyRotated = "agent.identity.key_rotated"
	AuditActionAgentRevoked    = "agent.identity.revoked"

	// Task Engine actions (Issue #20). They are dotted, lowercase and machine values, matching
	// the audit action grammar the #33 chain validates. `task.transitioned` covers every
	// accepted state change with the from/to pair in the detail; a separate action per state
	// would make the action name a second copy of the state machine.
	AuditActionTaskCreated        = "task.created"
	AuditActionTaskTransitioned   = "task.transitioned"
	AuditActionTaskWriteConfirmed = "task.write_confirmed"

	// Plan and approval actions (Issue #25). The request action is separate from the decision
	// actions so an approver's queue can be reconstructed from the chain without reading plan
	// content, which deliberately lives outside the audit record.
	AuditActionPlanCreated          = "plan.created"
	AuditActionPlanExpired          = "plan.expired"
	AuditActionPlanInvalidated      = "plan.invalidated"
	AuditActionPlanExecutionRefused = "plan.execution_refused"
	AuditActionPlanSuperseded       = "plan.superseded"
	AuditActionApprovalRequested    = "approval.requested"
	AuditActionApprovalGranted      = "approval.granted"
	AuditActionApprovalRejected     = "approval.rejected"
	AuditActionApprovalExpired      = "approval.expired"
	AuditActionApprovalRevoked      = "approval.revoked"
	AuditActionApprovalFailed       = "approval.failed"

	// Issue #43: execution step-up, the one-time Owner override and Unknown reconciliation.
	//
	// `approval.step_up` records a fresh MFA presentation bound to an already granted approval:
	// it renews the execution window without rewriting the decision. The override actions are
	// separate because granting and consuming are different moments (grant is a plan-time
	// decision, consumption is the task binding it actually authorized).
	AuditActionApprovalStepUp      = "approval.step_up"
	AuditActionPlanOverrideGranted = "plan.override_granted"
	AuditActionPlanOverrideRefused = "plan.override_refused"
	AuditActionPlanOverrideUsed    = "plan.override_consumed"
	AuditActionTaskReconciled      = "task.reconciled"
	AuditActionTaskUnknownChecked  = "task.unknown_checked"
)
