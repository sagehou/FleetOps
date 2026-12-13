package domain

import "time"

// Audit integrity types owned by Issue #33.
//
// The chain hash, checkpoint encoding and signature verification live in internal/audit
// because they need canonical JSON and the crypto adapter seam. This file only carries the
// values persistence and the application service exchange, so the app layer keeps its
// standard-library-only import surface.

// AuditCheckpoint is one signed statement about the audit chain head.
//
// Payload is the canonical document that was signed; PayloadHash is the SHA-256 of those
// exact bytes. The remaining fields duplicate the values inside the payload so a reader can
// index and query a checkpoint without parsing it, and verification rejects any mismatch
// between the two representations.
type AuditCheckpoint struct {
	ID                     string
	Sequence               int64
	EventHash              string
	PreviousCheckpointHash string
	Payload                string
	PayloadHash            string
	Signature              string
	SignerKeyID            string
	SignerAlgorithm        string
	SignerPublicKey        string
	CreatedAt              Timestamp
	LegacyThroughSequence  int64
	Anchors                []AuditAnchorReceipt
}

// Anchor receipt states. A failed external anchor never invalidates local audit; it is
// reported so an operator can retry the external publication.
const (
	AuditAnchorStatusPending  = "pending"
	AuditAnchorStatusAnchored = "anchored"
	AuditAnchorStatusFailed   = "failed"
	AuditAnchorStatusDisabled = "disabled"
)

// AuditAnchorReceipt records one attempt to publish a checkpoint to an external anchor.
type AuditAnchorReceipt struct {
	CheckpointID string
	AnchorName   string
	Status       string
	Reference    string
	Detail       string
	Attempts     int
	AnchoredAt   *Timestamp
	UpdatedAt    Timestamp
}

// AuditVerificationStatus is the final classification of a verification run.
type AuditVerificationStatus string

// Verification outcomes. A caller must not treat anything except one of the verified values
// as evidence that the retained chain is intact.
const (
	AuditVerificationVerified               AuditVerificationStatus = "verified"
	AuditVerificationVerifiedLegacy         AuditVerificationStatus = "verified_with_legacy_prefix"
	AuditVerificationVerifiedAfterRetention AuditVerificationStatus = "verified_after_retention"
	AuditVerificationTruncated              AuditVerificationStatus = "truncated"
	AuditVerificationBroken                 AuditVerificationStatus = "broken"
)

// AuditChainBreak identifies the first record whose chain linkage cannot be verified.
type AuditChainBreak struct {
	Sequence int64  `json:"sequence"`
	EventID  string `json:"event_id,omitempty"`
	Reason   string `json:"reason"`
	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
}

// AuditVerificationReport is the read-only result an operator or adapter may display.
//
// CheckedEvents counts retained records that were recomputed. LegacyPrefixEvents reports
// records preserved from before the v2 chain was activated; they are retained but not
// re-hashed because they predate the canonical encoding. TruncatedPrefix is true when an
// explainable retention segment removed the beginning of the chain.
type AuditVerificationReport struct {
	Status             AuditVerificationStatus `json:"status"`
	CheckedEvents      int                     `json:"checked_events"`
	FirstSequence      int64                   `json:"first_sequence"`
	LastSequence       int64                   `json:"last_sequence"`
	HeadHash           string                  `json:"head_hash,omitempty"`
	LegacyPrefixEvents int64                   `json:"legacy_prefix_events"`
	TruncatedPrefix    bool                    `json:"truncated_prefix"`
	// Truncated reports that the verification event cap was reached before the head.
	Truncated              bool             `json:"truncated"`
	FirstBroken            *AuditChainBreak `json:"first_broken,omitempty"`
	CheckpointsChecked     int              `json:"checkpoints_checked"`
	LastCheckpointID       string           `json:"last_checkpoint_id,omitempty"`
	LastCheckpointSequence int64            `json:"last_checkpoint_sequence"`
	AnchorsChecked         int              `json:"anchors_checked"`
	AnchorsVerified        int              `json:"anchors_verified"`
	AnchorIssues           []string         `json:"anchor_issues,omitempty"`
	VerifiedAt             Timestamp        `json:"verified_at"`
}

// AuditRetentionCategory maps a stable action prefix to a category-specific retention.
//
// A category policy does not permit deleting an event out of the middle of the hash chain.
// Retention removes complete checkpointed segments, and a segment is eligible only when
// every record in it has expired under its own category. That keeps the retained chain
// contiguous and leaves a signed checkpoint as the explainable boundary.
type AuditRetentionCategory struct {
	Name           string
	ActionPrefixes []string
	Retain         time.Duration
}

// AuditRetentionPolicy is the category-specific retention configuration.
type AuditRetentionPolicy struct {
	Categories []AuditRetentionCategory
	// Default applies to actions that match no configured prefix. Zero keeps records
	// indefinitely, which is the safe default when an operator has not chosen a policy.
	Default time.Duration
}

// AuditRetentionSegment is one explainable removed prefix of the chain.
//
// It records the last deleted sequence and hash, plus the signed checkpoint that covered the
// segment. A verifier uses LastDeletedHash as the predecessor of the first retained record,
// so the remaining chain remains verifiable instead of appearing broken.
type AuditRetentionSegment struct {
	ID                   string
	FirstDeletedSequence int64
	LastDeletedSequence  int64
	CheckpointID         string
	LastDeletedHash      string
	Reason               string
	DeletedAt            Timestamp
}

// AuditRetentionResult describes one retention sweep.
type AuditRetentionResult struct {
	DeletedEvents          int64
	DeletedThroughSequence int64
	Segments               []AuditRetentionSegment
	EvaluatedCheckpoints   int
}
