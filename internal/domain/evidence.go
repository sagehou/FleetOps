package domain

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// This file holds the evidence export lifecycle and the application subscription lease.
//
// Both are ordinary domain entities, which is the point: an export is not a file on disk and a
// subscription lease is not an MCP protocol session. Keeping them here lets #44–#49 and #34/#36
// share one definition instead of each inventing a parallel lifecycle.

// ExportStatus is the export lifecycle state.
type ExportStatus = contract.ExportStatus

// ExportFormat is the delivery format of a package.
type ExportFormat = contract.ExportFormat

// Export is immutable identity plus a guarded lifecycle.
//
// The ZIP itself is not modelled: the entity carries metadata and the manifest so an export can
// still be listed and audited after its package was cleaned up. No passphrase is ever stored.
type Export struct {
	ID               ExportID
	Format           ExportFormat
	TaskID           *TaskID
	PlanID           *PlanID
	Scope            []ResourceScope
	CutoffAt         Timestamp
	Redaction        RedactionRecord
	CreatedAt        Timestamp
	CreatedBy        Principal
	CreatedByAgentID *AgentIdentityID
	ExpiresAt        Timestamp
	ReadyAt          *Timestamp
	DeletedAt        *Timestamp
	Integrity        *PackageIntegrity
	Hold             LegalHold
	Manifest         *EvidenceManifest
	DownloadCount    int
	LastDownloadedAt *Timestamp

	// Job lifecycle fields (Issue #47). They describe the durable export job that produces the
	// package; the delivery metadata above is meaningful once the job reaches ready.
	SnapshotID           *EvidenceSnapshotID
	RedactionRunID       *string
	AllowUnscanned       bool
	Attempt              int
	Progress             int
	FailureCode          string
	FailureDetail        string
	StorageKey           string
	StagingKey           string
	ReservedBytes        int64
	StartedAt            *Timestamp
	FinishedAt           *Timestamp
	CancelRequestedAt    *Timestamp
	CancelReason         string
	DownloadGraceUntil   *Timestamp
	ArtifactDeletedAt    *Timestamp
	IdempotencyKey       string
	RequestHash          string
	CreatorAuthorization ExportAuthorization
	LeaseOwner           string
	LeaseExpiresAt       *Timestamp

	status ExportStatus
}

// PackageIntegrity is the whole-package digest.
//
// Only a ZIP-wide SHA-256 is recorded: there are no per-file hashes and no checksum file inside
// the ZIP. The digest proves byte integrity; it does not prove signer identity.
type PackageIntegrity struct {
	SHA256                 string
	SizeBytes              int64
	SidecarSHA256Available bool
	RangeRequestsSupported bool
}

// LegalHold is the Legal Hold state of one export.
//
// A hold preserves the ZIP, export metadata and related audit only. It never extends source-log
// retention and never changes access permissions.
type LegalHold struct {
	Active       bool
	HeldAt       *Timestamp
	HeldBy       *Principal
	Reason       string
	NextReviewAt *Timestamp
	// LastReviewRemindedAt records when the current review cycle was reminded. It is written by
	// the maintenance sweep, not by an operator action.
	LastReviewRemindedAt *Timestamp
}

// DefaultLegalHoldReviewInterval is the documented review cadence. The interval is configurable,
// but a hold is never released by the reminder itself: only a recorded review decision ends it.
const DefaultLegalHoldReviewInterval = 90 * 24 * time.Hour

// LegalHoldReviewDecision is the recorded outcome of one 90-day review.
type LegalHoldReviewDecision string

// Declared review decisions.
const (
	// LegalHoldReviewContinue keeps the hold and schedules the next reminder.
	LegalHoldReviewContinue LegalHoldReviewDecision = "continue"
	// LegalHoldReviewRelease ends the hold after a recorded decision.
	LegalHoldReviewRelease LegalHoldReviewDecision = "release"
)

// IsKnownLegalHoldReviewDecision reports whether the value is declared.
func IsKnownLegalHoldReviewDecision(decision LegalHoldReviewDecision) bool {
	switch decision {
	case LegalHoldReviewContinue, LegalHoldReviewRelease:
		return true
	default:
		return false
	}
}

// sha256HexPattern constrains a manifest digest to the exact documented shape.
var sha256HexPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// NewExport starts an export in the contract's initial state.
//
// The cutoff instant is frozen at creation: evidence after it can never join this snapshot, so
// re-exporting the same scope produces a different Export ID rather than mutating this one.
func NewExport(id ExportID, format ExportFormat, scope []ResourceScope, cutoff Timestamp, createdBy Principal, now Timestamp) (*Export, error) {
	if id == "" {
		return nil, errors.New("export id is required")
	}
	if !isKnownExportFormat(format) {
		return nil, fmt.Errorf("undeclared export format %q", format)
	}
	if len(scope) == 0 {
		return nil, errors.New("export must have a non-empty scope")
	}
	if cutoff.IsZero() {
		return nil, errZeroTimestamp
	}
	return &Export{
		ID:        id,
		Format:    format,
		Scope:     append([]ResourceScope(nil), scope...),
		CutoffAt:  cutoff,
		CreatedAt: now,
		CreatedBy: createdBy,
		ExpiresAt: now.Add(24 * 3600 * 1e9),
		status:    contract.ExportLifecycleInitial,
	}, nil
}

func isKnownExportFormat(format ExportFormat) bool {
	for _, candidate := range contract.ExportFormatValues {
		if candidate == format {
			return true
		}
	}
	return false
}

// Status reports the export lifecycle state.
func (e *Export) Status() ExportStatus {
	if e == nil {
		return ""
	}
	return e.status
}

// IsTerminal reports whether the export reached an ordinary terminal state.
func (e *Export) IsTerminal() bool {
	return e != nil && contract.ExportLifecycleIsTerminal(e.status)
}

// CanApply reports whether the trigger is legal for the current state.
func (e *Export) CanApply(trigger string) bool {
	if e == nil {
		return false
	}
	return contract.ExportLifecycleCanTransition(e.status, trigger)
}

// ApplyTrigger advances the export through one documented transition.
//
// A guarded transition is refused here on purpose: releasing a Legal Hold is not a lifecycle
// step a caller may take directly, it is a policy action with its own authorization, MFA and
// reason requirements (handled by ReleaseLegalHold).
func (e *Export) ApplyTrigger(trigger string, now Timestamp) error {
	if e == nil {
		return errors.New("export is nil")
	}
	if !contract.ExportLifecycleIsKnown(e.status) {
		return fmt.Errorf("%w: export %s holds undeclared state %q", ErrStateTransition, e.ID, e.status)
	}
	if contract.ExportLifecycleIsTerminal(e.status) {
		return transitionError("ExportLifecycle", e.status, trigger)
	}
	next, err := contract.ExportLifecycleNext(e.status, trigger)
	if err != nil {
		return transitionError("ExportLifecycle", e.status, trigger)
	}
	e.status = next
	if next == contract.ExportStatusReady {
		ready := now
		e.ReadyAt = &ready
	}
	return nil
}

// ApplyLegalHold places a hold on a ready export with the documented 90-day review cadence.
func (e *Export) ApplyLegalHold(heldBy Principal, reason string, now Timestamp) error {
	return e.ApplyLegalHoldWithReview(heldBy, reason, now, DefaultLegalHoldReviewInterval)
}

// ApplyLegalHoldWithReview places a hold and schedules the first review.
//
// A hold may be placed while the package is ready, or while an expired package still has bytes
// left to preserve. The latter keeps the lifecycle state `expired`: placing a hold protects the
// remaining artifact and metadata, it does not resurrect the export. A hold that outlived its
// release on a package whose lifetime has not elapsed can be re-applied without a lifecycle move.
func (e *Export) ApplyLegalHoldWithReview(heldBy Principal, reason string,
	now Timestamp, reviewInterval time.Duration) error {
	if e == nil {
		return errors.New("export is nil")
	}
	if !heldBy.IsHuman() {
		return errors.New("legal hold requires a human principal")
	}
	if reason == "" {
		return errors.New("legal hold requires a reason")
	}
	if reviewInterval <= 0 {
		return errors.New("legal hold requires a positive review interval")
	}
	if e.Hold.Active {
		return errors.New("export is already under legal hold")
	}
	if e.DeletedAt != nil || e.ArtifactDeletedAt != nil {
		return errors.New("a deleted export cannot be placed under legal hold")
	}
	switch e.status {
	case contract.ExportStatusReady:
		if err := e.ApplyTrigger("legal_hold_applied", now); err != nil {
			return err
		}
	case contract.ExportStatusExpired, contract.ExportStatusHeld:
		// `expired` is terminal and a released hold keeps `held` until its lifetime elapses.
		// Recording the hold metadata is the guard the cleanup queue reads, so no lifecycle
		// trigger is applied here.
	default:
		return transitionError("ExportLifecycle", e.status, "legal_hold_applied")
	}
	held := now
	review := now.Add(reviewInterval)
	actor := heldBy
	e.Hold = LegalHold{Active: true, HeldAt: &held, HeldBy: &actor, Reason: reason,
		NextReviewAt: &review}
	return nil
}

// ReleaseLegalHold clears a hold.
//
// A held package whose lifetime is still running stays `held` (with no active hold) until the
// ordinary TTL expires it. A package whose lifetime already elapsed moves to `expired`, and an
// already-expired package keeps that state through the declared guarded transition. In every
// case the durable cleanup queue is what finally removes the bytes.
func (e *Export) ReleaseLegalHold(releasedBy Principal, reason string, now Timestamp) error {
	if e == nil {
		return errors.New("export is nil")
	}
	if !releasedBy.IsHuman() {
		return errors.New("releasing a legal hold requires a human principal")
	}
	if reason == "" {
		return errors.New("releasing a legal hold requires a reason")
	}
	if !e.Hold.Active {
		return errors.New("the export is not under legal hold")
	}
	switch e.status {
	case contract.ExportStatusHeld:
		trigger := "legal_hold_released"
		if !e.ExpiresAt.After(now) {
			trigger = "legal_hold_released_and_lifetime_elapsed"
		}
		if err := e.ApplyTrigger(trigger, now); err != nil {
			return err
		}
	case contract.ExportStatusExpired:
		if _, _, ok := contract.ExportLifecycleGuardedTarget(e.status, "released"); !ok {
			return transitionError("ExportLifecycle", e.status, "released")
		}
	default:
		return transitionError("ExportLifecycle", e.status, "released")
	}
	e.Hold.Active = false
	e.Hold.NextReviewAt = nil
	e.Hold.LastReviewRemindedAt = nil
	return nil
}

// ReviewLegalHold records one 90-day review decision.
//
// Continuing is an explicit acknowledgement and schedules the next reminder; it never releases
// the hold. Releasing delegates to ReleaseLegalHold so the same lifecycle and cleanup rules apply.
func (e *Export) ReviewLegalHold(reviewer Principal, decision LegalHoldReviewDecision,
	reason string, now Timestamp, nextReview time.Duration) error {
	if e == nil {
		return errors.New("export is nil")
	}
	if !reviewer.IsHuman() {
		return errors.New("a legal hold review requires a human principal")
	}
	if !IsKnownLegalHoldReviewDecision(decision) {
		return fmt.Errorf("undeclared legal hold review decision %q", decision)
	}
	if reason == "" {
		return errors.New("a legal hold review requires a reason")
	}
	if !e.Hold.Active {
		return errors.New("the export is not under legal hold")
	}
	if e.status != contract.ExportStatusHeld && e.status != contract.ExportStatusExpired {
		return transitionError("ExportLifecycle", e.status, "legal_hold_reviewed")
	}
	if decision == LegalHoldReviewRelease {
		return e.ReleaseLegalHold(reviewer, reason, now)
	}
	if nextReview <= 0 {
		return errors.New("a legal hold review requires a positive review interval")
	}
	if e.status == contract.ExportStatusHeld {
		if err := e.ApplyTrigger("legal_hold_reviewed", now); err != nil {
			return err
		}
	}
	next := now.Add(nextReview)
	e.Hold.NextReviewAt = &next
	e.Hold.LastReviewRemindedAt = nil
	return nil
}

// MarkLegalHoldReminder records that the review reminder for the current cycle was sent.
//
// It is separate from the review decision: sending a reminder must not reset the review clock.
func (e *Export) MarkLegalHoldReminder(now Timestamp) {
	if e == nil || !e.Hold.Active {
		return
	}
	reminded := now
	e.Hold.LastReviewRemindedAt = &reminded
}

// LegalHoldReviewDue reports whether the current hold cycle needs a reminder at the instant.
func (e *Export) LegalHoldReviewDue(now Timestamp) bool {
	if e == nil || !e.Hold.Active || e.Hold.NextReviewAt == nil {
		return false
	}
	if e.Hold.NextReviewAt.After(now) {
		return false
	}
	return e.Hold.LastReviewRemindedAt == nil || e.Hold.LastReviewRemindedAt.Before(*e.Hold.NextReviewAt)
}

// ValidatePackage checks the integrity record before an export may be marked ready.
//
// The passphrase for an AES ZIP is deliberately absent from this type: it is shown once in the
// Web UI and never persisted, so it cannot leak through metadata or the manifest.
func (e *Export) ValidatePackage(packageIntegrity PackageIntegrity) error {
	if e == nil {
		return errors.New("export is nil")
	}
	if !sha256HexPattern.MatchString(packageIntegrity.SHA256) {
		return fmt.Errorf("package sha256 %q is not a lowercase hex SHA-256", packageIntegrity.SHA256)
	}
	if packageIntegrity.SizeBytes <= 0 {
		return errors.New("package size must be positive")
	}
	return nil
}

// SubscriptionLeaseStatus is the application lease lifecycle state.
type SubscriptionLeaseStatus = contract.SubscriptionLeaseStatus

// SubscriptionLease bounds one MCP `subscriptions/listen` stream.
//
// It is application state, not a protocol session: there is no `Mcp-Session-Id`, no handshake to
// resume and nothing to replay. The lease exists so concurrency, idle time and maximum lifetime
// can be enforced per Agent without pretending the transport is stateful.
type SubscriptionLease struct {
	ID             string
	AgentID        AgentIdentityID
	OwningUserID   *UserID
	OpenedAt       Timestamp
	LastActivityAt Timestamp
	IdleTimeout    Seconds
	MaxLifetime    Seconds
	ExpiresAt      Timestamp
	ClosedAt       *Timestamp
	Subscriptions  []SubscriptionTarget

	status SubscriptionLeaseStatus
}

// SubscriptionTarget is one subscribed resource class within a lease.
type SubscriptionTarget struct {
	Kind          string
	ResourceID    *ResourceID
	NodeID        *NodeID
	TaskID        *TaskID
	FreshnessMode string
}

// DefaultSubscriptionIdleTimeout is the documented default: 30 minutes without traffic.
const DefaultSubscriptionIdleTimeout Seconds = 1800

// NewSubscriptionLease opens a lease with the documented defaults.
//
// The idle timeout is bounded rather than open-ended so an abandoned stream cannot hold a
// concurrency slot indefinitely.
func NewSubscriptionLease(id string, agentID AgentIdentityID, targets []SubscriptionTarget, now Timestamp) (*SubscriptionLease, error) {
	if id == "" {
		return nil, errors.New("subscription lease id is required")
	}
	if agentID == "" {
		return nil, errors.New("subscription lease requires an agent identity")
	}
	if len(targets) == 0 {
		return nil, errors.New("subscription lease requires at least one subscription")
	}
	return &SubscriptionLease{
		ID:             id,
		AgentID:        agentID,
		OpenedAt:       now,
		LastActivityAt: now,
		IdleTimeout:    DefaultSubscriptionIdleTimeout,
		MaxLifetime:    DefaultSubscriptionIdleTimeout * 2,
		ExpiresAt:      now.Add(DefaultSubscriptionIdleTimeout.Duration()),
		Subscriptions:  append([]SubscriptionTarget(nil), targets...),
		status:         contract.SubscriptionLeaseLifecycleInitial,
	}, nil
}

// Status reports the lease lifecycle state.
func (l *SubscriptionLease) Status() SubscriptionLeaseStatus {
	if l == nil {
		return ""
	}
	return l.status
}

// Touch records activity and extends the idle deadline, never past the maximum lifetime.
func (l *SubscriptionLease) Touch(now Timestamp) {
	if l == nil || l.status != contract.SubscriptionLeaseStatusActive {
		return
	}
	l.LastActivityAt = now
	idleDeadline := now.Add(l.IdleTimeout.Duration())
	maxDeadline := l.OpenedAt.Add(l.MaxLifetime.Duration())
	if idleDeadline.After(maxDeadline) {
		l.ExpiresAt = maxDeadline
		return
	}
	l.ExpiresAt = idleDeadline
}

// ApplyTrigger advances the lease through one documented transition.
func (l *SubscriptionLease) ApplyTrigger(trigger string, now Timestamp) error {
	if l == nil {
		return errors.New("subscription lease is nil")
	}
	if contract.SubscriptionLeaseLifecycleIsTerminal(l.status) {
		return transitionError("SubscriptionLeaseLifecycle", l.status, trigger)
	}
	next, err := contract.SubscriptionLeaseLifecycleNext(l.status, trigger)
	if err != nil {
		return transitionError("SubscriptionLeaseLifecycle", l.status, trigger)
	}
	l.status = next
	closed := now
	l.ClosedAt = &closed
	return nil
}

// EvidenceManifest is the typed view of `manifest.json` inside an evidence package.
//
// It mirrors the contract schema and carries no per-file hashes: integrity is the package
// digest, recorded once in PackageIntegrity.
type EvidenceManifest struct {
	SchemaVersion   string
	ExporterVersion string
	ExportID        ExportID
	Format          ExportFormat
	GeneratedAt     Timestamp
	CutoffAt        Timestamp
	Core            ManifestCoreEvidence
	Redaction       RedactionRecord
	Files           []ManifestFileEntry
	Integrity       PackageIntegrity
	Hold            LegalHold
	MissingEvidence []MissingEvidence
}

// ManifestCoreEvidence is the mandatory part of a package.
//
// `Complete` false blocks packaging entirely: a partial package must not be produced, because a
// reader cannot tell missing core evidence from evidence that was never required.
type ManifestCoreEvidence struct {
	TaskID          TaskID
	PlanID          *PlanID
	PlanFingerprint string
	ApprovalIDs     []ApprovalID
	AuditEventIDs   []AuditEventID
	Complete        bool
}

// ManifestFileEntry is one file inside a package.
type ManifestFileEntry struct {
	Path           string
	SizeBytes      int64
	DetectedType   string
	Status         ManifestEntryStatus
	ResourceID     *ResourceID
	NodeID         *NodeID
	CollectedAt    *Timestamp
	RedactedFields int
}

// ManifestEntryStatus is the per-file inclusion status.
type ManifestEntryStatus = contract.ManifestEntryStatus

// MissingEvidence records absent optional evidence with an explicit reason.
type MissingEvidence struct {
	Source     string
	Reason     string
	RecordedAt Timestamp
	Detail     string
}

// Validate checks the manifest invariants the exporter and its readers rely on.
//
// In particular it refuses an incomplete core, a manifest whose package digest is malformed and
// a manifest that claims a hold was applied without hold metadata.
func (m EvidenceManifest) Validate(expected ExportID) error {
	if m.ExportID == "" {
		return errors.New("manifest export id is required")
	}
	if expected != "" && m.ExportID != expected {
		return fmt.Errorf("manifest export id %q does not match export %q", m.ExportID, expected)
	}
	if m.SchemaVersion == "" || m.ExporterVersion == "" {
		return errors.New("manifest requires schema and exporter versions")
	}
	if !m.Core.Complete {
		return errors.New("manifest core evidence is incomplete; export must be blocked")
	}
	if m.Core.TaskID == "" || len(m.Core.AuditEventIDs) == 0 {
		return errors.New("manifest core evidence requires a task id and audit events")
	}
	if !sha256HexPattern.MatchString(m.Integrity.SHA256) {
		return errors.New("manifest package digest must be a lowercase hex SHA-256")
	}
	if m.Hold.Active && m.Hold.HeldAt == nil {
		return errors.New("manifest marks a legal hold without a hold timestamp")
	}
	for _, missing := range m.MissingEvidence {
		if missing.Source == "" || missing.Reason == "" || missing.RecordedAt.IsZero() {
			return errors.New("missing evidence requires source, reason and time")
		}
	}
	return nil
}
