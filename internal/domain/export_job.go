package domain

import (
	"errors"
	"fmt"
	"time"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Durable evidence-export jobs (Issue #47).
//
// An export is already a domain entity with a published lifecycle (contract.ExportLifecycle).
// This file adds the job fields and transitions the lifecycle needs: admission, claim, two
// execution stages, sealing, failure, cancellation, expiry and the asynchronous cleanup that
// follows. No state or edge is invented here; every transition goes through ApplyTrigger, so an
// undeclared move remains impossible from inside the service as well as from an adapter.
//
// The operator-facing phase names below are a projection, not a second state machine:
//
//	queued     requested | queued
//	running    preparing | packaging
//	succeeded  ready | held
//	failed     failure outcome
//	cancelled  cancellation outcome
//	expired    expiry outcome

// ExportPhase is the operator-facing projection of ExportStatus used by the job API and docs.
type ExportPhase string

// Declared job phases. They are stable machine values, not localized text.
const (
	ExportPhaseQueued    ExportPhase = "queued"
	ExportPhaseRunning   ExportPhase = "running"
	ExportPhaseSucceeded ExportPhase = "succeeded"
	ExportPhaseFailed    ExportPhase = "failed"
	ExportPhaseCancelled ExportPhase = "cancelled"
	ExportPhaseExpired   ExportPhase = "expired"
)

// ExportFailureCode is the stable machine reason a job failed.
//
// The HTTP adapter still answers with the shared problem vocabulary (for example
// `dependency_unavailable`); this code is what the stored job, the audit detail and the operator
// read, so a redaction failure is never confused with a storage write failure.
type ExportFailureCode string

// Declared failure codes.
const (
	ExportFailureStaging              ExportFailureCode = "staging_invalid"
	ExportFailureSnapshot             ExportFailureCode = "snapshot_failed"
	ExportFailurePermission           ExportFailureCode = "permission_revoked"
	ExportFailureRedaction            ExportFailureCode = "redaction_failed"
	ExportFailureScanner              ExportFailureCode = "scanner_unavailable"
	ExportFailureAttachment           ExportFailureCode = "attachment_invalid"
	ExportFailurePackageTooBig        ExportFailureCode = "package_too_large"
	ExportFailurePackaging            ExportFailureCode = "packaging_failed"
	ExportFailurePackagingUnavailable ExportFailureCode = "packaging_unavailable"
	ExportFailureStorageWrite         ExportFailureCode = "storage_write_failed"
	ExportFailureStorageFull          ExportFailureCode = "storage_full"
	ExportFailureIntegrity            ExportFailureCode = "artifact_integrity_failed"
	ExportFailureQuota                ExportFailureCode = "quota_exceeded"
	ExportFailureInterrupted          ExportFailureCode = "interrupted"
	ExportFailureInternal             ExportFailureCode = "internal_error"
)

// IsKnownExportFailureCode reports whether the code is declared.
func IsKnownExportFailureCode(code ExportFailureCode) bool {
	switch code {
	case ExportFailureStaging, ExportFailureSnapshot, ExportFailurePermission,
		ExportFailureRedaction, ExportFailureScanner, ExportFailureAttachment,
		ExportFailurePackageTooBig, ExportFailurePackaging, ExportFailurePackagingUnavailable,
		ExportFailureStorageWrite, ExportFailureStorageFull, ExportFailureIntegrity,
		ExportFailureQuota, ExportFailureInterrupted, ExportFailureInternal:
		return true
	default:
		return false
	}
}

// ExportAuthorization is the authorization snapshot a queued job carries into execution.
//
// The queue is durable and may execute after the original request is gone, so the permission set,
// role, scopes and owning-user ceiling that authorized the request are stored with the job. The
// worker re-derives the snapshot's visibility from this value; #48 owns continuous revocation
// checks before every delivery. Storing the snapshot is deliberate: replaying a live account at
// execution time would let a concurrent role change silently change what an accepted job means.
type ExportAuthorization struct {
	Principal    Principal
	Role         Role
	Permissions  []Permission
	Scopes       []ResourceScope
	OwningUserID *UserID
	Transport    TransportKind
}

// Audit actions for the export job lifecycle (Issue #47). They follow the stable dotted action
// shape and never carry package content.
const (
	AuditActionEvidenceExportRequested       = "evidence.export_requested"
	AuditActionEvidenceExportStarted         = "evidence.export_started"
	AuditActionEvidenceExportPackaging       = "evidence.export_packaging"
	AuditActionEvidenceExportSealed          = "evidence.export_sealed"
	AuditActionEvidenceExportFailed          = "evidence.export_failed"
	AuditActionEvidenceExportCancelled       = "evidence.export_cancelled"
	AuditActionEvidenceExportCancelRequested = "evidence.export_cancel_requested"
	AuditActionEvidenceExportExpired         = "evidence.export_expired"
	AuditActionEvidenceExportDeleted         = "evidence.export_deleted"
	AuditActionEvidenceExportDownloaded      = "evidence.export_downloaded"
	AuditActionEvidenceExportVerified        = "evidence.export_verified"
	AuditActionEvidenceExportCleanupFailed   = "evidence.export_cleanup_failed"
	AuditActionEvidenceExportArtifactDeleted = "evidence.export_artifact_deleted"
)

// Audit actions for Legal Hold (Issue #49). Every action records who, which Export ID, the reason
// and the outcome; a reminder is an explicit event so silence cannot be mistaken for a review.
const (
	AuditActionEvidenceLegalHoldApplied        = "evidence.legal_hold_applied"
	AuditActionEvidenceLegalHoldReleased       = "evidence.legal_hold_released"
	AuditActionEvidenceLegalHoldReviewed       = "evidence.legal_hold_reviewed"
	AuditActionEvidenceLegalHoldReviewReminded = "evidence.legal_hold_review_reminded"
	AuditActionEvidenceLegalHoldReviewOverdue  = "evidence.legal_hold_review_overdue"
	AuditActionEvidenceLegalHoldCleanupBlocked = "evidence.legal_hold_cleanup_blocked"
)

// Phase projects the published lifecycle onto the operator-facing job phase.
func (e *Export) Phase() ExportPhase {
	if e == nil {
		return ""
	}
	switch e.status {
	case contract.ExportStatusRequested, contract.ExportStatusQueued:
		return ExportPhaseQueued
	case contract.ExportStatusPreparing, contract.ExportStatusPackaging:
		return ExportPhaseRunning
	case contract.ExportStatusReady, contract.ExportStatusHeld:
		return ExportPhaseSucceeded
	case contract.ExportStatusFailed:
		return ExportPhaseFailed
	case contract.ExportStatusCancelled:
		return ExportPhaseCancelled
	case contract.ExportStatusExpired:
		return ExportPhaseExpired
	default:
		return ""
	}
}

// Admit moves a newly requested export onto the bounded queue.
func (e *Export) Admit(now Timestamp) error {
	return e.ApplyTrigger("admitted", now)
}

// Begin moves a queued job into preparation.
//
// The attempt was already incremented by the durable claim, so this method validates it instead
// of incrementing it again: the attempt must exist before the work it describes.
func (e *Export) Begin(workerID string, lease time.Duration, now Timestamp) error {
	if e == nil {
		return errors.New("export is nil")
	}
	if e.status != contract.ExportStatusQueued {
		return transitionError("ExportLifecycle", e.status, "scheduling_started")
	}
	if workerID == "" {
		return errors.New("an export claim requires a worker identity")
	}
	if lease <= 0 {
		return errors.New("an export claim requires a positive lease")
	}
	if e.Attempt < 1 {
		return errors.New("an export claim requires a durable attempt")
	}
	if err := e.ApplyTrigger("scheduling_started", now); err != nil {
		return err
	}
	if e.StartedAt == nil {
		started := now
		e.StartedAt = &started
	}
	expires := now.Add(lease)
	e.LeaseOwner = workerID
	e.LeaseExpiresAt = &expires
	e.Progress = 10
	return nil
}

// MarkPackaging records that the evidence and redaction stages finished and packaging started.
func (e *Export) MarkPackaging(now Timestamp) error {
	if e == nil {
		return errors.New("export is nil")
	}
	if err := e.ApplyTrigger("snapshot_frozen", now); err != nil {
		return err
	}
	e.Progress = 60
	return nil
}

// Seal records the verified package and moves the export to ready.
//
// ExpiresAt is supplied by the service because the artifact lifetime is a storage policy, not a
// property of the package. A zero instant is refused: an accepted package must always have a
// bounded lifetime.
func (e *Export) Seal(integrity PackageIntegrity, expiresAt, now Timestamp) error {
	if e == nil {
		return errors.New("export is nil")
	}
	if expiresAt.IsZero() {
		return errors.New("a sealed export requires an expiry instant")
	}
	if !expiresAt.After(now) {
		return errors.New("a sealed export must expire after it was sealed")
	}
	if err := e.ValidatePackage(integrity); err != nil {
		return err
	}
	if err := e.ApplyTrigger("package_sealed", now); err != nil {
		return err
	}
	sealed := integrity
	e.Integrity = &sealed
	e.ExpiresAt = expiresAt
	e.Progress = 100
	finished := now
	e.FinishedAt = &finished
	e.LeaseOwner = ""
	e.LeaseExpiresAt = nil
	return nil
}

// Fail moves an in-flight export to failed with a stable code and a safe detail.
//
// The trigger is chosen from the state the attempt actually reached, so a preparation failure is
// never represented as a packaging failure. A queued job has no failure edge; it is cancelled
// instead, because an export that never started has no failed artefact to explain.
func (e *Export) Fail(code ExportFailureCode, detail string, now Timestamp) error {
	if e == nil {
		return errors.New("export is nil")
	}
	if !IsKnownExportFailureCode(code) {
		return fmt.Errorf("undeclared export failure code %q", code)
	}
	var trigger string
	switch e.status {
	case contract.ExportStatusRequested:
		trigger = "core_evidence_incomplete"
	case contract.ExportStatusPreparing:
		trigger = "snapshot_failed"
	case contract.ExportStatusPackaging:
		trigger = "packaging_failed"
	default:
		return transitionError("ExportLifecycle", e.status, "failed")
	}
	if err := e.ApplyTrigger(trigger, now); err != nil {
		return err
	}
	e.FailureCode = string(code)
	e.FailureDetail = boundExportText(detail, 512)
	finished := now
	e.FinishedAt = &finished
	e.LeaseOwner = ""
	e.LeaseExpiresAt = nil
	return nil
}

// RequestCancel records an operator request without changing the state.
//
// A running job stops at its next safe checkpoint; a queued job is cancelled immediately by the
// service. Recording the request first is what makes cancellation durable across a restart.
func (e *Export) RequestCancel(reason string, now Timestamp) {
	if e == nil || e.IsTerminal() {
		return
	}
	if e.CancelRequestedAt == nil {
		requested := now
		e.CancelRequestedAt = &requested
		e.CancelReason = boundExportText(reason, 512)
	}
}

// Cancel moves a queued or in-flight export to cancelled.
func (e *Export) Cancel(now Timestamp) error {
	if e == nil {
		return errors.New("export is nil")
	}
	var trigger string
	switch e.status {
	case contract.ExportStatusQueued:
		trigger = "cancelled_before_start"
	case contract.ExportStatusPreparing, contract.ExportStatusPackaging:
		trigger = "cancelled_at_checkpoint"
	default:
		return transitionError("ExportLifecycle", e.status, "cancelled")
	}
	if err := e.ApplyTrigger(trigger, now); err != nil {
		return err
	}
	if e.CancelRequestedAt == nil {
		requested := now
		e.CancelRequestedAt = &requested
	}
	finished := now
	e.FinishedAt = &finished
	e.LeaseOwner = ""
	e.LeaseExpiresAt = nil
	return nil
}

// Expire moves a package past its lifetime and records the download grace deadline.
//
// A held package whose hold is still active is never expired. A package whose hold was released
// before its lifetime elapsed stays `held` in the published lifecycle and moves to `expired` here
// through the declared `legal_hold_released_and_lifetime_elapsed` edge.
func (e *Export) Expire(now, graceUntil Timestamp) error {
	if e == nil {
		return errors.New("export is nil")
	}
	if e.Hold.Active {
		return errors.New("a held export is not expired by the ordinary lifetime rule")
	}
	var trigger string
	switch e.status {
	case contract.ExportStatusReady:
		trigger = "lifetime_elapsed"
	case contract.ExportStatusHeld:
		trigger = "legal_hold_released_and_lifetime_elapsed"
	default:
		return transitionError("ExportLifecycle", e.status, "lifetime_elapsed")
	}
	if err := e.ApplyTrigger(trigger, now); err != nil {
		return err
	}
	if !graceUntil.IsZero() {
		grace := graceUntil
		e.DownloadGraceUntil = &grace
	}
	return nil
}

// MarkDeleted records the logical deletion instant. Access is revoked immediately; the physical
// cleanup is a separate, retryable step.
func (e *Export) MarkDeleted(now Timestamp) {
	if e == nil || e.DeletedAt != nil {
		return
	}
	deleted := now
	e.DeletedAt = &deleted
}

// MarkArtifactDeleted records that the package bytes were physically removed. The export metadata,
// manifest and digests remain for the retention window.
func (e *Export) MarkArtifactDeleted(now Timestamp) {
	if e == nil {
		return
	}
	deleted := now
	e.ArtifactDeletedAt = &deleted
	e.StorageKey = ""
}

// ReleaseLease clears a claim that did not start work.
func (e *Export) ReleaseLease() {
	if e == nil {
		return
	}
	e.LeaseOwner = ""
	e.LeaseExpiresAt = nil
}

// LeaseLive reports whether a worker lease is still valid at the supplied instant.
func (e *Export) LeaseLive(now Timestamp) bool {
	return e != nil && e.LeaseExpiresAt != nil && e.LeaseExpiresAt.After(now)
}

// Downloadable reports whether a new download may start.
//
// Expiry blocks new downloads even inside the grace window: the grace exists so an already open
// transfer can finish, not to admit another one. A logical deletion blocks immediately.
func (e *Export) Downloadable(now Timestamp) bool {
	if e == nil || e.DeletedAt != nil || e.ArtifactDeletedAt != nil || e.StorageKey == "" {
		return false
	}
	switch e.status {
	case contract.ExportStatusReady, contract.ExportStatusHeld:
		return e.ExpiresAt.After(now)
	default:
		return false
	}
}

// ValidateStoredJob checks the invariants the storage boundary relies on.
func (e *Export) ValidateStoredJob() error {
	if e == nil {
		return errors.New("export is nil")
	}
	if e.ID == "" {
		return errors.New("export id is required")
	}
	if e.SnapshotID == nil || *e.SnapshotID == "" {
		return errors.New("a queued export requires a snapshot id")
	}
	if !contract.ExportLifecycleIsKnown(e.status) {
		return fmt.Errorf("undeclared export status %q", e.status)
	}
	if e.Attempt < 0 {
		return errors.New("export attempt must not be negative")
	}
	if e.Progress < 0 || e.Progress > 100 {
		return fmt.Errorf("export progress %d is outside [0, 100]", e.Progress)
	}
	if e.ReservedBytes < 0 {
		return errors.New("export reserved bytes must not be negative")
	}
	if e.ChargedBytes() < 0 {
		return errors.New("export charged bytes must not be negative")
	}
	return nil
}

// ChargedBytes is the storage this export reserves or occupies.
//
// A queued or running job reserves its estimate; a sealed package occupies its actual size until
// the artifact is deleted. This is the value the storage quota sums, so a cancelled or failed job
// releases its reservation automatically.
func (e *Export) ChargedBytes() int64 {
	if e == nil {
		return 0
	}
	switch e.status {
	case contract.ExportStatusRequested, contract.ExportStatusQueued,
		contract.ExportStatusPreparing, contract.ExportStatusPackaging:
		return e.ReservedBytes
	case contract.ExportStatusReady, contract.ExportStatusHeld, contract.ExportStatusExpired:
		if e.ArtifactDeletedAt != nil {
			return 0
		}
		if e.Integrity != nil {
			return e.Integrity.SizeBytes
		}
		return e.ReservedBytes
	default:
		return 0
	}
}

// boundExportText keeps an operator-facing detail within the stored column bound without
// splitting a UTF-8 rune.
func boundExportText(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	cut := limit
	for cut > 0 && (value[cut]&0xc0) == 0x80 {
		cut--
	}
	return value[:cut]
}
