package evidence

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/redaction"
)

// Two-stage redaction, attachment decisions and quarantine (Issue #45).
//
// This file extends the #44 evidence service rather than replacing it. It consumes the frozen
// snapshot #44 produces and adds the export-preparation pass: the collection pass ran while the
// evidence was collected, and this service always runs the export pass before producing a run
// record. A run that cannot claim both passes was never a valid preparation.
//
// Authorization follows the same all-or-nothing rule #44 established: a snapshot or quarantine
// entry is readable only when every node it references is inside the caller's scope, and an
// out-of-scope read is refused with 403 and an authz.denied record.

// RedactionConfig configures the export-preparation half of the evidence service.
type RedactionConfig struct {
	// Scanner is the malware scanner. Nil means ClamAV is not enabled, and the report says so
	// explicitly (`disabled`) instead of silently skipping the check.
	Scanner redaction.Scanner
	// ArchiveLimits bounds recursive archive inspection. Zero uses the baseline defaults.
	ArchiveLimits redaction.ArchiveLimits
	// RuleSetVersion pins the rule catalogue version. Empty uses the current one.
	RuleSetVersion string
}

// redactionPipeline returns the pipeline this service applies.
//
// Each call builds a fresh pipeline on purpose: the pipeline carries a mutable scrubber and no
// cross-request state, so there is nothing to share between concurrent preparations.
func (s *Service) redactionPipeline() (*redaction.Pipeline, error) {
	return redaction.New(redaction.Config{
		RuleSetVersion: s.redaction.RuleSetVersion,
		Clock:          s.clock,
	})
}

// PrepareRedaction runs the export pass and records one redaction run for a frozen snapshot.
//
// The caller supplies the collection pass attestation (it ran while evidence was collected), the
// evidence documents and the attachment candidates. This method:
//
//  1. authorizes the caller over the snapshot's node identities (403 + authz.denied otherwise);
//  2. re-validates every attachment on path, type, extension and size and re-detects its type;
//  3. bounds the total attachment budget;
//  4. scans each attachment, refusing the whole preparation when the scanner is unavailable;
//  5. runs the export redaction pass over the derived documents — always, even when the
//     collection pass already removed something;
//  6. freezes the run record, stores it with its quarantine entries, and audits the outcome.
func (s *Service) PrepareRedaction(ctx context.Context, actor app.Actor,
	request app.EvidenceRedactionRequest) (app.EvidenceRedactionResult, error) {
	if err := s.requireCollect(actor); err != nil {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return app.EvidenceRedactionResult{}, err
	}
	if request.SnapshotID == "" {
		return app.EvidenceRedactionResult{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a snapshot id is required")
	}
	if !domain.IsKnownRedactionProfile(request.Profile) {
		return app.EvidenceRedactionResult{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a declared redaction profile is required")
	}
	if !isKnownExportFormat(request.Format) {
		return app.EvidenceRedactionResult{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a declared export format is required")
	}
	if request.CollectionPass.Stage != domain.RedactionStageCollection {
		return app.EvidenceRedactionResult{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the collection-stage redaction pass is required")
	}
	snapshot, err := s.store.Evidence().GetSnapshot(ctx, request.SnapshotID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return app.EvidenceRedactionResult{}, app.NewAuthError(app.AuthCodeNotFound,
				"the evidence snapshot was not found")
		}
		if errors.Is(err, persistence.ErrCorrupt) {
			return app.EvidenceRedactionResult{}, s.integrityError(err)
		}
		return app.EvidenceRedactionResult{}, fmt.Errorf("read evidence snapshot: %w", err)
	}
	if !s.snapshotVisible(ctx, actor, snapshot) {
		s.recordDenial(ctx, actor, "scope_not_granted")
		return app.EvidenceRedactionResult{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the evidence snapshot is outside the caller's resource scope")
	}

	// The collection pass must be the one this build's rule catalogue would produce for the
	// profile. A pass tagged with another profile or another rule set version is refused rather
	// than re-labelled, so a record cannot claim a rule set that did not run.
	if request.CollectionPass.Profile != request.Profile {
		return app.EvidenceRedactionResult{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the collection-stage profile does not match the requested profile")
	}
	pipeline, err := s.redactionPipeline()
	if err != nil {
		return app.EvidenceRedactionResult{}, fmt.Errorf("build redaction pipeline: %w", err)
	}
	// The caller's collection pass is the collector's attestation: it proves stage one ran at
	// collection time. It is checked for its stage, version, profile and shape, and then the service
	// re-runs the collection rules on the copy it actually received, so the recorded pass describes
	// what this Control Plane did rather than repeating a count it cannot verify. The export pass
	// then always runs over that result.
	if err := request.CollectionPass.Validate(); err != nil {
		s.recordRedactionRejection(ctx, actor, request.SnapshotID, "collection_stage_invalid")
		return app.EvidenceRedactionResult{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the collection-stage redaction pass is invalid")
	}
	if request.CollectionPass.RuleSetVersion != pipeline.RuleSetVersion() {
		s.recordRedactionRejection(ctx, actor, request.SnapshotID, "rule_set_mismatch")
		return app.EvidenceRedactionResult{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the collection-stage rule set does not match this build")
	}
	collectionResult, err := pipeline.CollectionStage(request.Profile, request.Documents)
	if err != nil {
		s.recordRedactionRejection(ctx, actor, request.SnapshotID, "collection_stage_invalid")
		return app.EvidenceRedactionResult{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the evidence documents cannot be collected for redaction")
	}

	attachments, scanErr := s.validateAndScanAttachments(ctx, request)
	if scanErr != nil {
		// An unavailable scanner blocks the export. The refusal is audited with the stable reason
		// so an operator can see "not packaged because the scanner was down" rather than an empty
		// package that looks complete.
		s.recordRedactionRejection(ctx, actor, request.SnapshotID, stableRedactionReason(scanErr))
		return app.EvidenceRedactionResult{}, scanErr
	}

	exportResult, err := pipeline.ExportStage(request.Profile, collectionResult)
	if err != nil {
		s.recordRedactionRejection(ctx, actor, request.SnapshotID, "export_stage_invalid")
		if errors.Is(err, domain.ErrRedactionRuleSetMismatch) || errors.Is(err, domain.ErrRedactionInvalid) {
			return app.EvidenceRedactionResult{}, app.NewAuthError(app.AuthCodeValidationFailed,
				"the export-stage redaction pass failed")
		}
		return app.EvidenceRedactionResult{}, err
	}

	runID, err := s.newID()
	if err != nil {
		return app.EvidenceRedactionResult{}, fmt.Errorf("generate redaction run id: %w", err)
	}
	var agentID *domain.AgentIdentityID
	if actor.Principal.IsAgent() {
		agent := actor.Principal.ID
		agentID = &agent
	}
	quarantine := quarantineEntries(runID, attachments, s.now())
	run, err := pipeline.BuildRun(domain.EvidenceRedactionRunRequest{
		ID:               runID,
		SnapshotID:       snapshot.ID,
		TaskID:           snapshot.TaskID,
		Format:           request.Format,
		AllowUnscanned:   request.AllowUnscanned,
		Attachments:      attachments,
		Quarantine:       quarantine,
		CreatedBy:        actor.Principal,
		CreatedByAgentID: agentID,
	}, request.Profile, collectionResult, exportResult)
	if err != nil {
		s.recordRedactionRejection(ctx, actor, request.SnapshotID, "run_invalid")
		if errors.Is(err, domain.ErrRedactionInvalid) || errors.Is(err, domain.ErrRedactionRuleSetMismatch) {
			return app.EvidenceRedactionResult{}, app.NewAuthError(app.AuthCodeValidationFailed,
				"the redaction run is invalid")
		}
		return app.EvidenceRedactionResult{}, err
	}
	if err := s.store.EvidenceRedaction().CreateRun(ctx, *run); err != nil {
		if errors.Is(err, persistence.ErrConflict) {
			return app.EvidenceRedactionResult{}, app.NewAuthError(app.AuthCodeConflict,
				"the redaction run already exists")
		}
		return app.EvidenceRedactionResult{}, fmt.Errorf("store evidence redaction run: %w", err)
	}
	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceRedactionCompleted,
		contract.AuditOutcomeSuccess, snapshot.Scope, map[string]any{
			"run_id":            run.ID,
			"snapshot_id":       snapshot.ID,
			"task_id":           snapshot.TaskID,
			"format":            string(run.Format),
			"profile":           string(run.Redaction.Profile),
			"rule_set_version":  run.Redaction.RuleSetVersion,
			"second_pass_ran":   true,
			"redacted_fields":   run.Redaction.TotalFieldCount(),
			"attachment_count":  len(run.Attachments),
			"quarantined_count": run.QuarantinedCount(),
			"excluded_count":    run.ExcludedCount(),
			"allow_unscanned":   run.AllowUnscanned,
			"content_digest":    run.ContentDigest,
		}); err != nil {
		return app.EvidenceRedactionResult{}, fmt.Errorf("audit evidence redaction: %w", err)
	}
	for _, entry := range run.Quarantine {
		// A quarantine is audited individually so an operator can find the attachment by id or
		// digest without reading the whole run. The detail carries metadata only, never bytes.
		if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceAttachmentQuarantined,
			contract.AuditOutcomeSuccess, snapshot.Scope, map[string]any{
				"run_id":         run.ID,
				"snapshot_id":    snapshot.ID,
				"attachment_id":  entry.AttachmentID,
				"path":           entry.Path,
				"reason":         string(entry.Reason),
				"detection":      entry.Detection,
				"content_digest": entry.ContentDigest,
				"size_bytes":     entry.SizeBytes,
				"detected_type":  entry.DetectedType,
				"expires_at":     entry.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
			}); err != nil {
			return app.EvidenceRedactionResult{}, fmt.Errorf("audit quarantined attachment: %w", err)
		}
	}
	for _, attachment := range run.Attachments {
		if attachment.Status != contract.ManifestEntryStatusExcluded {
			continue
		}
		if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceAttachmentExcluded,
			contract.AuditOutcomeSuccess, snapshot.Scope, map[string]any{
				"run_id":        run.ID,
				"snapshot_id":   snapshot.ID,
				"attachment_id": attachment.ID,
				"path":          attachment.Path,
				"scan_status":   string(attachment.Scan.Status),
				"reason":        "unscanned_excluded_from_ordinary_zip",
			}); err != nil {
			return app.EvidenceRedactionResult{}, fmt.Errorf("audit excluded attachment: %w", err)
		}
	}
	// The derived copy leaves this service explicitly. A caller that drops it does so visibly, and
	// the digest on each stored document still proves what was redacted even if packaging never
	// happens.
	return app.EvidenceRedactionResult{Run: *run, DerivedDocuments: exportResult.DerivedDocuments()}, nil
}

// GetRedactionRun returns one stored run after authorizing its snapshot.
//
// The run names a snapshot; the snapshot's node identities are what the read is authorized
// against, so a run cannot become a second path to evidence outside the caller's scope.
func (s *Service) GetRedactionRun(ctx context.Context, actor app.Actor,
	id string) (domain.EvidenceRedactionRun, error) {
	if err := s.requireRead(actor); err != nil {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return domain.EvidenceRedactionRun{}, err
	}
	if id == "" {
		return domain.EvidenceRedactionRun{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a redaction run id is required")
	}
	run, err := s.store.EvidenceRedaction().GetRun(ctx, id)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.EvidenceRedactionRun{}, app.NewAuthError(app.AuthCodeNotFound,
				"the redaction run was not found")
		}
		if errors.Is(err, persistence.ErrCorrupt) {
			return domain.EvidenceRedactionRun{}, app.NewAuthError(app.AuthCodeInternal,
				"the redaction run failed its integrity check")
		}
		return domain.EvidenceRedactionRun{}, fmt.Errorf("read redaction run: %w", err)
	}
	snapshot, err := s.store.Evidence().GetSnapshot(ctx, run.SnapshotID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.EvidenceRedactionRun{}, app.NewAuthError(app.AuthCodeNotFound,
				"the evidence snapshot was not found")
		}
		return domain.EvidenceRedactionRun{}, fmt.Errorf("read evidence snapshot: %w", err)
	}
	if !s.snapshotVisible(ctx, actor, snapshot) {
		s.recordDenial(ctx, actor, "scope_not_granted")
		return domain.EvidenceRedactionRun{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the redaction run is outside the caller's resource scope")
	}
	return run, nil
}

// PreviewRedaction returns the metadata-only preview of one stored run.
//
// It reuses the authorized read, so the preview cannot become a second path to a run outside the
// caller's scope, and it returns the domain's preview value, which has no field able to carry
// content, a removed value or pre-redaction bytes.
func (s *Service) PreviewRedaction(ctx context.Context, actor app.Actor,
	id string) (domain.RedactionPreview, error) {
	run, err := s.GetRedactionRun(ctx, actor, id)
	if err != nil {
		return domain.RedactionPreview{}, err
	}
	return run.Preview(), nil
}

// ListQuarantine returns one scope-filtered page of active quarantine entries.
//
// The report is metadata only: it names the digest and type of the withheld attachment and never
// its content. Only an owner or administrator may read it, as the baseline requires, and every
// authorized read is audited.
func (s *Service) ListQuarantine(ctx context.Context, actor app.Actor,
	filter app.QuarantineFilter, page app.PageRequest) (app.ListResult[domain.QuarantineEntry], error) {
	if err := s.requireQuarantineRead(actor); err != nil {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return app.ListResult[domain.QuarantineEntry]{}, err
	}
	now := s.now()
	storeFilter := persistence.QuarantineFilter{
		RunID:           filter.RunID,
		SnapshotID:      filter.SnapshotID,
		IncludeReleased: filter.IncludeReleased,
	}
	if filter.ActiveAt == nil {
		storeFilter.ActiveAt = &now
	}
	scope := actor.NodeScope()
	switch {
	case scope.Unrestricted:
		storeFilter.Unrestricted = true
	case scope.Empty():
		storeFilter.Scoped = true
	default:
		storeFilter.Scoped = true
		storeFilter.AllowedNodeIDs = scope.NodeIDs
		storeFilter.AllowedNodeGroupIDs = scope.GroupIDs
	}
	result, err := s.store.EvidenceRedaction().ListQuarantine(ctx, storeFilter,
		persistence.Page{Cursor: page.Cursor, Limit: page.Limit})
	if err != nil {
		if errors.Is(err, persistence.ErrEmptyPage) {
			return app.ListResult[domain.QuarantineEntry]{},
				app.NewAuthError(app.AuthCodeValidationFailed, "the page cursor is invalid")
		}
		return app.ListResult[domain.QuarantineEntry]{}, fmt.Errorf("list quarantine: %w", err)
	}
	if result.PartiallyVisible > 0 {
		// The store never returns a partly covered entry, so a silent page would claim "this is
		// everything you may see". Refuse and say so, the same rule #44 applies to snapshots.
		s.recordDenial(ctx, actor, "scope_not_granted")
		return app.ListResult[domain.QuarantineEntry]{},
			app.NewAuthError(app.AuthCodePermissionDenied,
				"a quarantine entry is only partly covered by the caller's resource scope")
	}
	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceQuarantineRead,
		contract.AuditOutcomeSuccess, nil, map[string]any{
			"returned":         len(result.Items),
			"include_released": filter.IncludeReleased,
		}); err != nil {
		return app.ListResult[domain.QuarantineEntry]{}, fmt.Errorf("audit quarantine read: %w", err)
	}
	return app.ListResult[domain.QuarantineEntry]{
		Items: result.Items,
		Page: app.Page{
			NextCursor: result.NextCursor,
			HasMore:    result.HasMore,
			Limit:      page.Limit,
		},
	}, nil
}

// ReleaseQuarantine clears a false positive.
//
// Every condition in the baseline is checked here and recorded in the release row: the caller is
// the Owner, presented fresh MFA, gave a reason, rescanned the attachment clean with an updated
// signature database, and the rescan differs from the signature version that flagged it. The
// original quarantine entry is never modified; the release is appended.
func (s *Service) ReleaseQuarantine(ctx context.Context, actor app.Actor,
	request app.QuarantineReleaseRequest) (domain.QuarantineRelease, error) {
	if err := s.requireOwner(actor); err != nil {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return domain.QuarantineRelease{}, err
	}
	if !actor.Principal.IsHuman() {
		return domain.QuarantineRelease{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"only an Owner may release a quarantined attachment")
	}
	now := s.now()
	if actor.StepUpMethod == "" || actor.StepUpAt.IsZero() || actor.StepUpAt.After(now) ||
		now.Sub(actor.StepUpAt) > domain.StepUpWindow {
		return domain.QuarantineRelease{}, app.NewAuthError(app.AuthCodeStepUpRequired,
			"fresh MFA evidence is required to release a quarantined attachment")
	}
	if request.RunID == "" || request.AttachmentID == "" {
		return domain.QuarantineRelease{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a redaction run id and an attachment id are required")
	}
	run, err := s.store.EvidenceRedaction().GetRun(ctx, request.RunID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.QuarantineRelease{}, app.NewAuthError(app.AuthCodeNotFound,
				"the redaction run was not found")
		}
		return domain.QuarantineRelease{}, fmt.Errorf("read redaction run: %w", err)
	}
	snapshot, err := s.store.Evidence().GetSnapshot(ctx, run.SnapshotID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.QuarantineRelease{}, app.NewAuthError(app.AuthCodeNotFound,
				"the evidence snapshot was not found")
		}
		return domain.QuarantineRelease{}, fmt.Errorf("read evidence snapshot: %w", err)
	}
	if !s.snapshotVisible(ctx, actor, snapshot) {
		s.recordDenial(ctx, actor, "scope_not_granted")
		return domain.QuarantineRelease{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the quarantined attachment is outside the caller's resource scope")
	}
	var entry *domain.QuarantineEntry
	for index := range run.Quarantine {
		if run.Quarantine[index].AttachmentID == request.AttachmentID {
			entry = &run.Quarantine[index]
			break
		}
	}
	if entry == nil {
		return domain.QuarantineRelease{}, app.NewAuthError(app.AuthCodeNotFound,
			"the attachment is not quarantined in that run")
	}
	// The rescan is performed here, not described by the caller: a request that could name its own
	// outcome would release malware by asserting `clean`. The scanner must be configured, the
	// presented bytes must be the quarantined ones, and the result must actually be clean.
	stored := storageAttachmentFor(run, request.AttachmentID)
	if stored == nil {
		return domain.QuarantineRelease{}, app.NewAuthError(app.AuthCodeInternal,
			"the quarantined attachment record is incomplete")
	}
	rescan, rescanErr := s.rescanQuarantined(ctx, *stored, request.Content, now)
	if rescanErr != nil {
		s.recordRedactionRejection(ctx, actor, run.SnapshotID, stableRedactionReason(rescanErr))
		return domain.QuarantineRelease{}, rescanErr
	}
	// A release needs an updated signature database. Rescanning with the same one that produced the
	// detection is not new evidence, even when the rescan came back clean.
	if rescan.SignatureVersion == entry.OriginalSignatureVersion {
		s.recordRedactionRejection(ctx, actor, run.SnapshotID, "signature_not_updated")
		return domain.QuarantineRelease{}, app.NewAuthError(app.AuthCodePreconditionFailed,
			"the rescan must use an updated signature database")
	}
	releaseID, err := s.newID()
	if err != nil {
		return domain.QuarantineRelease{}, fmt.Errorf("generate release id: %w", err)
	}
	release := domain.QuarantineRelease{
		ID:                     releaseID,
		RunID:                  request.RunID,
		AttachmentID:           request.AttachmentID,
		ReleasedAt:             now,
		ReleasedBy:             actor.Principal,
		Reason:                 request.Reason,
		MFAVerified:            true,
		RescanStatus:           rescan.Status,
		RescanSignatureVersion: rescan.SignatureVersion,
		RescanAt:               rescan.ScannedAt,
	}
	if err := release.Validate(); err != nil {
		return domain.QuarantineRelease{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the release requires a reason, fresh MFA, a clean rescan and an updated signature version")
	}
	if err := s.store.EvidenceRedaction().ReleaseQuarantine(ctx, release); err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.QuarantineRelease{}, app.NewAuthError(app.AuthCodeNotFound,
				"the quarantine entry was not found")
		}
		if errors.Is(err, persistence.ErrInvalidRecord) {
			return domain.QuarantineRelease{}, app.NewAuthError(app.AuthCodeValidationFailed,
				"the release is invalid")
		}
		return domain.QuarantineRelease{}, fmt.Errorf("release quarantine: %w", err)
	}
	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceQuarantineReleased,
		contract.AuditOutcomeSuccess, snapshot.Scope, map[string]any{
			"release_id":                 release.ID,
			"run_id":                     release.RunID,
			"attachment_id":              release.AttachmentID,
			"content_digest":             entry.ContentDigest,
			"reason":                     release.Reason,
			"rescan_status":              string(release.RescanStatus),
			"rescan_signature_version":   release.RescanSignatureVersion,
			"original_signature_version": entry.OriginalSignatureVersion,
			"mfa_verified":               true,
		}); err != nil {
		return domain.QuarantineRelease{}, fmt.Errorf("audit quarantine release: %w", err)
	}
	return release, nil
}

// storageAttachmentFor returns the run's decision row for one attachment id.
func storageAttachmentFor(run domain.EvidenceRedactionRun, attachmentID string) *domain.AttachmentScan {
	for index := range run.Attachments {
		if run.Attachments[index].ID == attachmentID {
			return &run.Attachments[index]
		}
	}
	return nil
}

// rescanQuarantined re-scans the bytes presented for a release.
//
// The content is accepted only when it is the quarantined payload: same length and same SHA-256 as
// the quarantine record. That check happens before the scanner is called, so a caller cannot
// substitute a clean file for the quarantined one. A missing scanner is refused rather than treated
// as a pass — without a scan there is no new evidence, and a release would rest on the caller's
// word alone.
func (s *Service) rescanQuarantined(ctx context.Context, stored domain.AttachmentScan,
	content []byte, now domain.Timestamp) (domain.ScanOutcome, error) {
	scanner := s.redaction.Scanner
	if scanner == nil {
		return domain.ScanOutcome{}, app.NewAuthError(app.AuthCodeDependencyUnavailable,
			"a configured scanner is required to release a quarantined attachment")
	}
	if len(content) == 0 {
		return domain.ScanOutcome{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the quarantined content is required for a rescan")
	}
	if int64(len(content)) != stored.SizeBytes ||
		redaction.DigestBytes(content) != stored.ContentDigest {
		return domain.ScanOutcome{}, app.NewAuthError(app.AuthCodePreconditionFailed,
			"the presented content does not match the quarantined digest")
	}
	attachment := redaction.ValidatedAttachment{
		ID:            stored.ID,
		Path:          stored.Path,
		DeclaredType:  stored.DeclaredType,
		DetectedType:  stored.DetectedType,
		SizeBytes:     stored.SizeBytes,
		ContentDigest: stored.ContentDigest,
		Content:       content,
	}
	// A release is the one scan whose purpose is to learn the *current* signature database, so the
	// adapter is asked to re-read it before scanning. Without this, a cached version would make a
	// database the operator has already reloaded look unchanged and refuse a valid release.
	if refresher, ok := scanner.(redaction.VersionRefresher); ok {
		refresher.RefreshVersion(ctx)
	}
	scan, err := redaction.ScanAttachment(ctx, scanner, attachment,
		contract.ExportFormatAES256Zip, false, now)
	if err != nil {
		if errors.Is(err, domain.ErrScanUnavailable) {
			return domain.ScanOutcome{}, app.NewAuthError(app.AuthCodeDependencyUnavailable,
				"the malware scanner is unavailable; the release is refused")
		}
		return domain.ScanOutcome{}, err
	}
	if scan.Scan.Status != domain.ScanStatusClean || scan.Scan.SignatureVersion == "" {
		return domain.ScanOutcome{}, app.NewAuthError(app.AuthCodePreconditionFailed,
			"the rescan did not come back clean against an updated signature database")
	}
	return scan.Scan, nil
}

// validateAndScanAttachments validates every attachment and runs the configured scanner.
//
// The validation happens before any scan so a malformed or disallowed attachment is refused
// without streaming it to a scanner, and the total budget is checked before a single byte is
// scanned so an oversized package is refused with one clear reason.
func (s *Service) validateAndScanAttachments(ctx context.Context,
	request app.EvidenceRedactionRequest) ([]domain.AttachmentScan, error) {
	validated := make([]redaction.ValidatedAttachment, 0, len(request.Attachments))
	sizes := make([]int64, 0, len(request.Attachments))
	seenIDs := make(map[string]struct{}, len(request.Attachments))
	seenPaths := make(map[string]struct{}, len(request.Attachments))
	for _, input := range request.Attachments {
		if _, duplicate := seenIDs[input.ID]; duplicate {
			return nil, app.NewAuthError(app.AuthCodeValidationFailed,
				"an attachment id is repeated in the request")
		}
		if _, duplicate := seenPaths[input.Path]; duplicate {
			return nil, app.NewAuthError(app.AuthCodeValidationFailed,
				"an attachment path is repeated in the request")
		}
		seenIDs[input.ID] = struct{}{}
		seenPaths[input.Path] = struct{}{}
		attachment, err := redaction.ValidateAttachment(redaction.AttachmentInput{
			ID:           input.ID,
			Path:         input.Path,
			DeclaredType: input.DeclaredType,
			SizeBytes:    input.SizeBytes,
			Content:      input.Content,
			Kind:         redaction.AttachmentKind(input.Kind),
		})
		if err != nil {
			return nil, app.NewAuthError(app.AuthCodeValidationFailed,
				"an attachment was refused: "+redaction.RefusalReason(err))
		}
		validated = append(validated, attachment)
		sizes = append(sizes, attachment.SizeBytes)
	}
	if err := redaction.ValidateTotalBudget(sizes); err != nil {
		return nil, app.NewAuthError(app.AuthCodePayloadTooLarge,
			"the attachments exceed the per-package budget")
	}
	now := s.now()
	scanner := s.redaction.Scanner
	if scanner == nil {
		scanner = redaction.DisabledScanner{}
	}
	results := make([]domain.AttachmentScan, 0, len(validated))
	for _, attachment := range validated {
		// An archive is inspected within its bounds before the scanner runs. A walk that hits a
		// limit, or cannot read the archive at all, is reported as Unscanned rather than passed to
		// the scanner as if its contents were fully visible; the archive bytes themselves are still
		// scanned as one blob.
		archive := s.inspectArchive(attachment)
		scan, err := redaction.ScanAttachment(ctx, scanner, attachment, request.Format,
			request.AllowUnscanned, now)
		if err != nil {
			if errors.Is(err, domain.ErrScanUnavailable) {
				return nil, app.NewAuthError(app.AuthCodeDependencyUnavailable,
					"the malware scanner is unavailable; export refused")
			}
			return nil, err
		}
		if applyArchiveReport(&scan, archive) {
			// The archive was not fully inspected, so the per-file decision is re-derived from the
			// corrected status. This runs for every non-clean, non-infected status as well: with the
			// scanner disabled an encrypted archive is still the baseline's confirmed exception, and
			// with a scanner that hit a bound the file is still only admissible as unscanned.
			decision, decisionErr := scan.Decision(request.Format, request.AllowUnscanned)
			if decisionErr != nil {
				return nil, app.NewAuthError(app.AuthCodeDependencyUnavailable, decisionErr.Error())
			}
			scan.Status = decision
		}
		if err := scan.Validate(); err != nil {
			return nil, fmt.Errorf("scan result for %q is invalid: %w", attachment.Path, err)
		}
		results = append(results, scan)
	}
	return results, nil
}

// archiveInspection is the Control Plane's view of one archive walk.
type archiveInspection struct {
	// stats is nil when the attachment is not an archive.
	stats *domain.ArchiveScanStats
	// note explains why the archive was not fully inspected, when it was not.
	note string
}

// inspectArchive walks an archive attachment within the configured bounds.
func (s *Service) inspectArchive(attachment redaction.ValidatedAttachment) *archiveInspection {
	if !redaction.IsArchiveType(attachment.DetectedType) {
		return nil
	}
	inspection, err := redaction.InspectArchive(attachment.Content, attachment.DetectedType,
		s.redaction.ArchiveLimits)
	if err != nil {
		// A malformed archive is not a clean archive: it could not be inspected at all.
		return &archiveInspection{note: "the archive could not be read"}
	}
	view := &archiveInspection{stats: &inspection.Stats}
	switch {
	case inspection.Encrypted:
		view.note = "passphrase-protected archive"
	case inspection.Stats.LimitHit != "":
		view.note = "archive " + inspection.Stats.LimitHit + " limit reached"
	case !inspection.Complete:
		view.note = "the archive walk did not complete"
	}
	return view
}

// applyArchiveReport attaches the archive walk report to a scan and reports whether the status
// changed.
//
// An archive that was not fully inspected is never described as clean. A completed scan, a disabled
// scanner and an already-unscanned file are all upgraded to `unscanned` with the reason, because
// each of them would otherwise claim more than was actually inspected. An infected report is left
// alone: a signature match is never downgraded, and a failed or timed-out engine keeps its own
// status so the two failure kinds stay distinguishable.
func applyArchiveReport(scan *domain.AttachmentScan, archive *archiveInspection) bool {
	if archive == nil {
		return false
	}
	if archive.stats != nil {
		scan.Scan.Archive = archive.stats
	}
	if archive.note == "" {
		return false
	}
	switch scan.Scan.Status {
	case domain.ScanStatusClean, domain.ScanStatusDisabled, domain.ScanStatusUnscanned:
		scan.Scan.Status = domain.ScanStatusUnscanned
		scan.Scan.Detail = "the archive was not fully inspected: " + archive.note
		return true
	default:
		return false
	}
}

// quarantineEntries builds the quarantine records for every infected attachment.
func quarantineEntries(runID string, attachments []domain.AttachmentScan,
	now domain.Timestamp) []domain.QuarantineEntry {
	entries := make([]domain.QuarantineEntry, 0)
	for _, attachment := range attachments {
		if attachment.Status != contract.ManifestEntryStatusQuarantined {
			continue
		}
		entries = append(entries, domain.QuarantineEntry{
			AttachmentID:             attachment.ID,
			RunID:                    runID,
			Path:                     attachment.Path,
			Reason:                   domain.QuarantineReasonMalware,
			Detection:                attachment.Scan.Detection,
			ContentDigest:            attachment.ContentDigest,
			SizeBytes:                attachment.SizeBytes,
			DetectedType:             attachment.DetectedType,
			QuarantinedAt:            now.UTC(),
			ExpiresAt:                now.UTC().Add(domain.QuarantineRetention),
			OriginalSignatureVersion: attachment.Scan.SignatureVersion,
		})
	}
	return entries
}

// isKnownExportFormat reports whether the format is a declared export format.
func isKnownExportFormat(format domain.ExportFormat) bool {
	for _, candidate := range contract.ExportFormatValues {
		if candidate == format {
			return true
		}
	}
	return false
}

// stableRedactionReason maps a refusal error to a stable audit reason.
func stableRedactionReason(err error) string {
	var authErr *app.AuthError
	if errors.As(err, &authErr) {
		switch authErr.Code {
		case app.AuthCodeDependencyUnavailable:
			return "scanner_unavailable"
		case app.AuthCodePayloadTooLarge:
			return "attachment_budget_exceeded"
		case app.AuthCodeValidationFailed:
			return "attachment_invalid"
		case app.AuthCodePreconditionFailed:
			return "precondition_failed"
		}
	}
	if errors.Is(err, domain.ErrScanUnavailable) {
		return "scanner_unavailable"
	}
	return "redaction_failed"
}

// requireQuarantineRead checks the caller is an Owner or Administrator.
func (s *Service) requireQuarantineRead(actor app.Actor) error {
	if actor.Principal.ID == "" || !actor.Can(domain.PermissionEvidenceRead) {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot read quarantine reports")
	}
	if actor.Role != domain.RoleOwner && actor.Role != domain.RoleAdmin {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"only an Owner or Administrator may read quarantine reports")
	}
	return nil
}

// requireOwner checks the caller is an Owner.
func (s *Service) requireOwner(actor app.Actor) error {
	if actor.Principal.ID == "" || actor.Role != domain.RoleOwner {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"only an Owner may release a quarantined attachment")
	}
	return nil
}

// recordRedactionRejection audits a refused redaction preparation.
func (s *Service) recordRedactionRejection(ctx context.Context, actor app.Actor,
	snapshotID domain.EvidenceSnapshotID, reason string) {
	detail := map[string]any{
		"snapshot_id": snapshotID,
		"reason":      reason,
	}
	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceRedactionRefused,
		contract.AuditOutcomeFailure, nil, detail); err != nil {
		s.logger.Warn("evidence redaction rejection audit failed",
			slog.String("reason", reason), slog.String("error", err.Error()))
	}
}
