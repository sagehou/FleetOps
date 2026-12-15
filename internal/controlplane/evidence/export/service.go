package export

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/redaction"
)

// RangeError reports a syntactically valid but unsatisfiable byte range.
type RangeError struct {
	Size int64
}

// Error implements error.
func (e *RangeError) Error() string { return "the requested byte range is not satisfiable" }

// replayError carries the original export out of a conflicted insert.
type replayError struct {
	export domain.Export
}

// Error implements error.
func (e *replayError) Error() string { return "the export request was already accepted" }

// Enqueue persists one export job before acknowledging it.
func (s *Service) Enqueue(ctx context.Context, actor app.Actor,
	request app.ExportRequest) (app.ExportJobResult, error) {
	if err := s.requireExport(actor); err != nil {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return app.ExportJobResult{}, err
	}
	request.IdempotencyKey = strings.TrimSpace(request.IdempotencyKey)
	if request.IdempotencyKey == "" {
		return app.ExportJobResult{}, app.NewAuthError(app.AuthCodeIdempotencyKeyRequired,
			"an Idempotency-Key is required to create an export")
	}
	if err := validateRequest(&request, s.limits); err != nil {
		return app.ExportJobResult{}, err
	}
	requestHash, err := canonicalRequestHash(request)
	if err != nil {
		return app.ExportJobResult{}, fmt.Errorf("export: hash request: %w", err)
	}
	snapshot, err := s.snapshots.Get(ctx, actor, request.SnapshotID)
	if err != nil {
		return app.ExportJobResult{}, err
	}
	if !s.snapshotVisible(ctx, actor, snapshot) {
		// The evidence service already enforces this rule. Re-checking here is deliberate: the
		// export package is a second disclosure path, and a scope bug in one service must not be
		// enough to disclose the snapshot through this one.
		s.recordDenial(ctx, actor, "scope_not_granted")
		return app.ExportJobResult{}, permissionDenied(
			"the evidence snapshot is outside the caller's resource scope")
	}
	existing, err := s.store.Exports().GetExportByIdempotency(ctx, actor.Principal.Kind,
		actor.Principal.ID, request.IdempotencyKey)
	switch {
	case err == nil:
		return replayOrConflict(existing, requestHash)
	case !errors.Is(err, persistence.ErrNotFound):
		return app.ExportJobResult{}, fmt.Errorf("export: read idempotency binding: %w", err)
	}
	estimated := int64(0)
	for _, document := range request.Documents {
		estimated += int64(len(document.Content))
	}
	for _, attachment := range request.Attachments {
		estimated += int64(len(attachment.Content))
	}
	if estimated > s.limits.MaxPackageBytes {
		return app.ExportJobResult{}, packageTooLarge(
			"the estimated export exceeds the package size limit")
	}
	if err := s.ensureFreeSpace(estimated); err != nil {
		return app.ExportJobResult{}, err
	}
	exportID, err := s.newID()
	if err != nil {
		return app.ExportJobResult{}, fmt.Errorf("export: generate id: %w", err)
	}
	collectionPass, _, err := s.stage(request, exportID)
	if err != nil {
		return app.ExportJobResult{}, err
	}
	discardStaging := true
	defer func() {
		if discardStaging {
			if removeErr := s.storage.DeleteStaging(exportID); removeErr != nil {
				s.logger.Warn("export staging could not be discarded",
					slog.String("export_id", exportID), slog.String("error", removeErr.Error()))
			}
		}
	}()
	now := s.now()
	export, err := domain.NewExport(exportID, request.Format, snapshot.Scope, snapshot.CutoffAt,
		actor.Principal, now)
	if err != nil {
		return app.ExportJobResult{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the export request is invalid")
	}
	taskID := snapshot.TaskID
	export.TaskID = &taskID
	if snapshot.PlanID != nil {
		planID := *snapshot.PlanID
		export.PlanID = &planID
	}
	snapshotID := request.SnapshotID
	export.SnapshotID = &snapshotID
	export.Redaction.Profile = request.Profile
	export.AllowUnscanned = request.AllowUnscanned
	export.IdempotencyKey = request.IdempotencyKey
	export.RequestHash = requestHash
	export.ReservedBytes = estimated
	export.StagingKey = exportID
	export.CreatorAuthorization = authorizationFromActor(actor)
	if actor.Principal.IsAgent() {
		agentID := actor.Principal.ID
		export.CreatedByAgentID = &agentID
	}
	export.CreatorAuthorization.Transport = domain.TransportScheduler
	if err := export.Admit(now); err != nil {
		return app.ExportJobResult{}, fmt.Errorf("export: admit request: %w", err)
	}
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		quota, err := repos.Exports().CountExportQuota(ctx, persistence.ExportQuotaQuery{
			CreatorKind: actor.Principal.Kind,
			CreatorID:   actor.Principal.ID,
			DayStart:    utcDayStart(now),
			Now:         now,
		})
		if err != nil {
			return err
		}
		if quota.UserQueued >= s.limits.UserQueue || quota.InstanceQueued >= s.limits.InstanceQueue {
			return quotaError("the export queue is full")
		}
		if quota.UserCreatedToday >= s.limits.DailyPerUser {
			return quotaError("the daily export limit has been reached")
		}
		if quota.UserReservedBytes+estimated > s.limits.UserStorageBytes ||
			quota.InstanceReserved+estimated > s.limits.InstanceStorageBytes {
			return packageTooLarge("the export storage quota would be exceeded")
		}
		if err := repos.Exports().CreateExport(ctx, *export); err != nil {
			if errors.Is(err, persistence.ErrConflict) {
				existing, getErr := repos.Exports().GetExportByIdempotency(ctx,
					actor.Principal.Kind, actor.Principal.ID, request.IdempotencyKey)
				if getErr == nil {
					return &replayError{export: existing}
				}
				if !errors.Is(getErr, persistence.ErrNotFound) {
					return getErr
				}
			}
			return err
		}
		return s.recordAuditTx(ctx, repos, actor, domain.AuditActionEvidenceExportRequested,
			contract.AuditOutcomeSuccess, *export, map[string]any{
				"export_id":         export.ID,
				"snapshot_id":       request.SnapshotID,
				"task_id":           snapshot.TaskID,
				"format":            string(export.Format),
				"profile":           string(export.Redaction.Profile),
				"document_count":    len(request.Documents),
				"attachment_count":  len(request.Attachments),
				"estimated_bytes":   estimated,
				"collection_pass":   collectionPass.Stage,
				"collection_fields": collectionPass.RedactedFieldCount,
			})
	})
	if err != nil {
		var replay *replayError
		if errors.As(err, &replay) {
			return replayOrConflict(replay.export, requestHash)
		}
		return app.ExportJobResult{}, err
	}
	discardStaging = false
	return app.ExportJobResult{Export: *export}, nil
}

// replayOrConflict returns the original job or reports a reused key with different content.
func replayOrConflict(existing domain.Export, requestHash string) (app.ExportJobResult, error) {
	if existing.RequestHash != "" && existing.RequestHash != requestHash {
		return app.ExportJobResult{}, app.NewAuthError(app.AuthCodeIdempotencyConflict,
			"the idempotency key was already used for a different export request")
	}
	return app.ExportJobResult{Export: existing, Replayed: true}, nil
}

// stage runs the collection pass and writes the derived copy and attachments to private staging.
func (s *Service) stage(request app.ExportRequest,
	exportID string) (domain.RedactionPass, int64, error) {
	pipeline, err := redaction.New(redaction.Config{Clock: s.clock})
	if err != nil {
		return domain.RedactionPass{}, 0, fmt.Errorf("export: build redaction pipeline: %w", err)
	}
	collection, err := pipeline.CollectionStage(request.Profile, request.Documents)
	if err != nil {
		return domain.RedactionPass{}, 0, app.NewAuthError(app.AuthCodeValidationFailed,
			"the evidence documents cannot be staged")
	}
	derived := collection.DerivedDocuments()
	stagedAttachments := make([]stagedAttachmentInput, 0, len(request.Attachments))
	total := int64(0)
	for _, document := range derived {
		total += int64(len(document.Content))
	}
	for _, attachment := range request.Attachments {
		stagedAttachments = append(stagedAttachments, stagedAttachmentInput{
			Path: attachment.Path, DeclaredType: attachment.DeclaredType,
			Content: attachment.Content,
		})
		total += int64(len(attachment.Content))
	}
	if _, err := s.storage.Stage(exportID, request.SnapshotID, request.Format, request.Profile,
		request.AllowUnscanned, collection.Pass, derived, stagedAttachments, s.now()); err != nil {
		code := classifyStorageError(err)
		if code == domain.ExportFailureStorageFull || code == domain.ExportFailurePackageTooBig {
			return domain.RedactionPass{}, 0, packageTooLarge(
				"the export input could not be stored because the package limit or free space was reached")
		}
		return domain.RedactionPass{}, 0, fmt.Errorf("export: stage request: %w", err)
	}
	return collection.Pass, total, nil
}

// GetExport returns one export after re-authorizing the snapshot it packages.
func (s *Service) GetExport(ctx context.Context, actor app.Actor,
	id domain.ExportID) (domain.Export, error) {
	if err := s.requireRead(actor); err != nil {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return domain.Export{}, err
	}
	if strings.TrimSpace(id) == "" {
		return domain.Export{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"an export id is required")
	}
	export, err := s.store.Exports().GetExport(ctx, id)
	if err != nil {
		return domain.Export{}, mapExportStoreError(err)
	}
	if err := s.authorizeSnapshot(ctx, actor, export); err != nil {
		return domain.Export{}, err
	}
	return export, nil
}

// ReadManifest returns the immutable manifest, which survives artifact cleanup.
func (s *Service) ReadManifest(ctx context.Context, actor app.Actor,
	id domain.ExportID) (domain.EvidenceManifest, error) {
	if _, err := s.GetExport(ctx, actor, id); err != nil {
		return domain.EvidenceManifest{}, err
	}
	manifest, err := s.store.Exports().GetExportManifest(ctx, id)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.EvidenceManifest{}, app.NewAuthError(app.AuthCodeNotFound,
				"the export has no sealed manifest yet")
		}
		return domain.EvidenceManifest{}, fmt.Errorf("export: read manifest: %w", err)
	}
	return manifest, nil
}

// ListExports returns one scope-filtered page.
func (s *Service) ListExports(ctx context.Context, actor app.Actor, filter app.ExportFilter,
	page app.PageRequest) (app.ListResult[domain.Export], error) {
	if err := s.requireRead(actor); err != nil {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return app.ListResult[domain.Export]{}, err
	}
	for _, status := range filter.Statuses {
		if !contract.ExportLifecycleIsKnown(status) {
			return app.ListResult[domain.Export]{}, app.NewAuthError(app.AuthCodeValidationFailed,
				"the status filter contains an undeclared value")
		}
	}
	storeFilter := persistence.ExportFilter{
		Statuses:  filter.Statuses,
		TaskID:    filter.TaskID,
		LegalHold: filter.LegalHold,
		From:      filter.From,
		To:        filter.To,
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
	result, err := s.store.Exports().ListExports(ctx, storeFilter, persistence.Page{
		Cursor: page.Cursor, Limit: page.Limit,
	})
	if err != nil {
		if errors.Is(err, persistence.ErrEmptyPage) {
			return app.ListResult[domain.Export]{}, app.NewAuthError(app.AuthCodeValidationFailed,
				"the page cursor is invalid")
		}
		return app.ListResult[domain.Export]{}, fmt.Errorf("export: list: %w", err)
	}
	if result.PartiallyVisible > 0 {
		s.recordDenial(ctx, actor, "scope_not_granted")
		return app.ListResult[domain.Export]{}, permissionDenied(
			"an export is only partly covered by the caller's resource scope")
	}
	return app.ListResult[domain.Export]{
		Items: result.Items,
		Page: app.Page{
			NextCursor: result.NextCursor,
			HasMore:    result.HasMore,
			Limit:      page.Limit,
		},
	}, nil
}

// CancelExport stops a queued job immediately or a running job at a checkpoint.
func (s *Service) CancelExport(ctx context.Context, actor app.Actor, id domain.ExportID,
	reason string) (domain.Export, error) {
	if err := s.requireExport(actor); err != nil {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return domain.Export{}, err
	}
	export, err := s.store.Exports().GetExport(ctx, id)
	if err != nil {
		return domain.Export{}, mapExportStoreError(err)
	}
	if err := s.authorizeSnapshot(ctx, actor, export); err != nil {
		return domain.Export{}, err
	}
	if !s.canManage(actor, export) {
		s.recordDenial(ctx, actor, "not_export_owner")
		return domain.Export{}, permissionDenied("the caller cannot cancel this export")
	}
	now := s.now()
	if export.Status() == contract.ExportStatusCancelled {
		return export, nil
	}
	if export.IsTerminal() {
		return domain.Export{}, app.NewAuthError(app.AuthCodePreconditionFailed,
			"the export is already terminal and cannot be cancelled")
	}
	reason = boundText(reason, 512)
	if reason == "" {
		reason = "cancelled by operator"
	}
	previous := export.Status()
	expectedAttempt := export.Attempt
	expectedLease := export.LeaseOwner
	export.RequestCancel(reason, now)
	switch previous {
	case contract.ExportStatusQueued:
		if err := export.Cancel(now); err != nil {
			return domain.Export{}, fmt.Errorf("export: cancel queued job: %w", err)
		}
		if err := s.persistCancel(ctx, actor, export, previous, expectedAttempt, expectedLease, now); err != nil {
			return domain.Export{}, err
		}
		return export, nil
	case contract.ExportStatusPreparing, contract.ExportStatusPackaging:
		// The worker observes cancel_requested_at at its next checkpoint. If no live lease
		// exists, the sweeper performs the checkpoint itself.
		if !export.LeaseLive(now) {
			if err := export.Cancel(now); err != nil {
				return domain.Export{}, fmt.Errorf("export: cancel unleased job: %w", err)
			}
			if err := s.persistCancel(ctx, actor, export, previous, expectedAttempt, expectedLease, now); err != nil {
				return domain.Export{}, err
			}
			return export, nil
		}
		if err := s.persistCancelRequest(ctx, actor, export, previous, now); err != nil {
			return domain.Export{}, err
		}
		return export, nil
	default:
		return domain.Export{}, app.NewAuthError(app.AuthCodePreconditionFailed,
			"a sealed export is deleted, not cancelled")
	}
}

// persistCancel stores one terminal cancellation and schedules staging cleanup.
func (s *Service) persistCancel(ctx context.Context, actor app.Actor, export domain.Export,
	previous domain.ExportStatus, expectedAttempt int, expectedLease string,
	now domain.Timestamp) error {
	return s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Exports().UpdateExport(ctx, export, previous,
			expectedAttempt, expectedLease, now); err != nil {
			return err
		}
		if expectedAttempt > 0 {
			if err := repos.Exports().FinishExportAttempt(ctx, export.ID, expectedAttempt,
				"cancelled", "cancelled", now); err != nil && !errors.Is(err, persistence.ErrNotFound) {
				return err
			}
		}
		if err := s.enqueueCleanupTx(ctx, repos, export.ID, persistence.ExportCleanupStaging, now); err != nil {
			return err
		}
		return s.recordAuditTx(ctx, repos, actor, domain.AuditActionEvidenceExportCancelled,
			contract.AuditOutcomeSuccess, export, map[string]any{
				"export_id": export.ID, "phase": string(export.Phase()),
				"reason": reasonOrEmpty(export.CancelReason),
			})
	})
}

// persistCancelRequest stores a cancellation request without changing the state.
func (s *Service) persistCancelRequest(ctx context.Context, actor app.Actor,
	export domain.Export, previous domain.ExportStatus, now domain.Timestamp) error {
	return s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Exports().UpdateExport(ctx, export, previous,
			export.Attempt, export.LeaseOwner, now); err != nil {
			return err
		}
		return s.recordAuditTx(ctx, repos, actor, domain.AuditActionEvidenceExportCancelRequested,
			contract.AuditOutcomeSuccess, export, map[string]any{
				"export_id": export.ID, "cancel_requested": true,
				"reason": reasonOrEmpty(export.CancelReason),
			})
	})
}

// DeleteExport revokes access immediately and schedules physical cleanup.
func (s *Service) DeleteExport(ctx context.Context, actor app.Actor, id domain.ExportID,
	reason string) (domain.Export, error) {
	if err := s.requireExport(actor); err != nil {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return domain.Export{}, err
	}
	if actor.Principal.IsAgent() {
		s.recordDenial(ctx, actor, "agent_delete_denied")
		return domain.Export{}, permissionDenied("an Agent cannot delete an export")
	}
	export, err := s.store.Exports().GetExport(ctx, id)
	if err != nil {
		return domain.Export{}, mapExportStoreError(err)
	}
	if err := s.authorizeSnapshot(ctx, actor, export); err != nil {
		return domain.Export{}, err
	}
	if !s.canManage(actor, export) {
		s.recordDenial(ctx, actor, "not_export_owner")
		return domain.Export{}, permissionDenied("the caller cannot delete this export")
	}
	if export.Hold.Active || export.Status() == contract.ExportStatusHeld {
		return domain.Export{}, app.NewAuthError(app.AuthCodePreconditionFailed,
			"an export under Legal Hold is not deleted")
	}
	now := s.now()
	if export.DeletedAt != nil {
		return export, nil
	}
	reason = boundText(reason, 512)
	if reason == "" {
		reason = "deleted by operator"
	}
	previous := export.Status()
	expectedAttempt := export.Attempt
	expectedLease := export.LeaseOwner
	export.MarkDeleted(now)
	switch previous {
	case contract.ExportStatusQueued:
		export.RequestCancel(reason, now)
		if err := export.Cancel(now); err != nil {
			return domain.Export{}, fmt.Errorf("export: delete queued job: %w", err)
		}
	case contract.ExportStatusPreparing, contract.ExportStatusPackaging:
		export.RequestCancel(reason, now)
		if !export.LeaseLive(now) {
			if err := export.Cancel(now); err != nil {
				return domain.Export{}, fmt.Errorf("export: delete unleased job: %w", err)
			}
		}
	default:
		// A sealed or terminal export keeps its lifecycle state; MarkDeleted is the only
		// change and access is revoked by that field.
	}
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Exports().UpdateExport(ctx, export, previous,
			expectedAttempt, expectedLease, now); err != nil {
			return err
		}
		if err := s.enqueueCleanupTx(ctx, repos, export.ID, persistence.ExportCleanupStaging, now); err != nil {
			return err
		}
		if export.Integrity != nil {
			if err := s.enqueueCleanupTx(ctx, repos, export.ID, persistence.ExportCleanupArtifact, now); err != nil {
				return err
			}
		}
		return s.recordAuditTx(ctx, repos, actor, domain.AuditActionEvidenceExportDeleted,
			contract.AuditOutcomeSuccess, export, map[string]any{
				"export_id": export.ID, "reason": reason,
			})
	})
	if err != nil {
		return domain.Export{}, fmt.Errorf("export: delete: %w", err)
	}
	return export, nil
}

// OpenDownload re-checks authorization and returns one verified artifact stream.
func (s *Service) OpenDownload(ctx context.Context, actor app.Actor, id domain.ExportID,
	request app.ExportDownloadRequest) (app.ExportDownload, error) {
	if err := s.requireExport(actor); err != nil {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return app.ExportDownload{}, err
	}
	export, err := s.store.Exports().GetExport(ctx, id)
	if err != nil {
		return app.ExportDownload{}, mapExportStoreError(err)
	}
	if err := s.authorizeSnapshot(ctx, actor, export); err != nil {
		return app.ExportDownload{}, err
	}
	if actor.Principal.IsAgent() && export.Format == contract.ExportFormatAES256Zip {
		s.recordDenial(ctx, actor, "aes_format_agent_denied")
		return app.ExportDownload{}, permissionDenied("an Agent cannot receive the AES-256 package")
	}
	now := s.now()
	if export.DeletedAt != nil || export.ArtifactDeletedAt != nil {
		return app.ExportDownload{}, app.NewAuthError(app.AuthCodeNotFound,
			"the export artifact is no longer available")
	}
	if !export.Downloadable(now) {
		if export.Status() == contract.ExportStatusExpired || !export.ExpiresAt.After(now) {
			return app.ExportDownload{}, app.NewAuthError(app.AuthCodePreconditionFailed,
				"the export has expired and no new download may start")
		}
		return app.ExportDownload{}, app.NewAuthError(app.AuthCodeConflict,
			"the export is not ready for download")
	}
	if export.Integrity == nil {
		return app.ExportDownload{}, app.NewAuthError(app.AuthCodeInternal,
			"the export has no package integrity record")
	}
	size, err := s.storage.VerifyArtifact(export.StorageKey, export.Integrity.SHA256)
	if err != nil {
		s.logger.Error("export artifact failed verification",
			slog.String("export_id", export.ID), slog.String("error", err.Error()))
		return app.ExportDownload{}, app.NewAuthError(app.AuthCodeInternal,
			"the export artifact failed its integrity check")
	}
	etag := `"` + export.Integrity.SHA256 + `"`
	start, end, partial, rangeErr := parseByteRange(request.Range, request.IfRange, etag, size)
	if rangeErr != nil {
		return app.ExportDownload{}, rangeErr
	}
	file, _, err := s.storage.OpenArtifact(export.StorageKey)
	if err != nil {
		return app.ExportDownload{}, app.NewAuthError(app.AuthCodeInternal,
			"the export artifact could not be opened")
	}
	length := end - start + 1
	reader := &sectionReadCloser{
		reader: io.NewSectionReader(file, start, length), file: file,
	}
	recordID, err := s.newID()
	if err != nil {
		_ = reader.Close()
		return app.ExportDownload{}, fmt.Errorf("export: generate download id: %w", err)
	}
	record := persistence.ExportDownloadRecord{
		ID: recordID, ExportID: export.ID, RequestedBy: actor.Principal,
		RequestedAt: now, Status: "authorized", SHA256: export.Integrity.SHA256,
	}
	if actor.Principal.IsAgent() {
		agentID := actor.Principal.ID
		record.RequestingAgentID = &agentID
	}
	if partial {
		record.RangeStart = &start
		record.RangeEnd = &end
	}
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Exports().RecordExportDownload(ctx, record); err != nil {
			return err
		}
		return s.recordAuditTx(ctx, repos, actor, domain.AuditActionEvidenceExportDownloaded,
			contract.AuditOutcomeSuccess, export, map[string]any{
				"export_id": export.ID, "sha256": export.Integrity.SHA256,
				"range_start": start, "range_end": end, "partial": partial,
			})
	})
	if err != nil {
		_ = reader.Close()
		return app.ExportDownload{}, fmt.Errorf("export: record download: %w", err)
	}
	download := app.ExportDownload{
		Reader: reader, ContentLength: length, ETag: etag,
		SHA256: export.Integrity.SHA256, Format: export.Format,
		FileName: "fleetops-export-" + export.ID + ".zip", Partial: partial,
	}
	if export.ReadyAt != nil {
		download.LastModified = *export.ReadyAt
	} else {
		download.LastModified = export.CreatedAt
	}
	if partial {
		download.ContentRange = fmt.Sprintf("bytes %d-%d/%d", start, end, size)
	}
	return download, nil
}

// VerifyArtifact re-reads the stored package and compares its digest.
func (s *Service) VerifyArtifact(ctx context.Context, actor app.Actor,
	id domain.ExportID) (domain.Export, error) {
	export, err := s.GetExport(ctx, actor, id)
	if err != nil {
		return domain.Export{}, err
	}
	if export.Integrity == nil || export.StorageKey == "" {
		return domain.Export{}, app.NewAuthError(app.AuthCodeNotFound,
			"the export has no artifact to verify")
	}
	if export.ArtifactDeletedAt != nil {
		return domain.Export{}, app.NewAuthError(app.AuthCodeNotFound,
			"the export artifact was cleaned up")
	}
	if _, err := s.storage.VerifyArtifact(export.StorageKey, export.Integrity.SHA256); err != nil {
		return domain.Export{}, app.NewAuthError(app.AuthCodeInternal,
			"the export artifact failed its integrity check")
	}
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		return s.recordAuditTx(ctx, repos, actor, domain.AuditActionEvidenceExportVerified,
			contract.AuditOutcomeSuccess, export, map[string]any{
				"export_id": export.ID, "sha256": export.Integrity.SHA256,
			})
	})
	if err != nil {
		return domain.Export{}, fmt.Errorf("export: audit verification: %w", err)
	}
	return export, nil
}

// sectionReadCloser reads one byte range and closes the underlying file.
type sectionReadCloser struct {
	reader io.Reader
	file   *os.File
}

// Read implements io.Reader.
func (r *sectionReadCloser) Read(p []byte) (int, error) { return r.reader.Read(p) }

// Close implements io.Closer.
func (r *sectionReadCloser) Close() error { return r.file.Close() }

// parseByteRange parses one HTTP byte range, honoring If-Range.
func parseByteRange(raw string, ifRange string, etag string, size int64) (int64, int64, bool, error) {
	if raw == "" {
		return 0, size - 1, false, nil
	}
	if ifRange != "" && !ifRangeMatches(ifRange, etag) {
		return 0, size - 1, false, nil
	}
	if !strings.HasPrefix(raw, "bytes=") || strings.Contains(raw, ",") {
		return 0, 0, false, &RangeError{Size: size}
	}
	value := strings.TrimSpace(strings.TrimPrefix(raw, "bytes="))
	parts := strings.SplitN(value, "-", 2)
	if len(parts) != 2 {
		return 0, 0, false, &RangeError{Size: size}
	}
	var start, end int64
	if parts[0] == "" {
		// Suffix range: the last N bytes.
		suffix, err := parseNonNegative(parts[1])
		if err != nil || suffix <= 0 {
			return 0, 0, false, &RangeError{Size: size}
		}
		if suffix > size {
			suffix = size
		}
		return size - suffix, size - 1, true, nil
	}
	var err error
	start, err = parseNonNegative(parts[0])
	if err != nil {
		return 0, 0, false, &RangeError{Size: size}
	}
	if start >= size {
		return 0, 0, false, &RangeError{Size: size}
	}
	if parts[1] == "" {
		end = size - 1
	} else {
		end, err = parseNonNegative(parts[1])
		if err != nil || end < start {
			return 0, 0, false, &RangeError{Size: size}
		}
		if end >= size {
			end = size - 1
		}
	}
	return start, end, true, nil
}

// ifRangeMatches reports whether the If-Range validator still matches.
func ifRangeMatches(ifRange, etag string) bool {
	if ifRange == etag {
		return true
	}
	if parsed, err := http.ParseTime(ifRange); err == nil {
		_ = parsed
		// This service has no Last-Modified header value to compare here; the artifact ETag is
		// the strong validator the contract publishes. A date validator therefore does not match
		// and the full representation is returned, which is the safe RFC 9110 behaviour.
		return false
	}
	return false
}

// parseNonNegative parses a decimal offset.
func parseNonNegative(raw string) (int64, error) {
	if raw == "" {
		return 0, errors.New("empty offset")
	}
	var value int64
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 0, errors.New("offset is not decimal")
		}
		value = value*10 + int64(r-'0')
		if value < 0 {
			return 0, errors.New("offset overflows")
		}
	}
	return value, nil
}

// authorizeSnapshot re-authorizes the frozen snapshot for one export.
func (s *Service) authorizeSnapshot(ctx context.Context, actor app.Actor,
	export domain.Export) error {
	if export.SnapshotID == nil || *export.SnapshotID == "" {
		return app.NewAuthError(app.AuthCodeInternal,
			"the export has no frozen snapshot binding")
	}
	snapshot, err := s.snapshots.Get(ctx, actor, *export.SnapshotID)
	if err != nil {
		return err
	}
	if !s.snapshotVisible(ctx, actor, snapshot) {
		s.recordDenial(ctx, actor, "scope_not_granted")
		return permissionDenied("the evidence snapshot is outside the caller's resource scope")
	}
	return nil
}

// snapshotVisible applies the all-or-nothing node rule.
func (s *Service) snapshotVisible(ctx context.Context, actor app.Actor,
	snapshot domain.EvidenceSnapshot) bool {
	if actor.HasInstanceScope() {
		return true
	}
	nodes := snapshot.NodeIdentities()
	if len(nodes) == 0 {
		return false
	}
	for _, nodeID := range nodes {
		node, err := s.store.Nodes().GetNode(ctx, nodeID)
		if err != nil {
			return false
		}
		if !domain.ScopeCoversNode(actor.Scopes, nodeID, node.NodeGroupID) {
			return false
		}
	}
	return true
}

// canManage reports whether the caller may cancel or delete the export.
func (s *Service) canManage(actor app.Actor, export domain.Export) bool {
	if actor.Principal.ID != "" && actor.Principal.ID == export.CreatedBy.ID &&
		actor.Principal.Kind == export.CreatedBy.Kind {
		return true
	}
	// An Agent creates an export on behalf of its owning user. The user must be able to cancel or
	// delete that package without being an Owner/Admin; the authorization snapshot records the
	// ceiling under which the Agent acted.
	if actor.Principal.IsHuman() && export.CreatorAuthorization.OwningUserID != nil &&
		actor.Principal.ID == *export.CreatorAuthorization.OwningUserID {
		return true
	}
	return actor.Role == domain.RoleOwner || actor.Role == domain.RoleAdmin
}

// requireExport enforces the export permission and a non-empty resource scope.
func (s *Service) requireExport(actor app.Actor) error {
	if actor.Principal.ID == "" || !actor.Can(domain.PermissionEvidenceExport) {
		return permissionDenied("the account cannot export evidence")
	}
	if actor.NodeScope().Empty() && !actor.HasInstanceScope() {
		return permissionDenied("the account has no resource scope for an export")
	}
	return nil
}

// requireRead enforces the evidence read permission and a non-empty scope.
func (s *Service) requireRead(actor app.Actor) error {
	if actor.Principal.ID == "" || !actor.Can(domain.PermissionEvidenceRead) {
		return permissionDenied("the account cannot read evidence exports")
	}
	if actor.NodeScope().Empty() && !actor.HasInstanceScope() {
		return permissionDenied("the account has no resource scope for an export")
	}
	return nil
}

// recordDenial writes a redacted authz.denied event.
func (s *Service) recordDenial(ctx context.Context, actor app.Actor, reason string) {
	if s.denials == nil {
		return
	}
	if err := s.denials.RecordDenial(ctx, actor, nil, reason); err != nil {
		s.logger.Warn("export denial audit failed",
			slog.String("reason", reason), slog.String("error", err.Error()))
	}
}

// recordAuditTx appends one export audit event inside the caller's transaction.
func (s *Service) recordAuditTx(ctx context.Context, repos persistence.Repositories,
	actor app.Actor, action string, outcome domain.AuditOutcome, export domain.Export,
	detail map[string]any) error {
	eventID, err := s.newID()
	if err != nil {
		return fmt.Errorf("export: generate audit id: %w", err)
	}
	now := s.now()
	auditActor := domain.AuditActor{
		Principal: actor.Principal, PrincipalKind: actor.Principal.Kind,
		OwningUserID: actor.OwningUserID,
	}
	if actor.Principal.IsAgent() {
		agentID := actor.Principal.ID
		auditActor.AgentID = &agentID
	}
	exportID := export.ID
	payload := make(map[string]any, len(detail)+2)
	for key, value := range detail {
		payload[key] = value
	}
	payload["status"] = string(export.Status())
	payload["phase"] = string(export.Phase())
	event := domain.AuditEvent{
		ID:          eventID,
		OccurredAt:  now,
		RecordedAt:  now,
		Action:      action,
		Outcome:     outcome,
		Actor:       auditActor,
		Target:      append([]domain.ResourceScope(nil), export.Scope...),
		ExportID:    &exportID,
		TaskID:      export.TaskID,
		RequestID:   actor.RequestID,
		Transport:   transportOrInternal(actor.Transport),
		Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile:            contract.RedactionProfileStandard,
			RulesApplied:       []contract.RedactionRule{},
			RedactedFields:     []string{},
			RedactedFieldCount: 0,
		},
		Detail: payload,
	}
	if _, err := s.auditTx.RecordTx(ctx, repos, event); err != nil {
		return fmt.Errorf("export: append audit event %s: %w", action, err)
	}
	return nil
}

// enqueueCleanupTx inserts one cleanup job inside the caller's transaction.
func (s *Service) enqueueCleanupTx(ctx context.Context, repos persistence.Repositories,
	exportID domain.ExportID, kind string, next domain.Timestamp) error {
	id, err := s.newID()
	if err != nil {
		return fmt.Errorf("export: generate cleanup id: %w", err)
	}
	now := s.now()
	return repos.Exports().EnqueueExportCleanup(ctx, persistence.ExportCleanupJob{
		ID: id, ExportID: exportID, Kind: kind, NextAttemptAt: next,
		CreatedAt: now, UpdatedAt: now,
	})
}

// authorizationFromActor freezes the authorization facts a durable job carries.
func authorizationFromActor(actor app.Actor) domain.ExportAuthorization {
	return domain.ExportAuthorization{
		Principal:    actor.Principal,
		Role:         actor.Role,
		Permissions:  append([]domain.Permission(nil), actor.Permissions...),
		Scopes:       append([]domain.ResourceScope(nil), actor.Scopes...),
		OwningUserID: actor.OwningUserID,
		Transport:    actor.Transport,
	}
}

// actorFor reconstructs the authorization snapshot for execution.
func actorFor(export domain.Export) app.Actor {
	authorization := export.CreatorAuthorization
	principal := authorization.Principal
	if principal.ID == "" {
		principal = export.CreatedBy
	}
	scopes := authorization.Scopes
	if len(scopes) == 0 {
		scopes = append([]domain.ResourceScope(nil), export.Scope...)
	}
	actor := app.Actor{
		Principal:      principal,
		Role:           authorization.Role,
		Permissions:    append([]domain.Permission(nil), authorization.Permissions...),
		Scopes:         append([]domain.ResourceScope(nil), scopes...),
		OwningUserID:   authorization.OwningUserID,
		Transport:      domain.TransportScheduler,
		GrantsResolved: principal.IsAgent(),
	}
	return actor
}

// ensureFreeSpace refuses a request that would leave less than the configured headroom.
func (s *Service) ensureFreeSpace(estimated int64) error {
	free, err := s.storage.FreeBytes()
	if err != nil {
		return fmt.Errorf("export: read free space: %w", err)
	}
	if free < estimated+s.limits.MinFreeBytes {
		return packageTooLarge("the artifact filesystem does not have enough free space")
	}
	return nil
}

// validateRequest normalizes and validates one export request.
func validateRequest(request *app.ExportRequest, limits Limits) error {
	if request.SnapshotID == "" {
		return validationError("snapshot_id", "a frozen snapshot id is required")
	}
	if !isKnownExportFormat(request.Format) {
		return validationError("format", "a declared export format is required")
	}
	if !domain.IsKnownRedactionProfile(request.Profile) {
		return validationError("profile", "a declared redaction profile is required")
	}
	if len(request.IdempotencyKey) > 128 || strings.ContainsAny(request.IdempotencyKey, "\r\n\t ") {
		return validationError("idempotency_key", "the idempotency key is invalid")
	}
	if len(request.Documents) > limits.MaxDocuments {
		return packageTooLarge("the export contains too many documents")
	}
	if len(request.Attachments) > limits.MaxAttachments {
		return packageTooLarge("the export contains too many attachments")
	}
	seen := make(map[string]struct{}, len(request.Documents)+len(request.Attachments))
	total := int64(0)
	for index := range request.Documents {
		document := &request.Documents[index]
		if err := domain.ValidateAttachmentPath(document.Name); err != nil {
			return validationError("documents", "an evidence document path is invalid")
		}
		if err := validatePackageName(document.Name); err != nil {
			return validationError("documents", "an evidence document path is reserved")
		}
		key := strings.ToLower(document.Name)
		if _, duplicate := seen[key]; duplicate {
			return validationError("documents", "an evidence document path is repeated")
		}
		seen[key] = struct{}{}
		if document.Metadata.Name == "" {
			document.Metadata.Name = document.Name
		}
		if document.Metadata.SizeBytes == 0 {
			document.Metadata.SizeBytes = int64(len(document.Content))
		}
		if document.Metadata.SizeBytes != int64(len(document.Content)) {
			return validationError("documents", "an evidence document size does not match its content")
		}
		if err := document.Metadata.Validate(); err != nil {
			return validationError("documents", "an evidence document metadata is invalid")
		}
		if int64(len(document.Content)) > limits.MaxDocumentBytes {
			return packageTooLarge("an evidence document exceeds the per-document limit")
		}
		total += int64(len(document.Content))
	}
	for index := range request.Attachments {
		attachment := &request.Attachments[index]
		if strings.TrimSpace(attachment.ID) == "" {
			return validationError("attachments", "an attachment id is required")
		}
		if err := domain.ValidateAttachmentPath(attachment.Path); err != nil {
			return validationError("attachments", "an attachment path is invalid")
		}
		if err := validatePackageName(attachment.Path); err != nil {
			return validationError("attachments", "an attachment path is reserved")
		}
		key := strings.ToLower(attachment.Path)
		if _, duplicate := seen[key]; duplicate {
			return validationError("attachments", "an attachment path is repeated")
		}
		seen[key] = struct{}{}
		if strings.TrimSpace(attachment.DeclaredType) == "" {
			return validationError("attachments", "an attachment declared type is required")
		}
		if len(attachment.Content) == 0 {
			return validationError("attachments", "an attachment requires content")
		}
		if int64(len(attachment.Content)) > redaction.MaxAttachmentBytes {
			return packageTooLarge("an attachment exceeds the per-file limit")
		}
		if attachment.Kind != "" && attachment.Kind != string(redaction.AttachmentKindRegular) {
			return validationError("attachments", "only a regular file may be an attachment")
		}
		total += int64(len(attachment.Content))
	}
	if total > limits.MaxPackageBytes {
		return packageTooLarge("the export exceeds the package size limit")
	}
	return nil
}

// canonicalRequestHash covers every input that changes the package.
func canonicalRequestHash(request app.ExportRequest) (string, error) {
	type hashDocument struct {
		Name     string                    `json:"name"`
		SHA256   string                    `json:"sha256"`
		Metadata domain.AttachmentMetadata `json:"metadata"`
	}
	type hashAttachment struct {
		ID           string `json:"id"`
		Path         string `json:"path"`
		DeclaredType string `json:"declared_type"`
		Kind         string `json:"kind,omitempty"`
		SHA256       string `json:"sha256"`
	}
	documents := make([]hashDocument, 0, len(request.Documents))
	for _, document := range request.Documents {
		documents = append(documents, hashDocument{
			Name: document.Name, SHA256: digestBytes(document.Content), Metadata: document.Metadata,
		})
	}
	sort.Slice(documents, func(i, j int) bool { return documents[i].Name < documents[j].Name })
	attachments := make([]hashAttachment, 0, len(request.Attachments))
	for _, attachment := range request.Attachments {
		attachments = append(attachments, hashAttachment{
			ID: attachment.ID, Path: attachment.Path, DeclaredType: attachment.DeclaredType,
			Kind: attachment.Kind, SHA256: digestBytes(attachment.Content),
		})
	}
	sort.Slice(attachments, func(i, j int) bool { return attachments[i].Path < attachments[j].Path })
	document := struct {
		SnapshotID     string           `json:"snapshot_id"`
		Format         string           `json:"format"`
		Profile        string           `json:"profile"`
		AllowUnscanned bool             `json:"allow_unscanned"`
		Documents      []hashDocument   `json:"documents"`
		Attachments    []hashAttachment `json:"attachments"`
	}{
		SnapshotID: request.SnapshotID, Format: string(request.Format),
		Profile: string(request.Profile), AllowUnscanned: request.AllowUnscanned,
		Documents: documents, Attachments: attachments,
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		return "", err
	}
	return digestBytes(encoded), nil
}

// isKnownExportFormat reports whether the format is declared.
func isKnownExportFormat(format domain.ExportFormat) bool {
	for _, candidate := range contract.ExportFormatValues {
		if candidate == format {
			return true
		}
	}
	return false
}

// utcDayStart returns the start of the UTC day containing now.
func utcDayStart(now domain.Timestamp) domain.Timestamp {
	value := now.UTC()
	return time.Date(value.Year(), value.Month(), value.Day(), 0, 0, 0, 0, time.UTC)
}

// mapExportStoreError maps storage sentinels onto stable API problems.
func mapExportStoreError(err error) error {
	switch {
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeNotFound, "the export was not found")
	case errors.Is(err, persistence.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, "the export changed concurrently")
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, "the export is not storable")
	default:
		return fmt.Errorf("export: read export: %w", err)
	}
}

// Stable client failures.
func permissionDenied(detail string) *app.AuthError {
	return app.NewAuthError(app.AuthCodePermissionDenied, detail)
}

func validationError(field, detail string) *app.AuthError {
	err := app.NewAuthError(app.AuthCodeValidationFailed, detail)
	err.Field = field
	return err
}

func quotaError(detail string) *app.AuthError {
	err := app.NewAuthError(app.AuthCodeRateLimited, detail)
	err.RetryAfter = time.Minute
	return err
}

func packageTooLarge(detail string) *app.AuthError {
	return app.NewAuthError(app.AuthCodePayloadTooLarge, detail)
}

// classifyJobError maps an execution failure to a stable stored code and a safe detail.
func classifyJobError(stage domain.ExportFailureCode, err error) (domain.ExportFailureCode, string) {
	var rangeErr *RangeError
	if errors.As(err, &rangeErr) {
		return domain.ExportFailureInternal, "the byte range was refused"
	}
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return domain.ExportFailureInterrupted, "the export job was interrupted"
	case errors.Is(err, ErrPackagingUnavailable):
		return domain.ExportFailurePackagingUnavailable, "the package builder for this format is unavailable"
	case errors.Is(err, ErrArtifactIntegrity), errors.Is(err, domain.ErrEvidenceIntegrity):
		return domain.ExportFailureIntegrity, "the artifact failed its SHA-256 check"
	case errors.Is(err, ErrArtifactTooLarge):
		return domain.ExportFailurePackageTooBig, "the package exceeded the size limit"
	case errors.Is(err, ErrStagingMissing):
		return domain.ExportFailureStaging, "the staged export input is missing"
	case errors.Is(err, ErrStorageFull):
		return domain.ExportFailureStorageFull, "the artifact filesystem is out of space"
	}
	var authErr *app.AuthError
	if errors.As(err, &authErr) {
		switch authErr.Code {
		case app.AuthCodeDependencyUnavailable:
			return domain.ExportFailureScanner, "the malware scanner was unavailable"
		case app.AuthCodePayloadTooLarge:
			return domain.ExportFailurePackageTooBig, "the package exceeded the size limit"
		case app.AuthCodeValidationFailed:
			return domain.ExportFailureRedaction, "the evidence was refused before packaging"
		case app.AuthCodePermissionDenied, app.AuthCodeNotFound:
			return domain.ExportFailurePermission, "the export is no longer authorized"
		case app.AuthCodePreconditionFailed:
			return domain.ExportFailureSnapshot, "the frozen snapshot precondition failed"
		}
	}
	if stage == "" {
		stage = domain.ExportFailureInternal
	}
	return stage, safeFailureDetail(stage)
}

// safeFailureDetail is the operator-facing detail for one stable failure code.
func safeFailureDetail(code domain.ExportFailureCode) string {
	switch code {
	case domain.ExportFailureRedaction:
		return "the redaction pass failed"
	case domain.ExportFailurePackaging:
		return "the package could not be built"
	case domain.ExportFailureStorageWrite:
		return "the package could not be stored"
	case domain.ExportFailureSnapshot:
		return "the frozen snapshot could not be verified"
	default:
		return "the export job failed"
	}
}

// boundText keeps a reason within its column bound.
func boundText(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

// reasonOrEmpty returns the stored cancel reason.
func reasonOrEmpty(reason string) string { return boundText(reason, 512) }

// transportOrInternal defaults an empty transport for an internal worker.
func transportOrInternal(transport domain.TransportKind) domain.TransportKind {
	if transport == "" {
		return domain.TransportInternal
	}
	return transport
}

// systemActor is the attribution for scheduler-driven transitions.
func systemExportActor() app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindService, ID: "export_jobs"},
		Transport: domain.TransportScheduler,
	}
}
