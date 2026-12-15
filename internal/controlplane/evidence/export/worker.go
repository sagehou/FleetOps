package export

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// exportWorkerID is the worker identity recorded in the attempt ledger. The Control Plane is a
// single process with one writer, so a stable identity is enough; an attempt number, not a worker
// name, is what protects against a replaced claim.
const exportWorkerID = "export-worker"

// errExecutionFreeSpace distinguishes a filesystem that ran out of room from the storage quota
// counters; the two failures have different operator responses.
var errExecutionFreeSpace = errors.New("export staging has insufficient free space")

// processOne claims and executes at most one queued export.
func (s *Service) processOne(ctx context.Context) {
	if ctx == nil || ctx.Err() != nil {
		return
	}
	now := s.now()
	claimed, found, err := s.store.Exports().ClaimNextExport(ctx, persistence.ExportClaim{
		WorkerID:          exportWorkerID,
		Now:               now,
		LeaseExpiresAt:    now.Add(s.jobLease),
		MaxInstanceActive: s.limits.InstanceConcurrent,
		MaxUserActive:     s.limits.UserConcurrent,
	})
	if err != nil {
		s.logger.Warn("export claim failed", slog.String("error", err.Error()))
		return
	}
	if !found {
		return
	}
	s.executeClaimed(ctx, claimed)
}

// executeClaimed runs one claimed job through preparation, packaging and sealing.
func (s *Service) executeClaimed(ctx context.Context, export domain.Export) {
	defer func() {
		if recovered := recover(); recovered != nil {
			s.logger.Error("export worker panicked",
				slog.String("export_id", export.ID), slog.Any("panic", recovered))
			s.failJob(context.Background(), export, domain.ExportFailureInternal,
				"the export worker panicked", domain.ExportFailureInternal, "")
		}
	}()
	actor := actorFor(export)
	if err := s.requireExport(actor); err != nil {
		s.failJob(ctx, export, domain.ExportFailurePermission,
			"the export is no longer authorized", domain.ExportFailurePermission, "")
		return
	}
	now := s.now()
	if err := export.Begin(exportWorkerID, s.jobLease, now); err != nil {
		// A claim that lost its status (for example to an immediate cancellation) is not a
		// failure: reload and let the queue state decide.
		current, reloadErr := s.store.Exports().GetExport(ctx, export.ID)
		if reloadErr == nil && current.IsTerminal() {
			return
		}
		s.failJob(ctx, export, domain.ExportFailureInternal,
			"the export claim could not start", domain.ExportFailureInternal, "")
		return
	}
	leaseOwner := export.LeaseOwner
	if err := s.persistTransition(ctx, actor, export, contract.ExportStatusQueued, leaseOwner,
		domain.AuditActionEvidenceExportStarted, map[string]any{
			"export_id": export.ID, "attempt": export.Attempt,
		}); err != nil {
		s.logger.Warn("export start could not be recorded",
			slog.String("export_id", export.ID), slog.String("error", err.Error()))
		return
	}
	snapshot, err := s.snapshots.Verify(ctx, actor, *export.SnapshotID)
	if err != nil {
		s.failJob(ctx, export, domain.ExportFailureSnapshot,
			"the frozen snapshot could not be verified", domain.ExportFailureSnapshot, "")
		return
	}
	if !s.snapshotVisible(ctx, actor, snapshot) {
		s.failJob(ctx, export, domain.ExportFailurePermission,
			"the frozen snapshot is no longer in scope", domain.ExportFailurePermission, "")
		return
	}
	staging, err := s.storage.LoadStaging(export.ID)
	if err != nil {
		s.failJob(ctx, export, domain.ExportFailureStaging,
			"the staged export input is missing or damaged", domain.ExportFailureStaging, "")
		return
	}
	if err := s.checkExecutionQuota(ctx, export); err != nil {
		if errors.Is(err, errExecutionFreeSpace) {
			s.failJob(ctx, export, domain.ExportFailureStorageFull,
				"the export filesystem no longer has enough free space",
				domain.ExportFailureStorageFull, "")
		} else {
			s.failJob(ctx, export, domain.ExportFailureQuota,
				"the export quota is no longer satisfied", domain.ExportFailureQuota, "")
		}
		return
	}
	if s.cancelCheckpoint(ctx, &export) {
		return
	}
	if err := s.renewLease(ctx, &export); err != nil {
		s.failJob(ctx, export, domain.ExportFailureInterrupted,
			"the export lease could not be renewed", domain.ExportFailureInterrupted, "")
		return
	}
	request := app.EvidenceRedactionRequest{
		SnapshotID:     *export.SnapshotID,
		Format:         export.Format,
		Profile:        export.Redaction.Profile,
		AllowUnscanned: export.AllowUnscanned,
		CollectionPass: staging.CollectionPass,
		Documents:      staging.Documents,
		Attachments:    stagingAttachments(staging.Attachments),
	}
	result, err := s.redaction.PrepareRedaction(ctx, actor, request)
	if err != nil {
		code, detail := classifyJobError(domain.ExportFailureRedaction, err)
		s.failJob(ctx, export, code, detail, domain.ExportFailureRedaction, "")
		return
	}
	runID := result.Run.ID
	export.RedactionRunID = &runID
	if err := s.persistRedactionRun(ctx, export); err != nil {
		s.failJob(ctx, export, domain.ExportFailureInternal,
			"the redaction run could not be recorded", domain.ExportFailureInternal, "")
		return
	}
	if s.cancelCheckpoint(ctx, &export) {
		return
	}
	if err := s.renewLease(ctx, &export); err != nil {
		s.failJob(ctx, export, domain.ExportFailureInterrupted,
			"the export lease could not be renewed", domain.ExportFailureInterrupted, "")
		return
	}
	leaseOwner = export.LeaseOwner
	if err := export.MarkPackaging(s.now()); err != nil {
		s.failJob(ctx, export, domain.ExportFailureInternal,
			"the packaging stage could not start", domain.ExportFailureInternal, "")
		return
	}
	if err := s.persistTransition(ctx, actor, export, contract.ExportStatusPreparing, leaseOwner,
		domain.AuditActionEvidenceExportPackaging, map[string]any{
			"export_id": export.ID, "redaction_run_id": runID,
		}); err != nil {
		s.failJob(ctx, export, domain.ExportFailureInternal,
			"the packaging stage could not be recorded", domain.ExportFailureInternal, "")
		return
	}
	if s.cancelCheckpoint(ctx, &export) {
		return
	}
	attachments, err := acceptedAttachments(staging.Attachments, result.Run)
	if err != nil {
		s.failJob(ctx, export, domain.ExportFailureAttachment,
			"an attachment decision is missing", domain.ExportFailureAttachment, "")
		return
	}
	packaged, err := s.packager.Build(ctx, PackageRequest{
		Export: export, Snapshot: snapshot, Run: result.Run,
		Documents: result.DerivedDocuments, Attachments: attachments,
		GeneratedAt: s.now(),
	})
	if err != nil {
		code, detail := classifyJobError(domain.ExportFailurePackaging, err)
		s.failJob(ctx, export, code, detail, domain.ExportFailurePackaging, "")
		return
	}
	if packaged.SHA256 != digestBytes(packaged.Content) ||
		packaged.SizeBytes != int64(len(packaged.Content)) {
		s.failJob(ctx, export, domain.ExportFailureIntegrity,
			"the package builder returned an inconsistent digest", domain.ExportFailureIntegrity, "")
		return
	}
	if int64(len(packaged.Content)) > s.limits.MaxPackageBytes {
		s.failJob(ctx, export, domain.ExportFailurePackageTooBig,
			"the package exceeded the size limit", domain.ExportFailurePackageTooBig, "")
		return
	}
	if s.cancelCheckpoint(ctx, &export) {
		return
	}
	if err := s.renewLease(ctx, &export); err != nil {
		s.failJob(ctx, export, domain.ExportFailureInterrupted,
			"the export lease could not be renewed", domain.ExportFailureInterrupted, "")
		return
	}
	storageKey, err := s.storage.WriteArtifact(export.ID, packaged.Content, packaged.SHA256)
	if err != nil {
		code := classifyStorageError(err)
		detail := safeFailureDetail(code)
		s.failJob(ctx, export, code, detail, code, "")
		return
	}
	if s.cancelCheckpoint(ctx, &export) {
		s.scheduleArtifactCleanup(context.Background(), export.ID, storageKey)
		return
	}
	sealedAt := s.now()
	expiresAt := sealedAt.Add(s.retention)
	leaseOwner = export.LeaseOwner
	export.StorageKey = storageKey
	export.Manifest = &packaged.Manifest
	if err := export.Seal(domain.PackageIntegrity{
		SHA256: packaged.SHA256, SizeBytes: packaged.SizeBytes,
		SidecarSHA256Available: true, RangeRequestsSupported: true,
	}, expiresAt, sealedAt); err != nil {
		s.failJob(ctx, export, domain.ExportFailureInternal,
			"the export could not be sealed", domain.ExportFailureInternal, storageKey)
		return
	}
	if err := s.persistSealed(ctx, actor, export, leaseOwner, packaged.Manifest, sealedAt, expiresAt); err != nil {
		s.failJob(ctx, export, domain.ExportFailureInternal,
			"the sealed export could not be recorded", domain.ExportFailureInternal, storageKey)
		return
	}
	if err := s.storage.DeleteStaging(export.ID); err != nil {
		s.logger.Warn("export staging could not be removed after sealing",
			slog.String("export_id", export.ID), slog.String("error", err.Error()))
	}
}

// checkExecutionQuota re-checks storage and daily limits immediately before generation.
//
// Admission checked them once, but a job may wait in the queue while an operator lowers a limit or
// other jobs consume the shared storage budget. The job's own reservation is included in the
// totals, so the comparison is "strictly above", not "at least".
func (s *Service) checkExecutionQuota(ctx context.Context, export domain.Export) error {
	if export.ReservedBytes > s.limits.MaxPackageBytes {
		return packageTooLarge("the staged export exceeds the package size limit")
	}
	quota, err := s.store.Exports().CountExportQuota(ctx, persistence.ExportQuotaQuery{
		CreatorKind: export.CreatedBy.Kind,
		CreatorID:   export.CreatedBy.ID,
		DayStart:    utcDayStart(s.now()),
		Now:         s.now(),
	})
	if err != nil {
		return err
	}
	if quota.UserActive > s.limits.UserConcurrent ||
		quota.InstanceActive > s.limits.InstanceConcurrent {
		return quotaError("the export concurrency limit is exceeded")
	}
	if quota.UserCreatedToday > s.limits.DailyPerUser {
		return quotaError("the daily export limit is exceeded")
	}
	if quota.UserReservedBytes > s.limits.UserStorageBytes ||
		quota.InstanceReserved > s.limits.InstanceStorageBytes {
		return packageTooLarge("the export storage quota is exceeded")
	}
	if err := s.ensureFreeSpace(export.ReservedBytes); err != nil {
		return fmt.Errorf("%w: %w", errExecutionFreeSpace, err)
	}
	return nil
}

// persistTransition writes one lifecycle change and its audit record atomically.
func (s *Service) persistTransition(ctx context.Context, actor app.Actor, export domain.Export,
	previous domain.ExportStatus, expectedLease string, action string, detail map[string]any) error {
	return s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Exports().UpdateExport(ctx, export, previous, export.Attempt,
			expectedLease, s.now()); err != nil {
			return err
		}
		return s.recordAuditTx(ctx, repos, actor, action, contract.AuditOutcomeSuccess, export, detail)
	})
}

// persistRedactionRun records the #45 run id without changing the lifecycle state.
func (s *Service) persistRedactionRun(ctx context.Context, export domain.Export) error {
	return s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		return repos.Exports().UpdateExport(ctx, export, contract.ExportStatusPreparing,
			export.Attempt, export.LeaseOwner, s.now())
	})
}

// persistSealed writes the ready row, manifest, cleanup jobs and audit record together.
func (s *Service) persistSealed(ctx context.Context, actor app.Actor, export domain.Export,
	expectedLease string, manifest domain.EvidenceManifest, sealedAt, expiresAt domain.Timestamp) error {
	cleanupAt := expiresAt.Add(s.downloadGrace)
	return s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Exports().UpdateExport(ctx, export, contract.ExportStatusPackaging,
			export.Attempt, expectedLease, sealedAt); err != nil {
			return err
		}
		if err := repos.Exports().CreateExportManifest(ctx, manifest); err != nil {
			return err
		}
		if err := repos.Exports().FinishExportAttempt(ctx, export.ID, export.Attempt,
			"succeeded", "", sealedAt); err != nil && !errors.Is(err, persistence.ErrNotFound) {
			return err
		}
		if err := s.enqueueCleanupTx(ctx, repos, export.ID, persistence.ExportCleanupArtifact, cleanupAt); err != nil {
			return err
		}
		if err := s.enqueueCleanupTx(ctx, repos, export.ID, persistence.ExportCleanupStaging, sealedAt); err != nil {
			return err
		}
		return s.recordAuditTx(ctx, repos, actor, domain.AuditActionEvidenceExportSealed,
			contract.AuditOutcomeSuccess, export, map[string]any{
				"export_id": export.ID, "sha256": export.Integrity.SHA256,
				"size_bytes": export.Integrity.SizeBytes, "expires_at": formatInstant(expiresAt),
			})
	})
}

// renewLease extends the job lease at a safe checkpoint.
func (s *Service) renewLease(ctx context.Context, export *domain.Export) error {
	now := s.now()
	expires := now.Add(s.jobLease)
	expectedLease := export.LeaseOwner
	export.LeaseExpiresAt = &expires
	return s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		return repos.Exports().UpdateExport(ctx, *export, export.Status(), export.Attempt,
			expectedLease, now)
	})
}

// cancelCheckpoint reloads the job and performs a requested cancellation at a safe point.
//
// The bool reports whether the worker must stop; an error is logged by the caller's failure path.
func (s *Service) cancelCheckpoint(ctx context.Context, export *domain.Export) bool {
	current, err := s.store.Exports().GetExport(ctx, export.ID)
	if err != nil {
		return true
	}
	if current.IsTerminal() {
		return true
	}
	if ctx.Err() != nil {
		// A graceful stop leaves the claim to expire; the sweeper fails it as interrupted rather
		// than pretending a shutdown produced a cancelled export.
		return true
	}
	if current.CancelRequestedAt == nil {
		return false
	}
	previous := current.Status()
	leaseOwner := current.LeaseOwner
	if err := current.Cancel(s.now()); err != nil {
		return true
	}
	actor := actorFor(*export)
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Exports().UpdateExport(ctx, current, previous, current.Attempt,
			leaseOwner, s.now()); err != nil {
			return err
		}
		if err := repos.Exports().FinishExportAttempt(ctx, current.ID, current.Attempt,
			"cancelled", "cancelled", s.now()); err != nil && !errors.Is(err, persistence.ErrNotFound) {
			return err
		}
		if err := s.enqueueCleanupTx(ctx, repos, current.ID, persistence.ExportCleanupStaging, s.now()); err != nil {
			return err
		}
		return s.recordAuditTx(ctx, repos, actor, domain.AuditActionEvidenceExportCancelled,
			contract.AuditOutcomeSuccess, current, map[string]any{
				"export_id": current.ID, "reason": reasonOrEmpty(current.CancelReason),
			})
	})
	if err != nil {
		s.logger.Warn("export cancellation could not be recorded",
			slog.String("export_id", export.ID), slog.String("error", err.Error()))
	}
	_ = s.storage.DeleteStaging(export.ID)
	return true
}

// failJob records one failed job, its cleanup and its audit event.
func (s *Service) failJob(ctx context.Context, export domain.Export, code domain.ExportFailureCode,
	detail string, defaultStage domain.ExportFailureCode, artifactKey string) {
	if ctx == nil || ctx.Err() != nil {
		ctx = context.Background()
	}
	current, err := s.store.Exports().GetExport(ctx, export.ID)
	if err != nil {
		if !errors.Is(err, persistence.ErrNotFound) {
			s.logger.Warn("failed export could not be reloaded",
				slog.String("export_id", export.ID), slog.String("error", err.Error()))
		}
		return
	}
	if current.IsTerminal() {
		return
	}
	previous := current.Status()
	leaseOwner := current.LeaseOwner
	if artifactKey != "" {
		current.StorageKey = artifactKey
	}
	now := s.now()
	cancelled := false
	if err := current.Fail(code, detail, now); err != nil {
		// A queued job has no failure edge; a queued cancellation is the honest outcome.
		if current.Status() == contract.ExportStatusQueued {
			if cancelErr := current.Cancel(now); cancelErr != nil {
				return
			}
			cancelled = true
		} else {
			return
		}
	}
	actor := systemExportActor()
	action := domain.AuditActionEvidenceExportFailed
	outcome := contract.AuditOutcomeFailure
	attempt := "failed"
	if cancelled {
		action = domain.AuditActionEvidenceExportCancelled
		outcome = contract.AuditOutcomeSuccess
		attempt = "cancelled"
	}
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Exports().UpdateExport(ctx, current, previous, current.Attempt,
			leaseOwner, now); err != nil {
			return err
		}
		if current.Attempt > 0 {
			if err := repos.Exports().FinishExportAttempt(ctx, current.ID, current.Attempt,
				attempt, string(code), now); err != nil &&
				!errors.Is(err, persistence.ErrNotFound) {
				return err
			}
		}
		if err := s.enqueueCleanupTx(ctx, repos, current.ID, persistence.ExportCleanupStaging, now); err != nil {
			return err
		}
		if current.StorageKey != "" {
			if err := s.enqueueCleanupTx(ctx, repos, current.ID, persistence.ExportCleanupArtifact, now); err != nil {
				return err
			}
		}
		return s.recordAuditTx(ctx, repos, actor, action,
			outcome, current, map[string]any{
				"export_id": current.ID, "failure_code": string(code),
				"failure_detail": detail, "stage": string(defaultStage),
			})
	})
	if err != nil {
		s.logger.Warn("export failure could not be recorded",
			slog.String("export_id", export.ID), slog.String("error", err.Error()))
	}
	_ = s.storage.DeleteStaging(export.ID)
}

// scheduleArtifactCleanup schedules a written-but-unsealed package for deletion.
func (s *Service) scheduleArtifactCleanup(ctx context.Context, exportID domain.ExportID, key string) {
	now := s.now()
	err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		current, err := repos.Exports().GetExport(ctx, exportID)
		if err != nil {
			return err
		}
		current.StorageKey = key
		if err := repos.Exports().UpdateExport(ctx, current, current.Status(),
			current.Attempt, current.LeaseOwner, now); err != nil {
			return err
		}
		return s.enqueueCleanupTx(ctx, repos, exportID, persistence.ExportCleanupArtifact, now)
	})
	if err != nil {
		s.logger.Warn("unsealed export artifact could not be scheduled for cleanup",
			slog.String("export_id", exportID), slog.String("error", err.Error()))
	}
}

// stagingAttachments converts staged bytes into the #45 attachment inputs.
func stagingAttachments(staged []appAttachment) []app.EvidenceAttachmentInput {
	inputs := make([]app.EvidenceAttachmentInput, 0, len(staged))
	for index, attachment := range staged {
		inputs = append(inputs, app.EvidenceAttachmentInput{
			ID:           fmt.Sprintf("a-%04d", index+1),
			Path:         attachment.Path,
			DeclaredType: attachment.DeclaredType,
			SizeBytes:    int64(len(attachment.Content)),
			Content:      attachment.Content,
		})
	}
	return inputs
}

// acceptedAttachments pairs the #45 decisions with the staged bytes.
func acceptedAttachments(staged []appAttachment,
	run domain.EvidenceRedactionRun) ([]PackageAttachment, error) {
	decisions := make(map[string]domain.AttachmentScan, len(run.Attachments))
	for _, attachment := range run.Attachments {
		decisions[attachment.ID] = attachment
	}
	accepted := make([]PackageAttachment, 0, len(staged))
	for index, attachment := range staged {
		id := fmt.Sprintf("a-%04d", index+1)
		decision, found := decisions[id]
		if !found {
			return nil, fmt.Errorf("attachment %s has no decision", id)
		}
		switch decision.Status {
		case contract.ManifestEntryStatusIncluded, contract.ManifestEntryStatusRedacted:
		case contract.ManifestEntryStatusUnscanned:
			// Q294 is the only unscanned entry the ordinary ZIP may carry: a
			// passphrase-protected archive that the Owner/Admin explicitly confirmed. Ordinary
			// unscanned binaries remain excluded by #45's decision and never reach this branch.
			if !run.AllowUnscanned || decision.Scan.Archive == nil ||
				!decision.Scan.Archive.Encrypted {
				continue
			}
		default:
			continue
		}
		accepted = append(accepted, PackageAttachment{
			ID: id, Path: attachment.Path, DeclaredType: attachment.DeclaredType,
			DetectedType: decision.DetectedType, Status: string(decision.Status),
			SizeBytes: int64(len(attachment.Content)), Content: attachment.Content,
		})
	}
	return accepted, nil
}

// formatInstant renders an audit instant in the stable UTC form.
func formatInstant(value domain.Timestamp) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000000Z")
}
