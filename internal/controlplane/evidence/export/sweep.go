package export

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// SweepExports performs one bounded lease, expiry, cleanup and orphan pass.
//
// Per-job failures are collected and returned, never allowed to abort the remaining work: one
// unreadable cleanup row must not stop every other expired artifact from being removed. Issue #28
// records the outcome and does not let it block the other retention categories.
func (s *Service) SweepExports(ctx context.Context, now domain.Timestamp) (app.ExportSweepReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = s.now()
	}
	now = now.UTC()
	var (
		report app.ExportSweepReport
		errs   []error
	)
	if err := s.recoverLeases(ctx, now, &report); err != nil {
		errs = append(errs, err)
	}
	if err := s.expireReady(ctx, now, &report); err != nil {
		errs = append(errs, err)
	}
	if err := s.processCleanup(ctx, now, &report); err != nil {
		errs = append(errs, err)
	}
	if err := s.sweepHoldReviews(ctx, now, &report); err != nil {
		errs = append(errs, err)
	}
	if err := s.scanOrphans(ctx, now, &report); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return report, errors.Join(errs...)
	}
	return report, nil
}

// recoverLeases fails interrupted jobs and returns unstarted claims to the queue.
func (s *Service) recoverLeases(ctx context.Context, now domain.Timestamp,
	report *app.ExportSweepReport) error {
	expired, err := s.store.Exports().ListExpiredLeases(ctx, now, 100)
	if err != nil {
		return fmt.Errorf("export: list expired leases: %w", err)
	}
	var errs []error
	for _, candidate := range expired {
		current, err := s.store.Exports().GetExport(ctx, candidate.ID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if current.IsTerminal() {
			continue
		}
		expectedLease := current.LeaseOwner
		switch current.Status() {
		case contract.ExportStatusQueued:
			// Nothing ran, so the job is safe to offer again. The next claim increments the
			// attempt; the interrupted attempt row records what happened.
			attempt := current.Attempt
			current.ReleaseLease()
			if err := s.store.Exports().UpdateExport(ctx, current, contract.ExportStatusQueued,
				current.Attempt, expectedLease, now); err != nil {
				if !errors.Is(err, persistence.ErrConflict) {
					errs = append(errs, err)
				}
				continue
			}
			if attempt > 0 {
				_ = s.store.Exports().FinishExportAttempt(ctx, current.ID, attempt,
					"interrupted", "lease_expired_before_start", now)
			}
			s.logger.Info("export claim returned to the queue",
				slog.String("export_id", current.ID))
		case contract.ExportStatusPreparing, contract.ExportStatusPackaging:
			// No resume: a package that was already being generated is discarded and the export
			// fails with a stable code. The user can request a new export with a new id.
			previous := current.Status()
			attempt := current.Attempt
			cancelled := current.CancelRequestedAt != nil || current.DeletedAt != nil
			if cancelled {
				if err := current.Cancel(now); err != nil {
					errs = append(errs, err)
					continue
				}
			} else if err := current.Fail(domain.ExportFailureInterrupted,
				"the worker lease expired before the package was sealed", now); err != nil {
				errs = append(errs, err)
				continue
			}
			err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
				if err := repos.Exports().UpdateExport(ctx, current, previous, current.Attempt,
					expectedLease, now); err != nil {
					return err
				}
				if attempt > 0 {
					outcome := "failed"
					code := string(domain.ExportFailureInterrupted)
					if cancelled {
						outcome = "cancelled"
						code = "cancelled"
					}
					if err := repos.Exports().FinishExportAttempt(ctx, current.ID, attempt,
						outcome, code, now); err != nil && !errors.Is(err, persistence.ErrNotFound) {
						return err
					}
				}
				if err := s.enqueueCleanupTx(ctx, repos, current.ID,
					persistence.ExportCleanupStaging, now); err != nil {
					return err
				}
				if current.StorageKey != "" {
					if err := s.enqueueCleanupTx(ctx, repos, current.ID,
						persistence.ExportCleanupArtifact, now); err != nil {
						return err
					}
				}
				action := domain.AuditActionEvidenceExportFailed
				outcome := contract.AuditOutcomeFailure
				if cancelled {
					action = domain.AuditActionEvidenceExportCancelled
					outcome = contract.AuditOutcomeSuccess
				}
				return s.recordAuditTx(ctx, repos, systemExportActor(), action, outcome,
					current, map[string]any{
						"export_id": current.ID, "failure_code": string(domain.ExportFailureInterrupted),
						"reason": "lease_expired",
					})
			})
			if err != nil {
				if !errors.Is(err, persistence.ErrConflict) {
					errs = append(errs, err)
				}
				continue
			}
			report.Interrupted++
		default:
			// A terminal row or an undeclared stored state has nothing to recover; the next
			// sweep re-reads it.
		}
	}
	return errors.Join(errs...)
}

// expireReady moves due packages to expired and schedules artifact cleanup after the grace window.
func (s *Service) expireReady(ctx context.Context, now domain.Timestamp,
	report *app.ExportSweepReport) error {
	due, err := s.store.Exports().ListDueExpiredExports(ctx, now, 100)
	if err != nil {
		return fmt.Errorf("export: list due expiries: %w", err)
	}
	var errs []error
	for _, candidate := range due {
		current, err := s.store.Exports().GetExport(ctx, candidate.ID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if current.Status() != contract.ExportStatusReady &&
			current.Status() != contract.ExportStatusHeld {
			continue
		}
		held, holdErr := s.isHeld(ctx, current)
		if holdErr != nil {
			errs = append(errs, holdErr)
			continue
		}
		if held {
			continue
		}
		previous := current.Status()
		graceUntil := now.Add(s.downloadGrace)
		if err := current.Expire(now, graceUntil); err != nil {
			errs = append(errs, err)
			continue
		}
		err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
			if err := repos.Exports().UpdateExport(ctx, current, previous,
				current.Attempt, current.LeaseOwner, now); err != nil {
				return err
			}
			if err := s.enqueueCleanupTx(ctx, repos, current.ID,
				persistence.ExportCleanupArtifact, graceUntil); err != nil {
				return err
			}
			return s.recordAuditTx(ctx, repos, systemExportActor(),
				domain.AuditActionEvidenceExportExpired, contract.AuditOutcomeSuccess, current,
				map[string]any{
					"export_id": current.ID, "expires_at": formatInstant(current.ExpiresAt),
					"cleanup_after": formatInstant(graceUntil),
				})
		})
		if err != nil {
			if !errors.Is(err, persistence.ErrConflict) {
				errs = append(errs, err)
			}
			continue
		}
		report.Expired++
	}
	return errors.Join(errs...)
}

// sweepHoldReviews records the review reminder counts in the sweep report.
func (s *Service) sweepHoldReviews(ctx context.Context, now domain.Timestamp,
	report *app.ExportSweepReport) error {
	reviews, err := s.SweepLegalHoldReviews(ctx, now)
	report.HoldReviewsDue = reviews.Due
	report.HoldRemindersSent = reviews.Reminded
	report.HoldRemindersFailed = reviews.Failed
	return err
}

// processCleanup performs one bounded batch of durable cleanup retries.
func (s *Service) processCleanup(ctx context.Context, now domain.Timestamp,
	report *app.ExportSweepReport) error {
	jobs, err := s.store.Exports().ClaimExportCleanup(ctx, "export-cleanup", now,
		s.cleanupLease, s.cleanupBatch)
	if err != nil {
		return fmt.Errorf("export: claim cleanup batch: %w", err)
	}
	var errs []error
	for _, job := range jobs {
		if err := s.runCleanup(ctx, job, now, report); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// runCleanup executes one claimed cleanup job.
func (s *Service) runCleanup(ctx context.Context, job persistence.ExportCleanupJob,
	now domain.Timestamp, report *app.ExportSweepReport) error {
	current, err := s.store.Exports().GetExport(ctx, job.ExportID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			// The export metadata is never deleted by this build, but a row removed by an
			// operator must not leave the cleanup queue stuck forever.
			return s.store.Exports().CompleteExportCleanup(ctx, job.ID, now)
		}
		return err
	}
	if job.Kind == persistence.ExportCleanupArtifact {
		return s.removeArtifact(ctx, job, now, report)
	}
	if err := s.storage.DeleteStaging(job.ExportID); err != nil {
		return s.cleanupFailure(ctx, job, now, "staging_delete_failed", report)
	}
	if current.StagingKey != "" {
		current.StagingKey = ""
		if err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
			return repos.Exports().UpdateExport(ctx, current, current.Status(),
				current.Attempt, current.LeaseOwner, now)
		}); err != nil && !errors.Is(err, persistence.ErrConflict) {
			return err
		}
	}
	if err := s.store.Exports().CompleteExportCleanup(ctx, job.ID, now); err != nil {
		return err
	}
	report.StagingDeleted++
	return nil
}

// Artifact-removal decisions that are not failures. They return the job to the queue without
// consuming an attempt; a Legal Hold may last months and must not exhaust the failure budget.
var (
	errArtifactHeld   = errors.New("export artifact is under legal hold")
	errArtifactNotDue = errors.New("export artifact is not due")
)

// artifactDeleteError carries one real filesystem deletion failure out of the transaction.
type artifactDeleteError struct {
	cause error
}

// Error implements error.
func (e *artifactDeleteError) Error() string { return "export artifact deletion failed" }

// Unwrap exposes the storage failure.
func (e *artifactDeleteError) Unwrap() error { return e.cause }

// removeArtifact re-checks Legal Hold and deletes one package inside a single write transaction.
//
// The write transaction is what makes the hold/delete race atomic: a hold transition and this
// deletion both need the same row, so SQLite serializes them. Whichever commits first wins. When
// the hold wins, the transaction performs no deletion and the job is deferred. When the deletion
// wins, a later hold attempt sees artifact_deleted_at and is refused instead of claiming to
// protect bytes that are already gone. File deletion happens inside that transaction; it is one
// local unlink, bounded and non-blocking compared with the evidence lifetime it protects.
func (s *Service) removeArtifact(ctx context.Context, job persistence.ExportCleanupJob,
	now domain.Timestamp, report *app.ExportSweepReport) error {
	deleted := false
	err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		current, err := repos.Exports().GetExport(ctx, job.ExportID)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				// The export metadata is never deleted by this build, but a row removed by an
				// operator must not leave the cleanup queue stuck forever.
				return repos.Exports().CompleteExportCleanup(ctx, job.ID, now)
			}
			return err
		}
		held, holdErr := s.isHeld(ctx, current)
		if holdErr != nil {
			return holdErr
		}
		if held {
			return errArtifactHeld
		}
		if current.ArtifactDeletedAt != nil || current.StorageKey == "" {
			return repos.Exports().CompleteExportCleanup(ctx, job.ID, now)
		}
		if current.Status() == contract.ExportStatusReady && current.DeletedAt == nil {
			// The artifact is still live and not due yet. Put the job back without treating the
			// hold as a failure.
			return errArtifactNotDue
		}
		if err := s.storage.DeleteArtifact(current.StorageKey); err != nil {
			return &artifactDeleteError{cause: err}
		}
		current.MarkArtifactDeleted(now)
		if err := repos.Exports().UpdateExport(ctx, current, current.Status(),
			current.Attempt, current.LeaseOwner, now); err != nil {
			return err
		}
		if err := s.recordAuditTx(ctx, repos, systemExportActor(),
			domain.AuditActionEvidenceExportArtifactDeleted, contract.AuditOutcomeSuccess,
			current, map[string]any{
				"export_id": current.ID,
				"sha256":    integritySHA(current),
			}); err != nil {
			return err
		}
		if err := repos.Exports().CompleteExportCleanup(ctx, job.ID, now); err != nil {
			return err
		}
		deleted = true
		return nil
	})
	switch {
	case err == nil:
		if deleted {
			report.ArtifactsDeleted++
		}
		return nil
	case errors.Is(err, errArtifactHeld):
		return s.deferCleanup(ctx, job, now, "legal_hold", report)
	case errors.Is(err, errArtifactNotDue):
		return s.deferCleanup(ctx, job, now, "not_due", report)
	default:
		var deleteErr *artifactDeleteError
		if errors.As(err, &deleteErr) {
			return s.cleanupFailure(ctx, job, now, "artifact_delete_failed", report)
		}
		return err
	}
}

// deferCleanup returns a job to the queue without consuming a deletion attempt.
func (s *Service) deferCleanup(ctx context.Context, job persistence.ExportCleanupJob,
	now domain.Timestamp, code string, report *app.ExportSweepReport) error {
	next := now.Add(s.cleanupMaxDelay)
	report.CleanupRetried++
	if err := s.store.Exports().DeferExportCleanup(ctx, job.ID, code, next, now); err != nil {
		return err
	}
	if code == "legal_hold" {
		s.logger.Info("export cleanup deferred by Legal Hold",
			slog.String("export_id", job.ExportID), slog.Time("next_attempt", next))
	}
	return nil
}

// cleanupFailure retries one real deletion failure with exponential backoff.
func (s *Service) cleanupFailure(ctx context.Context, job persistence.ExportCleanupJob,
	now domain.Timestamp, code string, report *app.ExportSweepReport) error {
	terminal := job.Attempts >= s.cleanupMaxAttempts
	next := now.Add(s.cleanupBackoff(job.Attempts))
	if terminal {
		next = now
		report.CleanupFailed++
	} else {
		report.CleanupRetried++
	}
	if err := s.store.Exports().FailExportCleanup(ctx, job.ID, code, next, terminal, now); err != nil {
		return err
	}
	if terminal {
		auditErr := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
			return s.recordAuditTx(ctx, repos, systemExportActor(),
				domain.AuditActionEvidenceExportCleanupFailed, contract.AuditOutcomeFailure,
				domain.Export{ID: job.ExportID}, map[string]any{
					"export_id": job.ExportID, "attempts": job.Attempts, "error_code": code,
				})
		})
		s.notifyCleanupFailure(ctx, job.ExportID, job.Attempts, code)
		return auditErr
	}
	return nil
}

// cleanupBackoff returns the capped exponential delay for one attempt count.
func (s *Service) cleanupBackoff(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	delay := s.cleanupBaseDelay
	for index := 1; index < attempts && delay < s.cleanupMaxDelay; index++ {
		delay *= 2
	}
	if delay > s.cleanupMaxDelay {
		delay = s.cleanupMaxDelay
	}
	return delay
}

// notifyCleanupFailure reports a sustained cleanup failure to the optional admin port.
//
// A notifier outage is logged here rather than returned: the cleanup row and the audit event are
// already durable, and a failed admin push must not make a correctly recorded cleanup look failed.
func (s *Service) notifyCleanupFailure(ctx context.Context, exportID domain.ExportID,
	attempts int, code string) {
	if s.notifier == nil {
		s.logger.Warn("export cleanup failed permanently",
			slog.String("export_id", exportID), slog.Int("attempts", attempts),
			slog.String("error_code", code))
		return
	}
	if err := s.notifier.NotifyCleanupFailure(ctx, exportID, attempts, code); err != nil {
		s.logger.Warn("export cleanup notification failed",
			slog.String("export_id", exportID), slog.String("error", err.Error()))
	}
}

// isHeld reports whether an export is protected from automatic cleanup.
func (s *Service) isHeld(ctx context.Context, export domain.Export) (bool, error) {
	if s.legalHold != nil {
		held, err := s.legalHold.Held(ctx, export)
		if err != nil {
			// A guard we cannot read must fail closed: deleting evidence because the hold
			// lookup failed is the one outcome that cannot be repaired. The caller turns this
			// into a retry, never into a completed cleanup.
			return true, fmt.Errorf("export: read Legal Hold state: %w", err)
		}
		return held, nil
	}
	return ActiveHoldGuard{}.Held(ctx, export)
}

// scanOrphans removes old files that no live export references.
func (s *Service) scanOrphans(ctx context.Context, now domain.Timestamp,
	report *app.ExportSweepReport) error {
	liveKeys, err := s.store.Exports().ListLiveArtifactKeys(ctx)
	if err != nil {
		return fmt.Errorf("export: list live artifacts: %w", err)
	}
	protected := make(map[string]struct{}, len(liveKeys))
	for _, key := range liveKeys {
		protected[key] = struct{}{}
	}
	files, err := s.storage.ListArtifactFiles()
	if err != nil {
		return err
	}
	cutoff := now.Add(-s.orphanGrace)
	var errs []error
	for _, file := range files {
		if _, ok := protected[file.Name]; ok {
			continue
		}
		if file.ModTime.After(cutoff) {
			continue
		}
		if err := s.storage.RemoveArtifactFile(file.Name); err != nil {
			errs = append(errs, err)
			continue
		}
		report.OrphansDeleted++
	}
	liveStaging, err := s.liveStagingKeys(ctx)
	if err != nil {
		errs = append(errs, err)
	} else {
		directories, listErr := s.storage.ListStagingDirectories()
		if listErr != nil {
			errs = append(errs, listErr)
		} else {
			for _, directory := range directories {
				if _, ok := liveStaging[directory.Name]; ok {
					continue
				}
				if directory.ModTime.After(cutoff) {
					continue
				}
				if err := s.storage.RemoveStagingDirectory(directory.Name); err != nil {
					errs = append(errs, err)
					continue
				}
				report.OrphansDeleted++
			}
		}
	}
	return errors.Join(errs...)
}

// liveStagingKeys returns the staging directories a queued, running or cleanup-pending job owns.
func (s *Service) liveStagingKeys(ctx context.Context) (map[string]struct{}, error) {
	keys := make(map[string]struct{})
	result, err := s.store.Exports().ListExports(ctx, persistence.ExportFilter{
		Statuses: []domain.ExportStatus{
			contract.ExportStatusQueued, contract.ExportStatusPreparing,
			contract.ExportStatusPackaging,
		},
		Unrestricted: true,
	}, persistence.Page{Limit: persistence.MaxPageLimit})
	if err != nil {
		return nil, fmt.Errorf("export: list live staging jobs: %w", err)
	}
	for _, export := range result.Items {
		if export.StagingKey != "" {
			keys[export.StagingKey] = struct{}{}
		}
	}
	pending := "pending"
	cleanup, err := s.store.Exports().ListExportCleanup(ctx,
		persistence.ExportCleanupFilter{State: &pending}, persistence.Page{Limit: persistence.MaxPageLimit})
	if err != nil {
		return nil, fmt.Errorf("export: list pending staging cleanup: %w", err)
	}
	for _, job := range cleanup.Items {
		if job.Kind == persistence.ExportCleanupStaging {
			keys[job.ExportID] = struct{}{}
		}
	}
	return keys, nil
}

// integritySHA returns the stored digest without dereferencing a nil.
func integritySHA(export domain.Export) string {
	if export.Integrity == nil {
		return ""
	}
	return export.Integrity.SHA256
}
