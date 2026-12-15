package export

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Legal Hold, bulk hold and the 90-day review (Issue #49).
//
// The hold is a guard on one existing Export ID. It never creates a second package, never changes
// download authorization and never extends the source-log retention: it only prevents the durable
// cleanup queue from removing the ZIP, the export row and the related audit. Release and review
// both return the package to the ordinary #47 TTL path; this file never deletes bytes itself.

// ApplyLegalHold locks one completed package.
func (s *Service) ApplyLegalHold(ctx context.Context, actor app.Actor, id domain.ExportID,
	reason string) (domain.Export, error) {
	export, _, err := s.applyLegalHold(ctx, actor, id, reason)
	return export, err
}

// ReleaseLegalHold clears a hold after fresh MFA.
func (s *Service) ReleaseLegalHold(ctx context.Context, actor app.Actor, id domain.ExportID,
	reason string) (domain.Export, error) {
	export, _, err := s.releaseLegalHold(ctx, actor, id, reason)
	return export, err
}

// ReviewLegalHold records one 90-day review decision.
func (s *Service) ReviewLegalHold(ctx context.Context, actor app.Actor, id domain.ExportID,
	decision domain.LegalHoldReviewDecision, reason string) (domain.Export, error) {
	now := s.now()
	if err := s.authorizeHoldOperator(ctx, actor); err != nil {
		return domain.Export{}, err
	}
	if !domain.IsKnownLegalHoldReviewDecision(decision) {
		return domain.Export{}, validationError("decision",
			"a declared Legal Hold review decision is required")
	}
	reason, err := s.holdReason(reason)
	if err != nil {
		return domain.Export{}, err
	}
	if decision == domain.LegalHoldReviewRelease {
		if err := s.requireHoldStepUp(ctx, actor, now); err != nil {
			return domain.Export{}, err
		}
	}
	export, err := s.loadHoldExport(ctx, actor, id)
	if err != nil {
		return domain.Export{}, err
	}
	if !export.Hold.Active {
		return domain.Export{}, app.NewAuthError(app.AuthCodePreconditionFailed,
			"the export is not under legal hold")
	}
	previousStatus := export.Status()
	previousReview := export.Hold.NextReviewAt
	if err := export.ReviewLegalHold(actor.Principal, decision, reason, now, s.reviewInterval); err != nil {
		return domain.Export{}, app.NewAuthError(app.AuthCodePreconditionFailed,
			"the Legal Hold review could not be recorded")
	}
	action := domain.AuditActionEvidenceLegalHoldReviewed
	if decision == domain.LegalHoldReviewRelease {
		action = domain.AuditActionEvidenceLegalHoldReleased
	}
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Exports().UpdateExportHold(ctx, export, previousStatus, true,
			previousReview, false, now); err != nil {
			return err
		}
		if decision == domain.LegalHoldReviewRelease &&
			export.Status() == contract.ExportStatusExpired {
			if err := s.enqueueCleanupTx(ctx, repos, export.ID,
				persistence.ExportCleanupArtifact, now); err != nil {
				return err
			}
		}
		return s.recordAuditTx(ctx, repos, actor, action,
			contract.AuditOutcomeSuccess, export, map[string]any{
				"export_id":      export.ID,
				"reason":         reason,
				"result":         string(decision),
				"decision":       string(decision),
				"next_review_at": formatInstantPtr(export.Hold.NextReviewAt),
				"reviewed_at":    formatInstant(now),
				"step_up_method": string(actor.StepUpMethod),
				"source":         "single",
			})
	})
	if err != nil {
		return domain.Export{}, s.mapHoldWriteError(err)
	}
	return export, nil
}

// ApplyLegalHoldBatch locks several exports with one reason.
func (s *Service) ApplyLegalHoldBatch(ctx context.Context, actor app.Actor,
	request app.LegalHoldBatchRequest) (app.LegalHoldBatchResult, error) {
	return s.holdBatch(ctx, actor, request, true)
}

// ReleaseLegalHoldBatch releases several exports with one reason and one MFA check.
func (s *Service) ReleaseLegalHoldBatch(ctx context.Context, actor app.Actor,
	request app.LegalHoldBatchRequest) (app.LegalHoldBatchResult, error) {
	return s.holdBatch(ctx, actor, request, false)
}

// holdBatch applies one bulk operation. Items are independent by design: one missing or
// out-of-scope Export ID must not roll back the packages the caller is allowed to protect.
func (s *Service) holdBatch(ctx context.Context, actor app.Actor,
	request app.LegalHoldBatchRequest, apply bool) (app.LegalHoldBatchResult, error) {
	var result app.LegalHoldBatchResult
	if err := s.authorizeHoldOperator(ctx, actor); err != nil {
		return result, err
	}
	reason, err := s.holdReason(request.Reason)
	if err != nil {
		return result, err
	}
	ids := dedupeExportIDs(request.ExportIDs)
	if len(ids) == 0 {
		return result, validationError("export_ids", "at least one Export ID is required")
	}
	if !apply {
		if err := s.requireHoldStepUp(ctx, actor, s.now()); err != nil {
			return result, err
		}
	}
	for _, id := range ids {
		item := app.LegalHoldBatchItem{ExportID: id}
		var (
			export  domain.Export
			changed bool
			opErr   error
		)
		if apply {
			export, changed, opErr = s.applyLegalHold(ctx, actor, id, reason)
		} else {
			export, changed, opErr = s.releaseLegalHold(ctx, actor, id, reason)
		}
		if opErr != nil {
			item.Outcome = app.LegalHoldOutcomeRefused
			item.Error = holdAuthError(opErr)
			result.Refused++
			result.Items = append(result.Items, item)
			continue
		}
		item.Status = export.Status()
		item.Hold = export.Hold
		switch {
		case changed && apply:
			item.Outcome = app.LegalHoldOutcomeApplied
			result.Applied++
		case changed && !apply:
			item.Outcome = app.LegalHoldOutcomeReleased
			result.Released++
		case apply:
			item.Outcome = app.LegalHoldOutcomeAlreadyHeld
			result.Replayed++
		default:
			item.Outcome = app.LegalHoldOutcomeNotHeld
			result.Replayed++
		}
		result.Items = append(result.Items, item)
	}
	return result, nil
}

// SweepLegalHoldReviews sends one reminder for every due review cycle.
//
// A reminder is advisory: it never releases a hold and never changes cleanup. The marker is
// written only after the notification port accepted the message, so a temporary notification
// outage is retried on the next maintenance pass rather than silently losing the review.
func (s *Service) SweepLegalHoldReviews(ctx context.Context, now domain.Timestamp) (app.LegalHoldReviewReport, error) {
	var report app.LegalHoldReviewReport
	if now.IsZero() {
		now = s.now()
	}
	now = now.UTC()
	due, err := s.store.Exports().ListDueHoldReviews(ctx, now, 100)
	if err != nil {
		return report, fmt.Errorf("export: list due Legal Hold reviews: %w", err)
	}
	report.Due = len(due)
	if len(due) == 0 {
		return report, nil
	}
	if s.holdNotify == nil {
		s.logger.Warn("Legal Hold review is due but no notification pipeline is configured",
			slog.Int("exports", len(due)))
		return report, nil
	}
	for _, export := range due {
		if !export.LegalHoldReviewDue(now) || export.Hold.NextReviewAt == nil {
			continue
		}
		if err := s.holdNotify.NotifyLegalHoldReview(ctx, export); err != nil {
			report.Failed++
			s.logger.Warn("Legal Hold review reminder failed",
				slog.String("export_id", export.ID), slog.String("error", err.Error()))
			continue
		}
		reviewAt := *export.Hold.NextReviewAt
		err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
			if err := repos.Exports().MarkExportHoldReminded(ctx, export.ID, reviewAt, now); err != nil {
				return err
			}
			export.MarkLegalHoldReminder(now)
			return s.recordAuditTx(ctx, repos, systemExportActor(),
				domain.AuditActionEvidenceLegalHoldReviewReminded, contract.AuditOutcomeSuccess,
				export, map[string]any{
					"export_id":      export.ID,
					"review_due_at":  formatInstant(reviewAt),
					"reminded_at":    formatInstant(now),
					"held_by":        holdPrincipalID(export.Hold),
					"next_review_at": formatInstantPtr(export.Hold.NextReviewAt),
				})
		})
		if err != nil {
			if errors.Is(err, persistence.ErrConflict) {
				// Another pass reminded the same cycle between the read and the marker. That
				// is the idempotent success this compare-and-set exists for.
				continue
			}
			report.Failed++
			s.logger.Warn("Legal Hold reminder could not be recorded",
				slog.String("export_id", export.ID), slog.String("error", err.Error()))
			continue
		}
		report.Reminded++
	}
	return report, nil
}

// applyLegalHold is the single-item implementation shared with the batch path.
func (s *Service) applyLegalHold(ctx context.Context, actor app.Actor, id domain.ExportID,
	reason string) (domain.Export, bool, error) {
	if err := s.authorizeHoldOperator(ctx, actor); err != nil {
		return domain.Export{}, false, err
	}
	reason, err := s.holdReason(reason)
	if err != nil {
		return domain.Export{}, false, err
	}
	export, err := s.loadHoldExport(ctx, actor, id)
	if err != nil {
		return domain.Export{}, false, err
	}
	if export.Hold.Active {
		// A repeated hold is the documented idempotent success: no second record, no reset of
		// the review clock and no second audit event.
		return export, false, nil
	}
	now := s.now()
	previousStatus := export.Status()
	if err := export.ApplyLegalHoldWithReview(actor.Principal, reason, now, s.reviewInterval); err != nil {
		return domain.Export{}, false, app.NewAuthError(app.AuthCodePreconditionFailed,
			"the export cannot be placed under legal hold in its current state")
	}
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Exports().UpdateExportHold(ctx, export, previousStatus, false,
			nil, true, now); err != nil {
			return err
		}
		return s.recordAuditTx(ctx, repos, actor, domain.AuditActionEvidenceLegalHoldApplied,
			contract.AuditOutcomeSuccess, export, map[string]any{
				"export_id":      export.ID,
				"reason":         reason,
				"result":         "applied",
				"held_at":        formatInstantPtr(export.Hold.HeldAt),
				"next_review_at": formatInstantPtr(export.Hold.NextReviewAt),
				"held_by":        actor.Principal.ID,
				"held_by_kind":   string(actor.Principal.Kind),
				"role":           string(actor.Role),
				"source":         "single",
			})
	})
	if err != nil {
		return domain.Export{}, false, s.mapHoldWriteError(err)
	}
	return export, true, nil
}

// releaseLegalHold is the single-item implementation shared with the batch path.
func (s *Service) releaseLegalHold(ctx context.Context, actor app.Actor, id domain.ExportID,
	reason string) (domain.Export, bool, error) {
	now := s.now()
	if err := s.authorizeHoldOperator(ctx, actor); err != nil {
		return domain.Export{}, false, err
	}
	if err := s.requireHoldStepUp(ctx, actor, now); err != nil {
		return domain.Export{}, false, err
	}
	reason, err := s.holdReason(reason)
	if err != nil {
		return domain.Export{}, false, err
	}
	export, err := s.loadHoldExport(ctx, actor, id)
	if err != nil {
		return domain.Export{}, false, err
	}
	if !export.Hold.Active {
		return export, false, nil
	}
	previousStatus := export.Status()
	previousReview := export.Hold.NextReviewAt
	if err := export.ReleaseLegalHold(actor.Principal, reason, now); err != nil {
		return domain.Export{}, false, app.NewAuthError(app.AuthCodePreconditionFailed,
			"the Legal Hold could not be released in the current state")
	}
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Exports().UpdateExportHold(ctx, export, previousStatus, true,
			previousReview, false, now); err != nil {
			return err
		}
		if export.Status() == contract.ExportStatusExpired {
			// The lifetime already elapsed while the hold was active. The cleanup queue is
			// rescheduled to now; it still re-checks the now-cleared guard before deleting.
			if err := s.enqueueCleanupTx(ctx, repos, export.ID,
				persistence.ExportCleanupArtifact, now); err != nil {
				return err
			}
		}
		return s.recordAuditTx(ctx, repos, actor, domain.AuditActionEvidenceLegalHoldReleased,
			contract.AuditOutcomeSuccess, export, map[string]any{
				"export_id":      export.ID,
				"reason":         reason,
				"result":         "released",
				"released_at":    formatInstant(now),
				"status_after":   string(export.Status()),
				"step_up_method": string(actor.StepUpMethod),
				"role":           string(actor.Role),
				"source":         "single",
			})
	})
	if err != nil {
		return domain.Export{}, false, s.mapHoldWriteError(err)
	}
	return export, true, nil
}

// authorizeHoldOperator enforces the Owner/Admin rule before anything is loaded.
func (s *Service) authorizeHoldOperator(ctx context.Context, actor app.Actor) error {
	if actor.Principal.ID == "" || actor.Principal.IsAgent() ||
		(actor.Role != domain.RoleOwner && actor.Role != domain.RoleAdmin) ||
		!actor.Can(domain.PermissionEvidenceExport) {
		s.recordDenial(ctx, actor, "not_export_administrator")
		return permissionDenied("Legal Hold requires an Owner or Admin account with export permission")
	}
	return nil
}

// requireHoldStepUp enforces the same fresh-MFA window every sensitive decision uses.
func (s *Service) requireHoldStepUp(ctx context.Context, actor app.Actor, now domain.Timestamp) error {
	if actor.StepUpMethod == "" || !domain.IsKnownStepUpMethod(actor.StepUpMethod) ||
		actor.StepUpAt.IsZero() || actor.StepUpAt.After(now) ||
		now.Sub(actor.StepUpAt) > domain.StepUpWindow {
		s.recordDenial(ctx, actor, "step_up_required")
		return app.NewAuthError(app.AuthCodeStepUpRequired,
			"fresh MFA evidence is required to release a Legal Hold")
	}
	return nil
}

// loadHoldExport reads one export and re-authorizes its scope.
func (s *Service) loadHoldExport(ctx context.Context, actor app.Actor,
	id domain.ExportID) (domain.Export, error) {
	if strings.TrimSpace(string(id)) == "" {
		return domain.Export{}, validationError("export_id", "an Export ID is required")
	}
	export, err := s.store.Exports().GetExport(ctx, id)
	if err != nil {
		return domain.Export{}, mapExportStoreError(err)
	}
	if actor.Role == domain.RoleOwner {
		// The owner may release any hold in the instance; the Admin scope rule is the one that
		// needs the snapshot scope check below.
		return export, nil
	}
	if export.SnapshotID != nil && *export.SnapshotID != "" {
		if err := s.authorizeSnapshot(ctx, actor, export); err != nil {
			return domain.Export{}, err
		}
		return export, nil
	}
	if actor.HasInstanceScope() {
		return export, nil
	}
	if len(export.Scope) == 0 {
		s.recordDenial(ctx, actor, "scope_not_granted")
		return domain.Export{}, permissionDenied(
			"the export is outside the administrator's resource scope")
	}
	for _, scope := range export.Scope {
		if scope.Type != contract.ScopeTypeNode {
			continue
		}
		node, nodeErr := s.store.Nodes().GetNode(ctx, domain.NodeID(scope.ID))
		if nodeErr != nil {
			s.recordDenial(ctx, actor, "scope_not_granted")
			return domain.Export{}, permissionDenied(
				"the export is outside the administrator's resource scope")
		}
		if !domain.ScopeCoversNode(actor.Scopes, node.ID, node.NodeGroupID) {
			s.recordDenial(ctx, actor, "scope_not_granted")
			return domain.Export{}, permissionDenied(
				"the export is outside the administrator's resource scope")
		}
	}
	return export, nil
}

// holdReason normalizes and bounds the required reason.
func (s *Service) holdReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return "", validationError("reason", "a Legal Hold reason is required")
	}
	if len(reason) > 1024 {
		return "", validationError("reason", "the Legal Hold reason exceeds 1024 bytes")
	}
	return reason, nil
}

// mapHoldWriteError maps a compare-and-set conflict onto a stable API failure.
func (s *Service) mapHoldWriteError(err error) error {
	if errors.Is(err, persistence.ErrConflict) {
		return app.NewAuthError(app.AuthCodeConflict,
			"the export's Legal Hold state changed concurrently")
	}
	if errors.Is(err, persistence.ErrNotFound) {
		return app.NewAuthError(app.AuthCodeNotFound, "the export was not found")
	}
	return fmt.Errorf("export: write Legal Hold: %w", err)
}

// dedupeExportIDs keeps the first occurrence and drops repeats, so one bulk request cannot apply
// the same hold twice.
func dedupeExportIDs(ids []domain.ExportID) []domain.ExportID {
	seen := make(map[domain.ExportID]struct{}, len(ids))
	out := make([]domain.ExportID, 0, len(ids))
	for _, id := range ids {
		id = domain.ExportID(strings.TrimSpace(string(id)))
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// holdAuthError exposes a stable per-item refusal without leaking an internal cause.
func holdAuthError(err error) *app.AuthError {
	var authErr *app.AuthError
	if errors.As(err, &authErr) {
		return authErr
	}
	return app.NewAuthError(app.AuthCodeInternal, "the Legal Hold operation failed")
}

// holdPrincipalID returns the holder id for an audit detail.
func holdPrincipalID(hold domain.LegalHold) string {
	if hold.HeldBy == nil {
		return ""
	}
	return hold.HeldBy.ID
}

// formatInstantPtr renders an optional instant for an audit detail.
func formatInstantPtr(value *domain.Timestamp) string {
	if value == nil {
		return ""
	}
	return formatInstant(*value)
}
