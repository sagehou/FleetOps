package export

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// holdOwner is an Owner whose permission set is the preset, so the Owner rule is the only rule.
func holdOwner(h *exportHarness) app.Actor {
	actor := h.actor
	actor.Role = domain.RoleOwner
	actor.Permissions = nil
	return actor
}

// holdAdmin is an Admin scoped to the harness snapshot's node.
func holdAdmin(h *exportHarness) app.Actor {
	actor := h.actor
	actor.Role = domain.RoleAdmin
	actor.Permissions = nil
	return actor
}

// steppedOwner is an Owner with fresh MFA evidence at the harness clock.
func steppedOwner(h *exportHarness) app.Actor {
	actor := holdOwner(h)
	actor.StepUpMethod = contract.StepUpMethodTOTP
	actor.StepUpAt = h.clock.Now()
	return actor
}

// readyExport creates and seals one package.
func readyExport(t *testing.T, h *exportHarness, key string) domain.Export {
	t.Helper()
	job := h.enqueue(t, key)
	h.process(t)
	ready := h.get(t, job.Export.ID)
	if ready.Status() != contract.ExportStatusReady {
		t.Fatalf("export %s = %q, want ready", ready.ID, ready.Status())
	}
	return ready
}

// applyHold applies a hold, failing the test on a refusal.
func applyHold(t *testing.T, h *exportHarness, actor app.Actor, id domain.ExportID, reason string) domain.Export {
	t.Helper()
	export, err := h.service.ApplyLegalHold(context.Background(), actor, id, reason)
	if err != nil {
		t.Fatalf("ApplyLegalHold(%s): %v", id, err)
	}
	return export
}

// releaseHold releases a hold, failing the test on a refusal.
func releaseHold(t *testing.T, h *exportHarness, actor app.Actor, id domain.ExportID, reason string) domain.Export {
	t.Helper()
	export, err := h.service.ReleaseLegalHold(context.Background(), actor, id, reason)
	if err != nil {
		t.Fatalf("ReleaseLegalHold(%s): %v", id, err)
	}
	return export
}

// auditActions returns every audit event with one action.
func auditActions(t *testing.T, h *exportHarness, action string) []domain.AuditEvent {
	t.Helper()
	page, err := h.store.Audit().ListAuditEvents(context.Background(),
		persistence.AuditEventFilter{Action: &action}, persistence.Page{Limit: 100})
	if err != nil {
		t.Fatalf("list audit events %s: %v", action, err)
	}
	return page.Items
}

// holdTestNotifier records reminder calls and can fail on demand.
type holdTestNotifier struct {
	mu    sync.Mutex
	calls []domain.ExportID
	err   error
}

func (n *holdTestNotifier) NotifyLegalHoldReview(_ context.Context, export domain.Export) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls = append(n.calls, export.ID)
	return n.err
}

// TestLegalHoldBlocksCleanupQueueAndPreservesArtifact proves a hold placed before the cleanup
// pass keeps the ZIP, the cleanup row and the metadata.
func TestLegalHoldBlocksCleanupQueueAndPreservesArtifact(t *testing.T) {
	h := newExportHarness(t, nil)
	ready := readyExport(t, h, "hold-blocks-cleanup")
	h.clock.Advance(time.Hour + time.Minute)
	if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("expiry sweep: %v", err)
	}
	// Schedule the artifact cleanup row at now, then place the hold and run the pass.
	now := h.clock.Now()
	if err := h.store.Exports().EnqueueExportCleanup(context.Background(),
		persistence.ExportCleanupJob{
			ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", ExportID: ready.ID, Kind: persistence.ExportCleanupArtifact,
			NextAttemptAt: now, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
		t.Fatalf("enqueue cleanup: %v", err)
	}
	held := applyHold(t, h, holdOwner(h), ready.ID, "litigation hold")
	if held.Status() != contract.ExportStatusExpired || !held.Hold.Active {
		t.Fatalf("held export = %q active=%v", held.Status(), held.Hold.Active)
	}
	if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("cleanup sweep: %v", err)
	}
	after := h.get(t, ready.ID)
	if !after.Hold.Active || after.ArtifactDeletedAt != nil {
		t.Fatalf("hold did not protect the artifact: %+v", after)
	}
	if _, err := os.Stat(h.artifactPath(ready.ID)); err != nil {
		t.Fatalf("held artifact is missing: %v", err)
	}
	cleanup, err := h.store.Exports().ListExportCleanup(context.Background(),
		persistence.ExportCleanupFilter{ExportID: &ready.ID}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list cleanup: %v", err)
	}
	found := false
	for _, job := range cleanup.Items {
		if job.Kind == persistence.ExportCleanupArtifact {
			found = true
			if job.State != persistence.ExportCleanupPending {
				t.Fatalf("held cleanup row state = %q, want pending", job.State)
			}
			if job.Attempts > 1 {
				t.Fatalf("a hold must not consume repeated deletion attempts: %d", job.Attempts)
			}
			if job.LastErrorCode != "legal_hold" {
				t.Fatalf("held cleanup row error code = %q, want legal_hold", job.LastErrorCode)
			}
		}
	}
	if !found {
		t.Fatalf("artifact cleanup row disappeared: %+v", cleanup.Items)
	}
	events := auditActions(t, h, domain.AuditActionEvidenceLegalHoldApplied)
	if len(events) != 1 || events[0].Detail["reason"] != "litigation hold" ||
		events[0].Detail["result"] != "applied" {
		t.Fatalf("hold audit events = %+v", events)
	}
}

// TestLegalHoldReleaseRestoresTTLCleanup proves a release hands the package back to the durable
// cleanup queue and the artifact is finally removed.
func TestLegalHoldReleaseRestoresTTLCleanup(t *testing.T) {
	h := newExportHarness(t, nil)
	ready := readyExport(t, h, "hold-release-cleanup")
	h.clock.Advance(time.Hour + time.Minute)
	if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("expiry sweep: %v", err)
	}
	applyHold(t, h, holdOwner(h), ready.ID, "litigation hold")
	released := releaseHold(t, h, steppedOwner(h), ready.ID, "hold lifted")
	if released.Status() != contract.ExportStatusExpired || released.Hold.Active {
		t.Fatalf("released export = %q active=%v", released.Status(), released.Hold.Active)
	}
	if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("release cleanup sweep: %v", err)
	}
	after := h.get(t, ready.ID)
	if after.ArtifactDeletedAt == nil || after.Hold.Active {
		t.Fatalf("released artifact was not cleaned: %+v", after)
	}
	if _, err := os.Stat(h.artifactPath(ready.ID)); !os.IsNotExist(err) {
		t.Fatalf("released artifact still exists: %v", err)
	}
	events := auditActions(t, h, domain.AuditActionEvidenceLegalHoldReleased)
	if len(events) != 1 || events[0].Detail["reason"] != "hold lifted" ||
		events[0].Detail["result"] != "released" {
		t.Fatalf("release audit events = %+v", events)
	}
}

// TestLegalHoldBatchIsIdempotentAndScoped proves bulk apply/release, per-item idempotency, partial
// refusal and one audit record per package.
func TestLegalHoldBatchIsIdempotentAndScoped(t *testing.T) {
	h := newExportHarness(t, nil)
	first := readyExport(t, h, "hold-batch-first")
	second := readyExport(t, h, "hold-batch-second")
	third := readyExport(t, h, "hold-batch-third")

	applied, err := h.service.ApplyLegalHoldBatch(context.Background(), holdOwner(h),
		app.LegalHoldBatchRequest{ExportIDs: []domain.ExportID{first.ID, second.ID, third.ID, first.ID},
			Reason: "bulk litigation hold"})
	if err != nil {
		t.Fatalf("ApplyLegalHoldBatch: %v", err)
	}
	if applied.Applied != 3 || applied.Refused != 0 {
		t.Fatalf("batch apply = %+v", applied)
	}
	again, err := h.service.ApplyLegalHoldBatch(context.Background(), holdOwner(h),
		app.LegalHoldBatchRequest{ExportIDs: []domain.ExportID{first.ID, second.ID},
			Reason: "bulk litigation hold"})
	if err != nil {
		t.Fatalf("ApplyLegalHoldBatch replay: %v", err)
	}
	if again.Replayed != 2 || again.Applied != 0 {
		t.Fatalf("batch replay = %+v", again)
	}
	if got := len(auditActions(t, h, domain.AuditActionEvidenceLegalHoldApplied)); got != 3 {
		t.Fatalf("batch idempotency wrote %d hold events, want 3", got)
	}

	// A missing Export ID is refused on its own item; the already-held item is a success.
	missing := domain.ExportID("99999999-9999-4999-8999-999999999999")
	partial, err := h.service.ApplyLegalHoldBatch(context.Background(), holdAdmin(h),
		app.LegalHoldBatchRequest{ExportIDs: []domain.ExportID{first.ID, missing},
			Reason: "admin hold"})
	if err != nil {
		t.Fatalf("partial batch: %v", err)
	}
	if partial.Replayed != 1 || partial.Refused != 1 {
		t.Fatalf("partial batch = %+v", partial)
	}
	if partial.Items[1].Error == nil || partial.Items[1].Error.Code != app.AuthCodeNotFound {
		t.Fatalf("refused item = %+v", partial.Items[1])
	}

	released, err := h.service.ReleaseLegalHoldBatch(context.Background(), steppedOwner(h),
		app.LegalHoldBatchRequest{ExportIDs: []domain.ExportID{first.ID, second.ID, third.ID},
			Reason: "bulk hold lifted"})
	if err != nil {
		t.Fatalf("ReleaseLegalHoldBatch: %v", err)
	}
	if released.Released != 3 || released.Refused != 0 {
		t.Fatalf("batch release = %+v", released)
	}
	replay, err := h.service.ReleaseLegalHoldBatch(context.Background(), steppedOwner(h),
		app.LegalHoldBatchRequest{ExportIDs: []domain.ExportID{first.ID}, Reason: "again"})
	if err != nil {
		t.Fatalf("ReleaseLegalHoldBatch replay: %v", err)
	}
	if replay.Replayed != 1 || replay.Released != 0 {
		t.Fatalf("release replay = %+v", replay)
	}
	if got := len(auditActions(t, h, domain.AuditActionEvidenceLegalHoldReleased)); got != 3 {
		t.Fatalf("batch release wrote %d events, want 3", got)
	}
}

// TestLegalHoldReviewReminderAndResultsAreAudited proves the 90-day reminder, its audit record and
// the explicit continue/release review decisions.
func TestLegalHoldReviewReminderAndResultsAreAudited(t *testing.T) {
	notifier := &holdTestNotifier{}
	h := newExportHarness(t, func(config *Config) { config.HoldNotifier = notifier })
	ready := readyExport(t, h, "hold-review")
	applyHold(t, h, holdOwner(h), ready.ID, "litigation hold")

	h.clock.Advance(domain.DefaultLegalHoldReviewInterval + time.Hour)
	report, err := h.service.SweepLegalHoldReviews(context.Background(), h.clock.Now())
	if err != nil {
		t.Fatalf("sweep reviews: %v", err)
	}
	if report.Due != 1 || report.Reminded != 1 || report.Failed != 0 {
		t.Fatalf("review sweep = %+v", report)
	}
	if len(notifier.calls) != 1 || notifier.calls[0] != ready.ID {
		t.Fatalf("notifier calls = %v", notifier.calls)
	}
	reminded := auditActions(t, h, domain.AuditActionEvidenceLegalHoldReviewReminded)
	if len(reminded) != 1 || reminded[0].Detail["export_id"] != ready.ID {
		t.Fatalf("reminder audit events = %+v", reminded)
	}
	// The reminder itself neither releases nor resets the hold.
	held := h.get(t, ready.ID)
	if !held.Hold.Active || held.Hold.LastReviewRemindedAt == nil {
		t.Fatalf("reminder changed hold state: %+v", held.Hold)
	}
	second, err := h.service.SweepLegalHoldReviews(context.Background(), h.clock.Now())
	if err != nil {
		t.Fatalf("second sweep: %v", err)
	}
	if second.Due != 0 {
		t.Fatalf("the same reminder cycle was sent twice: %+v", second)
	}

	// The review may be continued without MFA.
	continued, err := h.service.ReviewLegalHold(context.Background(), holdOwner(h), ready.ID,
		domain.LegalHoldReviewContinue, "still in litigation")
	if err != nil {
		t.Fatalf("ReviewLegalHold continue: %v", err)
	}
	if !continued.Hold.Active || continued.Status() != contract.ExportStatusHeld {
		t.Fatalf("continue review changed the hold: %+v", continued)
	}
	if got := len(auditActions(t, h, domain.AuditActionEvidenceLegalHoldReviewed)); got != 1 {
		t.Fatalf("continue review audit = %d", got)
	}
	if h.clock.Now().Before(*continued.Hold.NextReviewAt) {
		t.Fatalf("continue review did not schedule the next reminder")
	}

	// A release decision needs fresh MFA and then hands the package to cleanup.
	h.clock.Advance(domain.DefaultLegalHoldReviewInterval + time.Hour)
	released, err := h.service.ReviewLegalHold(context.Background(), holdOwner(h), ready.ID,
		domain.LegalHoldReviewRelease, "review concludes the hold")
	if err == nil {
		t.Fatal("review release without MFA succeeded")
	}
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeStepUpRequired {
		t.Fatalf("review release refusal = %v, want step_up_required", err)
	}
	released, err = h.service.ReviewLegalHold(context.Background(), steppedOwner(h), ready.ID,
		domain.LegalHoldReviewRelease, "review concludes the hold")
	if err != nil {
		t.Fatalf("ReviewLegalHold release: %v", err)
	}
	if released.Hold.Active {
		t.Fatalf("release did not clear the hold")
	}
	if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("release cleanup sweep: %v", err)
	}
	after := h.get(t, ready.ID)
	if after.Hold.Active || after.ArtifactDeletedAt == nil {
		t.Fatalf("release review did not clear cleanup: %+v", after)
	}
	releasedEvents := auditActions(t, h, domain.AuditActionEvidenceLegalHoldReleased)
	if len(releasedEvents) != 1 || releasedEvents[0].Detail["decision"] != "release" {
		t.Fatalf("review release audit = %+v", releasedEvents)
	}
}

// TestLegalHoldDeletionRaceIsAtomic proves a hold and a cleanup cannot both succeed on the same
// package.
func TestLegalHoldDeletionRaceIsAtomic(t *testing.T) {
	for attempt := 0; attempt < 5; attempt++ {
		h := newExportHarness(t, nil)
		ready := readyExport(t, h, "hold-race")
		h.clock.Advance(time.Hour + time.Minute)
		if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
			t.Fatalf("expiry sweep: %v", err)
		}
		now := h.clock.Now()
		if err := h.store.Exports().EnqueueExportCleanup(context.Background(),
			persistence.ExportCleanupJob{
				ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", ExportID: ready.ID, Kind: persistence.ExportCleanupArtifact,
				NextAttemptAt: now, CreatedAt: now, UpdatedAt: now,
			}); err != nil {
			t.Fatalf("enqueue cleanup: %v", err)
		}
		var applyErr, sweepErr error
		applyDone := make(chan struct{})
		sweepDone := make(chan struct{})
		go func() {
			defer close(applyDone)
			_, applyErr = h.service.ApplyLegalHold(context.Background(), holdOwner(h),
				ready.ID, "race hold")
		}()
		go func() {
			defer close(sweepDone)
			_, sweepErr = h.service.SweepExports(context.Background(), h.clock.Now())
		}()
		<-applyDone
		<-sweepDone
		after, err := h.store.Exports().GetExport(context.Background(), ready.ID)
		if err != nil {
			t.Fatalf("reload raced export: %v", err)
		}
		artifactStillThere := true
		if _, statErr := os.Stat(h.artifactPath(ready.ID)); os.IsNotExist(statErr) {
			artifactStillThere = false
		}
		if after.Hold.Active && (!artifactStillThere || after.ArtifactDeletedAt != nil) {
			t.Fatalf("attempt %d: hold active after artifact deletion", attempt)
		}
		if applyErr != nil && after.Hold.Active {
			t.Fatalf("attempt %d: apply failed but hold is active: %v", attempt, applyErr)
		}
		_ = sweepErr
	}
}

// TestLegalHoldAuthorizationMFAAndAudit proves role, scope, reason and MFA refusals plus the
// complete audit trail.
func TestLegalHoldAuthorizationMFAAndAudit(t *testing.T) {
	h := newExportHarness(t, nil)
	h.service.denials = &exportAuditDenials{store: h.store, clock: h.clock}
	ready := readyExport(t, h, "hold-authz")

	// An Operator cannot hold an export.
	_, err := h.service.ApplyLegalHold(context.Background(), h.actor, ready.ID, "operator hold")
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePermissionDenied {
		t.Fatalf("operator hold = %v, want permission_denied", err)
	}
	if denial := lastDenial(t, h, "not_export_administrator"); denial == "" {
		t.Fatal("operator refusal did not record authz.denied")
	}

	// An Admin outside the snapshot scope cannot hold it.
	outOfScope := h.actor
	outOfScope.Role = domain.RoleAdmin
	outOfScope.Permissions = nil
	outOfScope.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: exportTestOtherNode}}
	_, err = h.service.ApplyLegalHold(context.Background(), outOfScope, ready.ID, "out of scope")
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePermissionDenied {
		t.Fatalf("scoped hold = %v, want permission_denied", err)
	}
	if denial := lastDenial(t, h, "scope_not_granted"); denial == "" {
		t.Fatal("scope refusal did not record authz.denied")
	}

	// A missing reason is a validation failure, not a silent accept.
	_, err = h.service.ApplyLegalHold(context.Background(), holdOwner(h), ready.ID, "  ")
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeValidationFailed {
		t.Fatalf("empty reason = %v, want validation_failed", err)
	}

	// A valid Admin inside scope applies the hold.
	inScope := holdAdmin(h)
	held := applyHold(t, h, inScope, ready.ID, "in-scope litigation hold")
	if !held.Hold.Active {
		t.Fatal("in-scope hold did not apply")
	}

	// Release without fresh MFA is refused, and the hold stays.
	_, err = h.service.ReleaseLegalHold(context.Background(), inScope, ready.ID, "no MFA")
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeStepUpRequired {
		t.Fatalf("release without MFA = %v, want step_up_required", err)
	}
	if after := h.get(t, ready.ID); !after.Hold.Active {
		t.Fatal("a failed release cleared the hold")
	}
	if denial := lastDenial(t, h, "step_up_required"); denial == "" {
		t.Fatal("MFA refusal did not record authz.denied")
	}

	// A release with fresh MFA succeeds and audits who, which export, the reason and the result.
	released := releaseHold(t, h, steppedOwner(h), ready.ID, "audited release")
	if released.Hold.Active {
		t.Fatal("release did not clear the hold")
	}
	applied := auditActions(t, h, domain.AuditActionEvidenceLegalHoldApplied)
	if len(applied) != 1 || applied[0].Detail["held_by"] != inScope.Principal.ID ||
		applied[0].Detail["reason"] != "in-scope litigation hold" {
		t.Fatalf("applied audit = %+v", applied)
	}
	releasedEvents := auditActions(t, h, domain.AuditActionEvidenceLegalHoldReleased)
	if len(releasedEvents) != 1 || releasedEvents[0].Detail["reason"] != "audited release" ||
		releasedEvents[0].Detail["step_up_method"] != string(contract.StepUpMethodTOTP) {
		t.Fatalf("released audit = %+v", releasedEvents)
	}
}

// TestLegalHoldGuardFailureFailsClosed proves an unreadable hold never lets cleanup complete.
func TestLegalHoldGuardFailureFailsClosed(t *testing.T) {
	h := newExportHarness(t, nil)
	ready := readyExport(t, h, "hold-guard-failure")
	applyHold(t, h, holdOwner(h), ready.ID, "guarded hold")
	h.service.legalHold = failingHoldGuard{err: errors.New("guard unavailable")}
	now := h.clock.Now()
	if err := h.store.Exports().EnqueueExportCleanup(context.Background(),
		persistence.ExportCleanupJob{
			ID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", ExportID: ready.ID, Kind: persistence.ExportCleanupArtifact,
			NextAttemptAt: now, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
		t.Fatalf("enqueue cleanup: %v", err)
	}
	if _, err := h.service.SweepExports(context.Background(), now); err == nil {
		t.Fatal("a failed hold lookup did not stop the cleanup pass")
	}
	after := h.get(t, ready.ID)
	if !after.Hold.Active || after.ArtifactDeletedAt != nil {
		t.Fatalf("guard failure let cleanup remove a held artifact: %+v", after)
	}
	cleanup, err := h.store.Exports().ListExportCleanup(context.Background(),
		persistence.ExportCleanupFilter{ExportID: &ready.ID}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list cleanup: %v", err)
	}
	for _, job := range cleanup.Items {
		if job.Kind == persistence.ExportCleanupArtifact && job.State == persistence.ExportCleanupDone {
			t.Fatal("cleanup completed while the hold lookup was unavailable")
		}
	}
	// Restoring the guard and passing the lifetime lets the released package clean up normally.
	h.service.legalHold = NewActiveHoldGuard()
	h.clock.Advance(time.Hour + time.Minute)
	releaseHold(t, h, steppedOwner(h), ready.ID, "hold lifted after guard failure")
	if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("cleanup after restore: %v", err)
	}
	after = h.get(t, ready.ID)
	if after.ArtifactDeletedAt == nil {
		t.Fatal("guard restoration did not allow the released cleanup")
	}
	if _, err := os.Stat(filepath.Join(h.service.storage.artifacts, ready.ID+".zip")); !os.IsNotExist(err) {
		t.Fatal("released artifact was not removed")
	}
}

// failingHoldGuard always fails, which is the fail-closed case for the cleanup guard.
type failingHoldGuard struct{ err error }

func (g failingHoldGuard) Held(context.Context, domain.Export) (bool, error) { return true, g.err }

// lastDenial returns the recorded denial reason for one marker, so a real authz.denied row can be
// asserted without querying the audit chain separately.
func lastDenial(t *testing.T, h *exportHarness, reason string) string {
	t.Helper()
	page, err := h.store.Audit().ListAuditEvents(context.Background(),
		persistence.AuditEventFilter{Action: ptr(domain.AuditActionAuthorizationDenied)},
		persistence.Page{Limit: 100})
	if err != nil {
		t.Fatalf("list denials: %v", err)
	}
	for _, event := range page.Items {
		if event.Detail["reason"] == reason {
			return event.Detail["reason"].(string)
		}
	}
	return ""
}

func ptr[T any](value T) *T { return &value }
