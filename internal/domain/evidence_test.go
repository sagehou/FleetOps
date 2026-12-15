package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// newReadyExport builds an export in `ready` so hold behaviour can be tested.
func newReadyExport(t *testing.T) *domain.Export {
	t.Helper()
	export, err := domain.NewExport("export-1", contract.ExportFormatAES256Zip,
		[]domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}}, fixedNow, userPrincipal(t), fixedNow)
	if err != nil {
		t.Fatalf("NewExport: %v", err)
	}
	for _, trigger := range []string{"admitted", "scheduling_started", "snapshot_frozen", "package_sealed"} {
		if err := export.ApplyTrigger(trigger, fixedNow); err != nil {
			t.Fatalf("ApplyTrigger(%q): %v", trigger, err)
		}
	}
	if export.Status() != contract.ExportStatusReady {
		t.Fatalf("export status = %q, want ready", export.Status())
	}
	return export
}

// TestExportLifecycleReachesReady walks the documented happy path and checks the metadata that
// only exists once packaging finished.
func TestExportLifecycleReachesReady(t *testing.T) {
	export := newReadyExport(t)
	if export.ReadyAt == nil {
		t.Fatalf("a ready export must record ready_at")
	}
	// Reaching ready is terminal-ish for ordinary triggers: nothing may re-run packaging.
	if err := export.ApplyTrigger("package_sealed", fixedNow); !errors.Is(err, domain.ErrStateTransition) {
		t.Fatalf("re-sealing a ready export must be rejected: %v", err)
	}
}

// TestExportRequiresNonEmptyScopeAndFrozenCutoff keeps the immutable-snapshot rule structural.
func TestExportRequiresNonEmptyScopeAndFrozenCutoff(t *testing.T) {
	if _, err := domain.NewExport("export-1", contract.ExportFormatAES256Zip, nil, fixedNow, userPrincipal(t), fixedNow); err == nil {
		t.Fatalf("an export without scope must be rejected")
	}
	if _, err := domain.NewExport("export-1", contract.ExportFormatAES256Zip,
		[]domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}}, domain.Timestamp{}, userPrincipal(t), fixedNow); err == nil {
		t.Fatalf("an export without a cutoff instant must be rejected")
	}
	if _, err := domain.NewExport("export-1", "plaintext_zip",
		[]domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}}, fixedNow, userPrincipal(t), fixedNow); err == nil {
		t.Fatalf("an undeclared export format must be rejected")
	}
}

// TestIncompleteCoreEvidenceBlocksExport covers the mandatory core-evidence rule.
func TestIncompleteCoreEvidenceBlocksExport(t *testing.T) {
	manifest := domain.EvidenceManifest{
		SchemaVersion:   "1.0",
		ExporterVersion: "1.0.0",
		ExportID:        "export-1",
		CutoffAt:        fixedNow,
		Core: domain.ManifestCoreEvidence{
			TaskID:        "task-1",
			AuditEventIDs: []domain.AuditEventID{"audit-1"},
			Complete:      false,
		},
		Integrity: domain.PackageIntegrity{SHA256: strings64(), SizeBytes: 10},
	}
	if err := manifest.Validate("export-1"); err == nil {
		t.Fatalf("an incomplete core must block the export")
	}
	manifest.Core.Complete = true
	if err := manifest.Validate("export-1"); err != nil {
		t.Fatalf("a complete manifest should validate: %v", err)
	}
}

// TestManifestRequiresPackageDigest proves the ZIP-wide SHA-256 is mandatory and well-formed.
func TestManifestRequiresPackageDigest(t *testing.T) {
	base := domain.EvidenceManifest{
		SchemaVersion:   "1.0",
		ExporterVersion: "1.0.0",
		ExportID:        "export-1",
		CutoffAt:        fixedNow,
		Core: domain.ManifestCoreEvidence{
			TaskID:        "task-1",
			AuditEventIDs: []domain.AuditEventID{"audit-1"},
			Complete:      true,
		},
	}
	// Only non-conforming digests are listed here; the valid one is asserted below.
	for _, digest := range []string{"", "abc", "A" + strings64()[1:], strings64() + "0"} {
		base.Integrity = domain.PackageIntegrity{SHA256: digest, SizeBytes: 10}
		if err := base.Validate("export-1"); err == nil {
			t.Fatalf("digest %q must be rejected", digest)
		}
	}
	base.Integrity = domain.PackageIntegrity{SHA256: strings64(), SizeBytes: 10}
	if err := base.Validate("export-1"); err != nil {
		t.Fatalf("a 64-hex digest should validate: %v", err)
	}
	// A manifest from another export must never validate against this one.
	if err := base.Validate("export-2"); err == nil {
		t.Fatalf("a mismatched export id must be rejected")
	}
}

// TestManifestRequiresExplicitMissingEvidence covers the "partial only with reason" rule.
func TestManifestRequiresExplicitMissingEvidence(t *testing.T) {
	manifest := domain.EvidenceManifest{
		SchemaVersion:   "1.0",
		ExporterVersion: "1.0.0",
		ExportID:        "export-1",
		CutoffAt:        fixedNow,
		Core: domain.ManifestCoreEvidence{
			TaskID:        "task-1",
			AuditEventIDs: []domain.AuditEventID{"audit-1"},
			Complete:      true,
		},
		Integrity: domain.PackageIntegrity{SHA256: strings64(), SizeBytes: 10},
		MissingEvidence: []domain.MissingEvidence{
			{Source: "agent_logs", Reason: "retention_elapsed"},
		},
	}
	if err := manifest.Validate("export-1"); err == nil {
		t.Fatalf("missing evidence without a recorded time must be rejected")
	}
	manifest.MissingEvidence[0].RecordedAt = fixedNow
	if err := manifest.Validate("export-1"); err != nil {
		t.Fatalf("fully described missing evidence should validate: %v", err)
	}
}

// TestLegalHoldLifecycle checks apply, review and release, including the ordinary terminal rule.
func TestLegalHoldLifecycle(t *testing.T) {
	export := newReadyExport(t)
	owner := userPrincipal(t)

	if err := export.ApplyLegalHold(owner, "litigation hold 2026-12", fixedNow); err != nil {
		t.Fatalf("ApplyLegalHold: %v", err)
	}
	if export.Status() != contract.ExportStatusHeld || !export.Hold.Active {
		t.Fatalf("export should be held, status=%q active=%v", export.Status(), export.Hold.Active)
	}
	if export.Hold.NextReviewAt == nil {
		t.Fatalf("a hold must schedule the 90-day review reminder")
	}
	// Repeating the hold must not silently reset the review clock.
	if err := export.ApplyLegalHold(owner, "again", fixedNow); err == nil {
		t.Fatalf("applying a second hold must be rejected")
	}
	// An Agent may never place or release a hold.
	agentPrincipal, err := domain.NewPrincipal(contract.PrincipalKindAgent, "agent-1")
	if err != nil {
		t.Fatalf("NewPrincipal: %v", err)
	}
	if err := export.ApplyLegalHold(agentPrincipal, "agent reason", fixedNow); err == nil {
		t.Fatalf("an agent must not place a legal hold")
	}
	if err := export.ReleaseLegalHold(agentPrincipal, "agent reason", fixedNow); err == nil {
		t.Fatalf("an agent must not release a legal hold")
	}
}

// TestLegalHoldReleaseIsGuarded proves `expired` stays terminal for ordinary callers while the
// guarded release path can still free the package.
func TestLegalHoldReleaseIsGuarded(t *testing.T) {
	export := newReadyExport(t)
	owner := userPrincipal(t)
	if err := export.ApplyLegalHold(owner, "litigation hold", fixedNow); err != nil {
		t.Fatalf("ApplyLegalHold: %v", err)
	}
	if err := export.ApplyTrigger("legal_hold_released_and_lifetime_elapsed", fixedNow); err != nil {
		t.Fatalf("held -> expired: %v", err)
	}
	if export.Status() != contract.ExportStatusExpired {
		t.Fatalf("export should be expired, got %q", export.Status())
	}
	// A released-and-expired export must not be manipulated through ordinary triggers.
	if err := export.ApplyTrigger("package_sealed", fixedNow); !errors.Is(err, domain.ErrStateTransition) {
		t.Fatalf("expired export must reject ordinary triggers: %v", err)
	}
	// The guarded release is declared for exactly this state and trigger.
	target, guard, ok := contract.ExportLifecycleGuardedTarget(contract.ExportStatusExpired, "released")
	if !ok || target != contract.ExportStatusExpired || guard != "legal_hold" {
		t.Fatalf("guarded target = %q/%q/%v", target, guard, ok)
	}
	if err := export.ReleaseLegalHold(owner, "hold lifted by owner", fixedNow); err != nil {
		t.Fatalf("ReleaseLegalHold: %v", err)
	}
	if export.Hold.Active {
		t.Fatalf("hold should be cleared")
	}
	if export.Status() != contract.ExportStatusExpired {
		t.Fatalf("release must keep the export expired, got %q", export.Status())
	}
	if err := export.ReleaseLegalHold(owner, "again", fixedNow); err == nil {
		t.Fatalf("releasing a cleared hold must be rejected")
	}
}

// TestLegalHoldReleaseBeforeLifetimeStaysHeld proves a released hold does not become a package
// that bypasses the ordinary TTL: the export remains held until the lifetime elapses.
func TestLegalHoldReleaseBeforeLifetimeStaysHeld(t *testing.T) {
	export := newReadyExport(t)
	owner := userPrincipal(t)
	if err := export.ApplyLegalHold(owner, "litigation hold", fixedNow); err != nil {
		t.Fatalf("ApplyLegalHold: %v", err)
	}
	if err := export.ReleaseLegalHold(owner, "hold lifted early", fixedNow); err != nil {
		t.Fatalf("ReleaseLegalHold: %v", err)
	}
	if export.Hold.Active || export.Status() != contract.ExportStatusHeld {
		t.Fatalf("early release = %q active=%v, want held inactive", export.Status(), export.Hold.Active)
	}
	later := fixedNow.Add(2 * time.Hour)
	if err := export.Expire(later, later.Add(time.Minute)); err != nil {
		t.Fatalf("Expire after early release: %v", err)
	}
	if export.Status() != contract.ExportStatusExpired {
		t.Fatalf("released hold was not expired: %q", export.Status())
	}
}

// TestLegalHoldReviewContinueResetsClock proves a review is an acknowledgement, not a release.
func TestLegalHoldReviewContinueResetsClock(t *testing.T) {
	export := newReadyExport(t)
	owner := userPrincipal(t)
	if err := export.ApplyLegalHold(owner, "litigation hold", fixedNow); err != nil {
		t.Fatalf("ApplyLegalHold: %v", err)
	}
	first := *export.Hold.NextReviewAt
	reviewed := first.Add(time.Hour)
	if err := export.ReviewLegalHold(owner, domain.LegalHoldReviewContinue,
		"still in litigation", reviewed, domain.DefaultLegalHoldReviewInterval); err != nil {
		t.Fatalf("ReviewLegalHold: %v", err)
	}
	if export.Hold.Active != true || export.Status() != contract.ExportStatusHeld {
		t.Fatalf("continue review changed the hold: %+v", export.Hold)
	}
	if export.Hold.NextReviewAt == nil || !export.Hold.NextReviewAt.Equal(
		reviewed.Add(domain.DefaultLegalHoldReviewInterval)) {
		t.Fatalf("continue review did not reset the review clock: %v", export.Hold.NextReviewAt)
	}
}

// TestLegalHoldCanProtectAnExpiredPackage proves a hold may be placed after the TTL elapsed, so
// the cleanup queue cannot race an expiring package without a guard.
func TestLegalHoldCanProtectAnExpiredPackage(t *testing.T) {
	export := newReadyExport(t)
	owner := userPrincipal(t)
	if err := export.Expire(fixedNow, fixedNow.Add(time.Minute)); err != nil {
		t.Fatalf("Expire: %v", err)
	}
	if err := export.ApplyLegalHoldWithReview(owner, "late litigation hold",
		fixedNow, domain.DefaultLegalHoldReviewInterval); err != nil {
		t.Fatalf("ApplyLegalHoldWithReview on expired export: %v", err)
	}
	if export.Status() != contract.ExportStatusExpired || !export.Hold.Active {
		t.Fatalf("late hold = %q active=%v, want expired active", export.Status(), export.Hold.Active)
	}
	if err := export.ReleaseLegalHold(owner, "late hold lifted", fixedNow); err != nil {
		t.Fatalf("ReleaseLegalHold on expired hold: %v", err)
	}
	if export.Hold.Active || export.Status() != contract.ExportStatusExpired {
		t.Fatalf("released expired hold = %q active=%v", export.Status(), export.Hold.Active)
	}
}

// TestSubscriptionLeaseIsNotASession pins the distinction the contract relies on.
func TestSubscriptionLeaseIsNotASession(t *testing.T) {
	lease, err := domain.NewSubscriptionLease("lease-1", "agent-1",
		[]domain.SubscriptionTarget{{Kind: "resource", ResourceID: ptr(domain.ResourceID("res-1"))}}, fixedNow)
	if err != nil {
		t.Fatalf("NewSubscriptionLease: %v", err)
	}
	if lease.Status() != contract.SubscriptionLeaseStatusActive {
		t.Fatalf("lease should start active, got %q", lease.Status())
	}
	if lease.IdleTimeout != domain.DefaultSubscriptionIdleTimeout {
		t.Fatalf("idle timeout = %d, want %d", lease.IdleTimeout, domain.DefaultSubscriptionIdleTimeout)
	}
	// Activity extends the idle deadline.
	later := fixedNow.Add(10 * time.Minute)
	lease.Touch(later)
	if !lease.ExpiresAt.After(fixedNow) {
		t.Fatalf("touch should extend the lease deadline")
	}
	// The maximum lifetime caps extension, so a busy stream still ends.
	lease.Touch(lease.OpenedAt.Add(lease.MaxLifetime.Duration() + time.Hour))
	if lease.ExpiresAt.After(lease.OpenedAt.Add(lease.MaxLifetime.Duration())) {
		t.Fatalf("lease outlived its maximum lifetime: %s", lease.ExpiresAt)
	}
	if err := lease.ApplyTrigger("idle_timeout", later); err != nil {
		t.Fatalf("idle_timeout: %v", err)
	}
	if lease.Status() != contract.SubscriptionLeaseStatusIdleExpired {
		t.Fatalf("lease status = %q", lease.Status())
	}
	// A closed lease is terminal.
	if err := lease.ApplyTrigger("idle_timeout", later); !errors.Is(err, domain.ErrStateTransition) {
		t.Fatalf("closed lease must reject further transitions: %v", err)
	}
}

// TestSubscriptionLeaseRevokedByPermissionReduction covers immediate revocation on scope loss.
func TestSubscriptionLeaseRevokedByPermissionReduction(t *testing.T) {
	lease, err := domain.NewSubscriptionLease("lease-1", "agent-1",
		[]domain.SubscriptionTarget{{Kind: "node", NodeID: ptr(domain.NodeID("node-1"))}}, fixedNow)
	if err != nil {
		t.Fatalf("NewSubscriptionLease: %v", err)
	}
	if err := lease.ApplyTrigger("permission_revoked", fixedNow); err != nil {
		t.Fatalf("permission_revoked: %v", err)
	}
	if lease.Status() != contract.SubscriptionLeaseStatusRevoked {
		t.Fatalf("lease status = %q", lease.Status())
	}
	if lease.ClosedAt == nil {
		t.Fatalf("a closed lease must record closed_at")
	}
}

// TestSubscriptionLeaseRequiresSubscription rejects an empty listen stream.
func TestSubscriptionLeaseRequiresSubscription(t *testing.T) {
	if _, err := domain.NewSubscriptionLease("lease-1", "agent-1", nil, fixedNow); err == nil {
		t.Fatalf("a lease without subscriptions must be rejected")
	}
	if _, err := domain.NewSubscriptionLease("", "agent-1",
		[]domain.SubscriptionTarget{{Kind: "event"}}, fixedNow); err == nil {
		t.Fatalf("a lease without an id must be rejected")
	}
}

// strings64 returns a valid lowercase 64-hex digest for integrity tests.
func strings64() string {
	return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
