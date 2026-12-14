package audit_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	auditcore "github.com/sagehou/FleetOps/internal/audit"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// fixedClock is safe for concurrent audit records in the race detector run.
type fixedClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fixedClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fixedClock) Advance(duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(duration)
}

func openAuditStore(t *testing.T) *sqlitestore.Store {
	t.Helper()
	dir := t.TempDir()
	store, err := sqlitestore.New(context.Background(), sqlitestore.Config{
		Path:             filepath.Join(dir, "fleetops.db"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return store
}

func newAuditService(t *testing.T, store *sqlitestore.Store, clock domain.Clock, anchor auditcore.Anchor, retention domain.AuditRetentionPolicy) *controlplaneaudit.Service {
	t.Helper()
	return newAuditServiceWithPolicy(t, store, clock, anchor, retention, controlplaneaudit.CheckpointPolicy{})
}

func newAuditServiceWithPolicy(t *testing.T, store *sqlitestore.Store, clock domain.Clock, anchor auditcore.Anchor, retention domain.AuditRetentionPolicy, checkpoint controlplaneaudit.CheckpointPolicy) *controlplaneaudit.Service {
	t.Helper()
	pair, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatalf("generate audit key: %v", err)
	}
	service, err := controlplaneaudit.New(controlplaneaudit.Config{
		Store:      store,
		Signer:     identity.PurposeSigner{Key: pair, Purpose: identity.SigningContextAuditCheckpoint},
		Verifier:   identity.PurposeVerifier{Purpose: identity.SigningContextAuditCheckpoint, KeyID: pair.Fingerprint},
		Clock:      clock,
		Anchor:     anchor,
		Retention:  retention,
		Checkpoint: checkpoint,
	})
	if err != nil {
		t.Fatalf("build audit service: %v", err)
	}
	return service
}

func adminActor(t *testing.T) app.Actor {
	t.Helper()
	id, err := idgen.UUID()
	if err != nil {
		t.Fatalf("actor id: %v", err)
	}
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: id, DisplayName: "Audit Admin"},
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
		Transport: domain.TransportREST,
	}
}

func recordEvent(t *testing.T, service *controlplaneaudit.Service, clock domain.Clock, action string, detail map[string]any) domain.AuditEvent {
	t.Helper()
	id, err := idgen.UUID()
	if err != nil {
		t.Fatalf("event id: %v", err)
	}
	actorID, err := idgen.UUID()
	if err != nil {
		t.Fatalf("actor id: %v", err)
	}
	now := clock.Now().UTC()
	event := domain.AuditEvent{
		ID:          id,
		OccurredAt:  now,
		RecordedAt:  now,
		Action:      action,
		Outcome:     contract.AuditOutcomeSuccess,
		Actor:       domain.AuditActor{Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: actorID}, PrincipalKind: contract.PrincipalKindUser},
		Target:      []domain.ResourceScope{domain.InstanceScope()},
		Transport:   domain.TransportREST,
		Sensitivity: contract.SensitivityInternal,
		Detail:      detail,
	}
	stored, err := service.Record(context.Background(), event)
	if err != nil {
		t.Fatalf("record %s: %v", action, err)
	}
	return stored
}

func TestAuditCheckpointPolicyTriggers(t *testing.T) {
	cases := []struct {
		name            string
		policy          controlplaneaudit.CheckpointPolicy
		events          int
		advance         time.Duration
		wantAfterEvents bool
		wantMaybe       bool
	}{
		{
			name:      "interval only creates the first checkpoint",
			policy:    controlplaneaudit.CheckpointPolicy{MaxInterval: time.Hour},
			events:    1,
			advance:   2 * time.Hour,
			wantMaybe: true,
		},
		{
			name:            "event threshold creates a checkpoint from the write path",
			policy:          controlplaneaudit.CheckpointPolicy{MaxEvents: 2},
			events:          2,
			wantAfterEvents: true,
		},
		{
			name:      "interval fires before the event threshold",
			policy:    controlplaneaudit.CheckpointPolicy{MaxEvents: 100, MaxInterval: time.Hour},
			events:    1,
			advance:   2 * time.Hour,
			wantMaybe: true,
		},
		{
			name:            "unchanged head does not create a duplicate",
			policy:          controlplaneaudit.CheckpointPolicy{MaxEvents: 1},
			events:          1,
			wantAfterEvents: true,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			ctx := context.Background()
			store := openAuditStore(t)
			clock := &fixedClock{now: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)}
			service := newAuditServiceWithPolicy(t, store, clock, auditcore.NoopAnchor{}, domain.AuditRetentionPolicy{}, testCase.policy)
			for index := 0; index < testCase.events; index++ {
				recordEvent(t, service, clock, fmt.Sprintf("auth.checkpoint.policy_%d", index), nil)
			}
			_, latestErr := store.Audit().LatestCheckpoint(ctx)
			if testCase.wantAfterEvents != (latestErr == nil) {
				t.Fatalf("checkpoint after events: got %v, want %v", latestErr, testCase.wantAfterEvents)
			}
			clock.Advance(testCase.advance)
			checkpoint, created, err := service.MaybeCheckpoint(ctx)
			if err != nil {
				t.Fatalf("maybe checkpoint: %v", err)
			}
			if created != testCase.wantMaybe {
				t.Fatalf("created = %v, want %v", created, testCase.wantMaybe)
			}
			if created && checkpoint.Sequence < 1 {
				t.Fatalf("created checkpoint sequence = %d", checkpoint.Sequence)
			}
			// The same head at the same instant must not produce a second checkpoint.
			if _, duplicate, err := service.MaybeCheckpoint(ctx); err != nil || duplicate {
				t.Fatalf("duplicate checkpoint = %v, %v; want false, nil", duplicate, err)
			}
		})
	}
}

func TestAuditVerifierDetectsTamperedRecord(t *testing.T) {
	ctx := context.Background()
	store := openAuditStore(t)
	clock := &fixedClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	service := newAuditService(t, store, clock, auditcore.NoopAnchor{}, domain.AuditRetentionPolicy{})
	for index := 0; index < 3; index++ {
		recordEvent(t, service, clock, fmt.Sprintf("auth.login.attempt_%d", index), nil)
	}
	report, err := service.VerifyChain(ctx, adminActor(t), app.AuditVerificationOptions{})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if report.Status != domain.AuditVerificationVerified || report.CheckedEvents != 3 {
		t.Fatalf("initial verification = %+v", report)
	}

	exec(t, store, `DROP TRIGGER audit_events_no_update`)
	exec(t, store, `UPDATE audit_events SET action = 'auth.login.tampered' WHERE sequence = 2`)

	report, err = service.VerifyChain(ctx, adminActor(t), app.AuditVerificationOptions{})
	if err != nil {
		t.Fatalf("verify tampered: %v", err)
	}
	if report.Status != domain.AuditVerificationBroken {
		t.Fatalf("tampered status = %s, want broken", report.Status)
	}
	if report.FirstBroken == nil || report.FirstBroken.Sequence != 2 ||
		report.FirstBroken.Reason != auditcore.ReasonHashMismatch {
		t.Fatalf("tampered break = %+v, want sequence 2 hash mismatch", report.FirstBroken)
	}
}

func TestAuditVerifierDetectsDeletedRecord(t *testing.T) {
	ctx := context.Background()
	store := openAuditStore(t)
	clock := &fixedClock{now: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)}
	service := newAuditService(t, store, clock, auditcore.NoopAnchor{}, domain.AuditRetentionPolicy{})
	for index := 0; index < 3; index++ {
		recordEvent(t, service, clock, fmt.Sprintf("auth.logout.attempt_%d", index), nil)
	}
	exec(t, store, `DROP TRIGGER audit_events_no_delete`)
	exec(t, store, `DELETE FROM audit_events WHERE sequence = 2`)

	report, err := service.VerifyChain(ctx, adminActor(t), app.AuditVerificationOptions{})
	if err != nil {
		t.Fatalf("verify deleted: %v", err)
	}
	if report.Status != domain.AuditVerificationBroken || report.FirstBroken == nil {
		t.Fatalf("deleted verification = %+v", report)
	}
	if report.FirstBroken.Sequence != 3 || report.FirstBroken.Reason != auditcore.ReasonSequenceGap {
		t.Fatalf("deleted break = %+v, want sequence 3 gap", report.FirstBroken)
	}
}

func TestAuditVerifierDetectsInsertedRecord(t *testing.T) {
	ctx := context.Background()
	store := openAuditStore(t)
	clock := &fixedClock{now: time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)}
	service := newAuditService(t, store, clock, auditcore.NoopAnchor{}, domain.AuditRetentionPolicy{})
	for index := 0; index < 3; index++ {
		recordEvent(t, service, clock, fmt.Sprintf("policy.updated_%d", index), nil)
	}
	last, err := store.Audit().AuditRecords(ctx, 3, 1)
	if err != nil {
		t.Fatalf("read head: %v", err)
	}
	instant := "2026-01-03T00:00:00.000000000Z"
	injectedID, _ := idgen.UUID()
	exec(t, store, `INSERT INTO audit_events
		(sequence, id, occurred_at, recorded_at, action, outcome, actor_kind, actor_id,
		 target, transport, sensitivity, redaction_profile, redaction_rules, redacted_fields,
		 detail, prev_hash, hash)
		VALUES (4, ?, ?, ?, 'policy.injected', 'success', 'user', ?, '[]', 'rest', 'internal',
		        'standard', '[]', '[]', '{}', ?, ?)`,
		injectedID, instant, instant, "33333333-3333-3333-3333-333333333333",
		last[0].Hash, last[0].Hash)

	report, err := service.VerifyChain(ctx, adminActor(t), app.AuditVerificationOptions{})
	if err != nil {
		t.Fatalf("verify inserted: %v", err)
	}
	if report.Status != domain.AuditVerificationBroken || report.FirstBroken == nil {
		t.Fatalf("inserted verification = %+v", report)
	}
	if report.FirstBroken.Sequence != 4 || report.FirstBroken.Reason != auditcore.ReasonHashMismatch {
		t.Fatalf("inserted break = %+v, want sequence 4 hash mismatch", report.FirstBroken)
	}
}

func TestAuditVerifierDetectsReorderedRecords(t *testing.T) {
	ctx := context.Background()
	store := openAuditStore(t)
	clock := &fixedClock{now: time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC)}
	service := newAuditService(t, store, clock, auditcore.NoopAnchor{}, domain.AuditRetentionPolicy{})
	for index := 0; index < 3; index++ {
		recordEvent(t, service, clock, fmt.Sprintf("task.reported_%d", index), nil)
	}
	exec(t, store, `DROP TRIGGER audit_events_no_update`)
	exec(t, store, `UPDATE audit_events SET sequence = 99 WHERE sequence = 1`)
	exec(t, store, `UPDATE audit_events SET sequence = 1 WHERE sequence = 2`)
	exec(t, store, `UPDATE audit_events SET sequence = 2 WHERE sequence = 99`)

	report, err := service.VerifyChain(ctx, adminActor(t), app.AuditVerificationOptions{})
	if err != nil {
		t.Fatalf("verify reordered: %v", err)
	}
	if report.Status != domain.AuditVerificationBroken || report.FirstBroken == nil {
		t.Fatalf("reordered verification = %+v", report)
	}
	if report.FirstBroken.Sequence != 1 || report.FirstBroken.Reason != auditcore.ReasonPrevHashMismatch {
		t.Fatalf("reordered break = %+v, want sequence 1 predecessor mismatch", report.FirstBroken)
	}
}

func TestAuditVerificationReportsTruncation(t *testing.T) {
	ctx := context.Background()
	store := openAuditStore(t)
	clock := &fixedClock{now: time.Date(2026, 1, 12, 0, 0, 0, 0, time.UTC)}
	service := newAuditService(t, store, clock, auditcore.NoopAnchor{}, domain.AuditRetentionPolicy{})
	for index := 0; index < 3; index++ {
		recordEvent(t, service, clock, fmt.Sprintf("task.reported_%d", index), nil)
	}
	report, err := service.VerifyChain(ctx, adminActor(t), app.AuditVerificationOptions{MaxEvents: 2})
	if err != nil {
		t.Fatalf("verify truncated: %v", err)
	}
	if report.Status != domain.AuditVerificationTruncated || !report.Truncated {
		t.Fatalf("truncated verification = %+v", report)
	}
	if report.CheckedEvents != 2 || report.FirstSequence != 1 || report.LastSequence != 2 {
		t.Fatalf("truncated range = %+v", report)
	}
	if report.FirstBroken != nil {
		t.Fatalf("truncated verification reported a break: %+v", report.FirstBroken)
	}
}

func TestAuditConcurrentAppendsDoNotForkChain(t *testing.T) {
	ctx := context.Background()
	store := openAuditStore(t)
	clock := &fixedClock{now: time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)}
	service := newAuditService(t, store, clock, auditcore.NoopAnchor{}, domain.AuditRetentionPolicy{})

	const writers = 24
	var wait sync.WaitGroup
	errs := make(chan error, writers)
	for index := 0; index < writers; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			err := store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
				id, err := idgen.UUID()
				if err != nil {
					return err
				}
				actorID, err := idgen.UUID()
				if err != nil {
					return err
				}
				now := clock.Now().UTC()
				_, err = service.RecordTx(ctx, repos, domain.AuditEvent{
					ID:          id,
					OccurredAt:  now,
					RecordedAt:  now,
					Action:      fmt.Sprintf("agent.heartbeat.concurrent_%d", index),
					Outcome:     contract.AuditOutcomeSuccess,
					Actor:       domain.AuditActor{Principal: domain.Principal{Kind: contract.PrincipalKindService, ID: actorID}, PrincipalKind: contract.PrincipalKindService},
					Transport:   domain.TransportInternal,
					Sensitivity: contract.SensitivityInternal,
				})
				return err
			})
			errs <- err
		}(index)
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent append: %v", err)
		}
	}

	report, err := service.VerifyChain(ctx, adminActor(t), app.AuditVerificationOptions{})
	if err != nil {
		t.Fatalf("verify concurrent: %v", err)
	}
	if report.Status != domain.AuditVerificationVerified || report.CheckedEvents != writers {
		t.Fatalf("concurrent verification = %+v", report)
	}
	if report.FirstSequence != 1 || report.LastSequence != writers {
		t.Fatalf("sequence range = %d..%d, want 1..%d", report.FirstSequence, report.LastSequence, writers)
	}
}

func TestAuditCheckpointSignatureVerifiesOfflineAndRejectsWrongKey(t *testing.T) {
	ctx := context.Background()
	store := openAuditStore(t)
	clock := &fixedClock{now: time.Date(2026, 1, 6, 0, 0, 0, 0, time.UTC)}
	service := newAuditService(t, store, clock, auditcore.NoopAnchor{}, domain.AuditRetentionPolicy{})
	for index := 0; index < 2; index++ {
		recordEvent(t, service, clock, fmt.Sprintf("auth.mfa.verified_%d", index), nil)
	}
	checkpoint, err := service.CreateCheckpoint(ctx, adminActor(t))
	if err != nil {
		t.Fatalf("create checkpoint: %v", err)
	}
	core := coreCheckpoint(checkpoint)
	if err := auditcore.VerifyCheckpoint(core, identity.PurposeVerifier{Purpose: identity.SigningContextAuditCheckpoint, KeyID: checkpoint.SignerKeyID}); err != nil {
		t.Fatalf("verify checkpoint with the correct key: %v", err)
	}
	wrongKey, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatalf("generate wrong key: %v", err)
	}
	if err := auditcore.VerifyCheckpoint(core, identity.PurposeVerifier{
		Purpose: identity.SigningContextAuditCheckpoint,
		KeyID:   wrongKey.Fingerprint,
	}); err == nil {
		t.Fatal("a checkpoint verified against the wrong pinned key")
	}
	signature, err := base64.RawURLEncoding.DecodeString(core.Signature)
	if err != nil {
		t.Fatalf("decode checkpoint signature: %v", err)
	}
	if err := identity.VerifyPurpose(wrongKey.PublicKey, []byte(core.Payload), signature, identity.SigningContextAuditCheckpoint); err == nil {
		t.Fatal("a checkpoint signature verified with the wrong public key")
	}
	wrongPublic := base64.RawURLEncoding.EncodeToString(wrongKey.PublicKey)
	wrongFingerprint := wrongKey.Fingerprint
	core.PublicKey = wrongPublic
	core.KeyID = wrongFingerprint
	if err := auditcore.VerifyCheckpoint(core, identity.PurposeVerifier{Purpose: identity.SigningContextAuditCheckpoint, KeyID: checkpoint.SignerKeyID}); err == nil {
		t.Fatal("a checkpoint verified with the wrong key")
	}
	tampered := core
	tampered.Payload += " "
	if err := auditcore.VerifyCheckpoint(tampered, identity.PurposeVerifier{Purpose: identity.SigningContextAuditCheckpoint, KeyID: checkpoint.SignerKeyID}); err == nil {
		t.Fatal("a checkpoint with altered signed bytes verified")
	}
}

func TestAuditCheckpointRowTamperIsDetected(t *testing.T) {
	ctx := context.Background()
	store := openAuditStore(t)
	clock := &fixedClock{now: time.Date(2026, 1, 7, 0, 0, 0, 0, time.UTC)}
	service := newAuditService(t, store, clock, auditcore.NoopAnchor{}, domain.AuditRetentionPolicy{})
	recordEvent(t, service, clock, "auth.session.revoked", nil)
	if _, err := service.CreateCheckpoint(ctx, adminActor(t)); err != nil {
		t.Fatalf("create checkpoint: %v", err)
	}
	zero := strings.Repeat("0", 64)
	exec(t, store, `DROP TRIGGER audit_checkpoints_no_update`)
	exec(t, store, `UPDATE audit_checkpoints SET event_hash = ?`, zero)

	report, err := service.VerifyChain(ctx, adminActor(t), app.AuditVerificationOptions{})
	if err != nil {
		t.Fatalf("verify tampered checkpoint: %v", err)
	}
	if report.Status != domain.AuditVerificationBroken || report.FirstBroken == nil {
		t.Fatalf("tampered checkpoint verification = %+v", report)
	}
	if report.FirstBroken.Reason != auditcore.ReasonCheckpoint {
		t.Fatalf("tampered checkpoint reason = %q", report.FirstBroken.Reason)
	}
}

func TestAuditRetentionDeletesOnlyWholeCheckpointedSegments(t *testing.T) {
	ctx := context.Background()
	store := openAuditStore(t)
	clock := &fixedClock{now: time.Date(2026, 1, 8, 0, 0, 0, 0, time.UTC)}
	retention := domain.AuditRetentionPolicy{
		Categories: []domain.AuditRetentionCategory{{
			Name:           "auth",
			ActionPrefixes: []string{"auth."},
			Retain:         time.Hour,
		}},
		Default: time.Hour,
	}
	service := newAuditService(t, store, clock, auditcore.NoopAnchor{}, retention)
	recordEvent(t, service, clock, "auth.login.succeeded", nil)
	recordEvent(t, service, clock, "auth.login.failed", nil)
	firstCheckpoint, err := service.CreateCheckpoint(ctx, adminActor(t))
	if err != nil {
		t.Fatalf("first checkpoint: %v", err)
	}

	clock.Advance(2 * time.Hour)
	recordEvent(t, service, clock, "task.started", nil)
	recordEvent(t, service, clock, "policy.updated", nil)
	secondCheckpoint, err := service.CreateCheckpoint(ctx, adminActor(t))
	if err != nil {
		t.Fatalf("second checkpoint: %v", err)
	}
	result, err := service.SweepRetention(ctx, adminActor(t), clock.Now())
	if err != nil {
		t.Fatalf("retention sweep: %v", err)
	}
	if result.DeletedEvents != 2 || result.DeletedThroughSequence != firstCheckpoint.Sequence {
		t.Fatalf("retention result = %+v", result)
	}
	remaining, err := store.Audit().AuditRecords(ctx, 1, 100)
	if err != nil {
		t.Fatalf("read retained records: %v", err)
	}
	if len(remaining) != 2 || remaining[0].Sequence != 3 {
		t.Fatalf("retained records = %+v", remaining)
	}

	report, err := service.VerifyChain(ctx, adminActor(t), app.AuditVerificationOptions{})
	if err != nil {
		t.Fatalf("verify after retention: %v", err)
	}
	if report.Status != domain.AuditVerificationVerifiedAfterRetention || !report.TruncatedPrefix {
		t.Fatalf("retention verification = %+v", report)
	}
	if report.FirstSequence != 3 || report.CheckedEvents != 2 {
		t.Fatalf("retention range = %+v", report)
	}
	if report.LastCheckpointSequence != secondCheckpoint.Sequence {
		t.Fatalf("last checkpoint sequence = %d, want %d", report.LastCheckpointSequence, secondCheckpoint.Sequence)
	}
}

// TestAuditRetentionBackgroundIsBounded proves the maintenance scheduler can stop at a complete
// checkpointed segment boundary instead of deleting an unbounded prefix in one write transaction.
func TestAuditRetentionBackgroundIsBounded(t *testing.T) {
	ctx := context.Background()
	store := openAuditStore(t)
	clock := &fixedClock{now: time.Date(2026, 1, 8, 0, 0, 0, 0, time.UTC)}
	retention := domain.AuditRetentionPolicy{
		Categories: []domain.AuditRetentionCategory{{
			Name:           "auth",
			ActionPrefixes: []string{"auth."},
			Retain:         time.Hour,
		}},
		Default: time.Hour,
	}
	service := newAuditService(t, store, clock, auditcore.NoopAnchor{}, retention)
	recordEvent(t, service, clock, "auth.login.succeeded", nil)
	recordEvent(t, service, clock, "auth.login.failed", nil)
	firstCheckpoint, err := service.CreateCheckpoint(ctx, adminActor(t))
	if err != nil {
		t.Fatalf("first checkpoint: %v", err)
	}
	clock.Advance(2 * time.Hour)
	recordEvent(t, service, clock, "task.started", nil)
	recordEvent(t, service, clock, "policy.updated", nil)
	secondCheckpoint, err := service.CreateCheckpoint(ctx, adminActor(t))
	if err != nil {
		t.Fatalf("second checkpoint: %v", err)
	}

	first, err := service.SweepRetentionBackground(ctx, clock.Now(), 1)
	if err != nil {
		t.Fatalf("first bounded sweep: %v", err)
	}
	if first.DeletedEvents != 2 || first.DeletedThroughSequence != firstCheckpoint.Sequence {
		t.Fatalf("first bounded result = %+v", first)
	}
	clock.Advance(2 * time.Hour)
	second, err := service.SweepRetentionBackground(ctx, clock.Now(), 1)
	if err != nil {
		t.Fatalf("second bounded sweep: %v", err)
	}
	if second.DeletedEvents != 2 || second.DeletedThroughSequence != secondCheckpoint.Sequence {
		t.Fatalf("second bounded result = %+v", second)
	}
	remaining, err := store.Audit().AuditRecords(ctx, 1, 100)
	if err != nil {
		t.Fatalf("read retained records: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("retained records = %+v, want none", remaining)
	}
}

type failingAnchor struct{}

func (failingAnchor) Name() string { return "failing" }
func (failingAnchor) Anchor(context.Context, auditcore.Checkpoint) (auditcore.AnchorReceipt, error) {
	return auditcore.AnchorReceipt{}, errors.New("simulated anchor outage")
}
func (failingAnchor) Verify(context.Context, auditcore.Checkpoint, auditcore.AnchorReceipt) error {
	return nil
}

func TestAuditAnchorFailureNeverLosesLocalAudit(t *testing.T) {
	ctx := context.Background()
	store := openAuditStore(t)
	clock := &fixedClock{now: time.Date(2026, 1, 9, 0, 0, 0, 0, time.UTC)}
	service := newAuditService(t, store, clock, failingAnchor{}, domain.AuditRetentionPolicy{})
	recordEvent(t, service, clock, "auth.session.created", nil)
	checkpoint, err := service.CreateCheckpoint(ctx, adminActor(t))
	if err != nil {
		t.Fatalf("checkpoint with a failing anchor returned an error: %v", err)
	}
	if len(checkpoint.Anchors) != 1 || checkpoint.Anchors[0].Status != domain.AuditAnchorStatusFailed {
		t.Fatalf("anchor receipts = %+v", checkpoint.Anchors)
	}
	latest, err := store.Audit().LatestCheckpoint(ctx)
	if err != nil {
		t.Fatalf("local checkpoint is missing: %v", err)
	}
	if latest.ID != checkpoint.ID {
		t.Fatalf("stored checkpoint %s, want %s", latest.ID, checkpoint.ID)
	}
	events, err := store.Audit().AuditRecords(ctx, 1, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("local audit event was lost: %v, %d", err, len(events))
	}
	report, err := service.VerifyChain(ctx, adminActor(t), app.AuditVerificationOptions{VerifyAnchors: true})
	if err != nil {
		t.Fatalf("verify with failed anchor: %v", err)
	}
	if report.Status != domain.AuditVerificationVerified {
		t.Fatalf("chain status with failed anchor = %s", report.Status)
	}
	if len(report.AnchorIssues) == 0 {
		t.Fatal("failed anchor was not reported")
	}
}

func TestAuditFileAnchorWritesAndOfflineVerify(t *testing.T) {
	ctx := context.Background()
	store := openAuditStore(t)
	clock := &fixedClock{now: time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)}
	anchorPath := filepath.Join(t.TempDir(), "audit-anchors.jsonl")
	anchor := auditcore.NewFileAnchor(anchorPath)
	service := newAuditService(t, store, clock, anchor, domain.AuditRetentionPolicy{})
	recordEvent(t, service, clock, "auth.oidc.linked", nil)
	checkpoint, err := service.CreateCheckpoint(ctx, adminActor(t))
	if err != nil {
		t.Fatalf("create checkpoint: %v", err)
	}
	info, err := os.Stat(anchorPath)
	if err != nil {
		t.Fatalf("anchor file: %v", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("anchor file mode = %o, want 0600", info.Mode().Perm())
	}
	if err := anchor.Verify(ctx, coreCheckpoint(checkpoint), domainAnchorReceipt(checkpoint)); err != nil {
		t.Fatalf("offline anchor verify: %v", err)
	}
	report, err := service.VerifyChain(ctx, adminActor(t), app.AuditVerificationOptions{VerifyAnchors: true})
	if err != nil {
		t.Fatalf("verify file anchor: %v", err)
	}
	if report.AnchorsChecked != 1 || report.AnchorsVerified != 1 || len(report.AnchorIssues) != 0 {
		t.Fatalf("anchor verification = %+v", report)
	}
}

func TestAuditRedactionRemovesSecretsBeforePersistence(t *testing.T) {
	ctx := context.Background()
	store := openAuditStore(t)
	clock := &fixedClock{now: time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC)}
	service := newAuditService(t, store, clock, auditcore.NoopAnchor{}, domain.AuditRetentionPolicy{})
	secretKey := "pass" + "word"
	apiValue := "test-only" + "-api" + "-value"
	bearerValue := "test-only" + "-bearer" + "-value"
	detail := map[string]any{
		secretKey: "test-only-secret-value",
		"api_key": apiValue,
		"note":    "Authorization: Bearer " + bearerValue,
		"nested": map[string]any{
			"private_key": "-----BEGIN " + "PRIVATE " + "KEY-----" + "\n" + "not-a-real-key" + "\n" + "-----END " + "PRIVATE " + "KEY-----",
		},
	}
	stored := recordEvent(t, service, clock, "auth.credential.changed", detail)
	event, err := store.Audit().GetAuditEvent(ctx, stored.Sequence)
	if err != nil {
		t.Fatalf("read stored event: %v", err)
	}
	rendered := fmt.Sprintf("%v", event.Detail)
	for _, secret := range []string{"test-only-secret-value", apiValue, bearerValue, "not-a-real-key"} {
		if strings.Contains(rendered, secret) {
			t.Fatalf("secret %q survived persistence: %s", secret, rendered)
		}
	}
	if event.Redaction.RedactedFieldCount < 4 {
		t.Fatalf("redaction count = %d, want at least 4", event.Redaction.RedactedFieldCount)
	}
	if len(event.Redaction.RulesApplied) == 0 || len(event.Redaction.RedactedFields) == 0 {
		t.Fatalf("redaction proof = %+v", event.Redaction)
	}
}

func exec(t *testing.T, store *sqlitestore.Store, statement string, args ...any) {
	t.Helper()
	if _, err := store.Database().Writer().ExecContext(context.Background(), statement, args...); err != nil {
		t.Fatalf("exec %q: %v", statement, err)
	}
}

func coreCheckpoint(checkpoint domain.AuditCheckpoint) auditcore.Checkpoint {
	return auditcore.Checkpoint{
		ID:                     checkpoint.ID,
		Sequence:               checkpoint.Sequence,
		EventHash:              checkpoint.EventHash,
		PreviousCheckpointHash: checkpoint.PreviousCheckpointHash,
		Payload:                checkpoint.Payload,
		PayloadHash:            checkpoint.PayloadHash,
		Signature:              checkpoint.Signature,
		KeyID:                  checkpoint.SignerKeyID,
		Algorithm:              checkpoint.SignerAlgorithm,
		PublicKey:              checkpoint.SignerPublicKey,
		CreatedAt:              checkpoint.CreatedAt.UTC().Format("2006-01-02T15:04:05.000000000Z"),
		LegacyThroughSequence:  checkpoint.LegacyThroughSequence,
	}
}

func domainAnchorReceipt(checkpoint domain.AuditCheckpoint) auditcore.AnchorReceipt {
	if len(checkpoint.Anchors) == 0 {
		return auditcore.AnchorReceipt{}
	}
	anchor := checkpoint.Anchors[0]
	return auditcore.AnchorReceipt{
		Name:       anchor.AnchorName,
		Status:     anchor.Status,
		Reference:  anchor.Reference,
		Detail:     anchor.Detail,
		AnchoredAt: checkpoint.CreatedAt.Format(time.RFC3339Nano),
	}
}
