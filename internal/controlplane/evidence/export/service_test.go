package export

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

const (
	exportTestUserID     = "11111111-1111-4111-8111-111111111111"
	exportTestOtherUser  = "22222222-2222-4222-8222-222222222222"
	exportTestNodeID     = "33333333-3333-4333-8333-333333333333"
	exportTestOtherNode  = "44444444-4444-4444-8444-444444444444"
	exportTestSnapshotID = "55555555-5555-4555-8555-555555555555"
	exportTestTaskID     = "66666666-6666-4666-8666-666666666666"
)

var exportTestNow = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

// exportTestClock is a mutable clock so TTL and lease tests never sleep.
type exportTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *exportTestClock) Now() domain.Timestamp {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now.UTC()
}

func (c *exportTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// exportTestDenials records refusals without needing the authentication service.
type exportTestDenials struct {
	mu      sync.Mutex
	reasons []string
}

func (d *exportTestDenials) RecordDenial(_ context.Context, _ app.Actor,
	_ []domain.ResourceScope, reason string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reasons = append(d.reasons, reason)
	return nil
}

func (d *exportTestDenials) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.reasons)
}

func (d *exportTestDenials) recordedReasons() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.reasons...)
}

// exportAuditDenials writes a real authz.denied event through the audit chain.
type exportAuditDenials struct {
	store *sqlitestore.Store
	clock *exportTestClock
}

func (d *exportAuditDenials) RecordDenial(ctx context.Context, actor app.Actor,
	_ []domain.ResourceScope, reason string) error {
	eventID, err := idgen.UUID()
	if err != nil {
		return err
	}
	now := d.clock.Now()
	_, err = d.store.Audit().AppendAuditEvent(ctx, domain.AuditEvent{
		ID: eventID, OccurredAt: now, RecordedAt: now,
		Action: domain.AuditActionAuthorizationDenied, Outcome: contract.AuditOutcomeDenied,
		Actor: domain.AuditActor{Principal: actor.Principal, PrincipalKind: actor.Principal.Kind,
			OwningUserID: actor.OwningUserID},
		Transport: domain.TransportREST, Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile: contract.RedactionProfileStandard, RulesApplied: []contract.RedactionRule{},
			RedactedFields: []string{}, RedactedFieldCount: 0,
		},
		Detail: map[string]any{"reason": reason},
	})
	return err
}

// exportTestSnapshots returns one frozen snapshot for any authorized caller. Authorization is the
// service's rule under test, so the fake deliberately does not re-implement it.
type exportTestSnapshots struct {
	mu        sync.Mutex
	snapshot  domain.EvidenceSnapshot
	err       error
	verifyErr error
	gets      int
}

func (f *exportTestSnapshots) Get(_ context.Context, _ app.Actor,
	_ domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets++
	if f.err != nil {
		return domain.EvidenceSnapshot{}, f.err
	}
	return f.snapshot, nil
}

func (f *exportTestSnapshots) Verify(_ context.Context, _ app.Actor,
	_ domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets++
	if f.verifyErr != nil {
		return domain.EvidenceSnapshot{}, f.verifyErr
	}
	if f.err != nil {
		return domain.EvidenceSnapshot{}, f.err
	}
	return f.snapshot, nil
}

// exportTestRedaction returns a synthetic #45 run over the supplied documents.
type exportTestRedaction struct {
	mu      sync.Mutex
	err     error
	block   bool
	started chan struct{}
	release chan struct{}
	calls   int
}

func (f *exportTestRedaction) PrepareRedactionForExport(ctx context.Context, _ app.Actor,
	request app.EvidenceRedactionRequest) (app.EvidenceRedactionResult, error) {
	f.mu.Lock()
	f.calls++
	block, started, release, failure := f.block, f.started, f.release, f.err
	f.mu.Unlock()
	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if block {
		select {
		case <-release:
		case <-ctx.Done():
			return app.EvidenceRedactionResult{}, ctx.Err()
		}
	}
	if failure != nil {
		return app.EvidenceRedactionResult{}, failure
	}
	runID, err := idgen.UUID()
	if err != nil {
		return app.EvidenceRedactionResult{}, err
	}
	now := time.Now().UTC()
	run := domain.EvidenceRedactionRun{
		ID: runID, SnapshotID: request.SnapshotID, TaskID: exportTestTaskID,
		Format: request.Format, AllowUnscanned: request.AllowUnscanned,
		CreatedAt: now,
		Redaction: domain.EvidenceRedaction{
			RuleSetVersion: domain.CurrentRedactionRuleSetVersion,
			Profile:        request.Profile,
			Passes: []domain.RedactionPass{
				{Stage: domain.RedactionStageCollection, RuleSetVersion: domain.CurrentRedactionRuleSetVersion,
					Profile: request.Profile, CategoryCounts: map[domain.RedactionCategory]int{}, At: now},
				{Stage: domain.RedactionStageExport, RuleSetVersion: domain.CurrentRedactionRuleSetVersion,
					Profile: request.Profile, CategoryCounts: map[domain.RedactionCategory]int{}, At: now},
			},
		},
	}
	for _, document := range request.Documents {
		run.Documents = append(run.Documents, domain.RedactedDocumentRecord{
			Name: document.Name, InputDigest: digestBytes(document.Content),
			OutputDigest: digestBytes(document.Content), FieldCount: 0,
		})
	}
	for _, attachment := range request.Attachments {
		run.Attachments = append(run.Attachments, domain.AttachmentScan{
			ID: attachment.ID, Path: attachment.Path, DeclaredType: attachment.DeclaredType,
			DetectedType: "text/plain", SizeBytes: int64(len(attachment.Content)),
			ContentDigest: digestBytes(attachment.Content),
			Status:        contract.ManifestEntryStatusIncluded,
			Scan: domain.ScanOutcome{
				Status: domain.ScanStatusClean, Engine: "test", SignatureVersion: "test-v1",
				ScannedAt: now,
			},
		})
	}
	return app.EvidenceRedactionResult{Run: run, DerivedDocuments: request.Documents}, nil
}

// exportHarness wires the real store and audit chain with fake snapshot/redaction ports.
type exportHarness struct {
	store     *sqlitestore.Store
	clock     *exportTestClock
	service   *Service
	denials   *exportTestDenials
	snapshots *exportTestSnapshots
	redaction *exportTestRedaction
	actor     app.Actor
	other     app.Actor
	dir       string
}

// newExportHarness builds the service with small limits so quota tests are cheap.
func newExportHarness(t *testing.T, configure func(*Config)) *exportHarness {
	t.Helper()
	return newExportHarnessWithLimits(t, Limits{
		MaxPackageBytes: 1 << 20, MaxDocumentBytes: 1 << 20, MaxDocuments: 20,
		MaxAttachments: 20, UserConcurrent: 2, InstanceConcurrent: 4,
		UserQueue: 10, InstanceQueue: 20, DailyPerUser: 20,
		UserStorageBytes: 3 << 20, InstanceStorageBytes: 10 << 20, MinFreeBytes: 1,
	}, configure)
}

func newExportHarnessWithLimits(t *testing.T, limits Limits,
	configure func(*Config)) *exportHarness {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(dir, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	clock := &exportTestClock{now: exportTestNow}
	audit, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: clock})
	if err != nil {
		t.Fatalf("build audit: %v", err)
	}
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: exportTestUserID, Username: "export-owner", DisplayName: "Export Owner",
		Status: persistence.UserStatusActive, CreatedAt: exportTestNow, UpdatedAt: exportTestNow,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	for _, nodeID := range []domain.NodeID{exportTestNodeID, exportTestOtherNode} {
		node, err := domain.NewNode(nodeID, "node-"+nodeID[:8], exportTestNow)
		if err != nil {
			t.Fatalf("build node: %v", err)
		}
		if err := node.ApplyTrigger("enrollment_completed", exportTestNow); err != nil {
			t.Fatalf("activate node: %v", err)
		}
		if err := store.Nodes().CreateNode(ctx, *node); err != nil {
			t.Fatalf("create node: %v", err)
		}
	}
	scope := []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: exportTestNodeID}}
	snapshot := domain.EvidenceSnapshot{
		ID: exportTestSnapshotID, TaskID: exportTestTaskID, Scope: scope,
		CutoffAt: exportTestNow.Add(-time.Hour), CollectedAt: exportTestNow.Add(-time.Hour),
		CreatedBy:  domain.Principal{Kind: contract.PrincipalKindUser, ID: exportTestUserID},
		AuditChain: domain.AuditChainPosition{FirstSequence: 1, LastSequence: 2, EventCount: 2},
	}
	denials := &exportTestDenials{}
	snapshots := &exportTestSnapshots{snapshot: snapshot}
	redaction := &exportTestRedaction{}
	config := Config{
		Store: store, AuditTx: audit, Denials: denials, Snapshots: snapshots,
		Redaction: redaction, Packager: NewBundlePackager(limits.MaxPackageBytes),
		StorageDir: filepath.Join(dir, "exports"), Clock: clock, Limits: limits,
		Retention: time.Hour, DownloadGrace: 5 * time.Minute,
		JobLease: 10 * time.Minute, OrphanGrace: time.Hour,
		CleanupLease: time.Minute, CleanupBaseDelay: time.Minute, CleanupMaxDelay: time.Hour,
		CleanupMaxAttempts: 3, CleanupBatch: 10,
	}
	if configure != nil {
		configure(&config)
	}
	service, err := New(config)
	if err != nil {
		t.Fatalf("build export service: %v", err)
	}
	actor := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: exportTestUserID,
			DisplayName: "export-owner"},
		Role: domain.RoleOperator,
		Permissions: []domain.Permission{
			domain.PermissionEvidenceRead, domain.PermissionEvidenceExport,
		},
		Scopes: scope, Transport: domain.TransportREST,
	}
	other := actor
	other.Principal = domain.Principal{Kind: contract.PrincipalKindUser, ID: exportTestOtherUser}
	other.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: exportTestOtherNode}}
	return &exportHarness{
		store: store, clock: clock, service: service, denials: denials,
		snapshots: snapshots, redaction: redaction, actor: actor, other: other, dir: dir,
	}
}

// request returns a valid default request.
func (h *exportHarness) request(t *testing.T, key string) app.ExportRequest {
	t.Helper()
	if key == "" {
		key = t.Name()
	}
	return app.ExportRequest{
		SnapshotID:     exportTestSnapshotID,
		Format:         contract.ExportFormatStrictRedactedZip,
		Profile:        contract.RedactionProfileStandard,
		IdempotencyKey: key,
		Documents: []domain.EvidenceDocument{{
			Name:     "logs/" + exportTestNodeID + "/app.log",
			Content:  []byte("hello evidence"),
			Metadata: domain.AttachmentMetadata{Name: "app.log"},
		}},
	}
}

// enqueue creates one job and fails the test on error.
func (h *exportHarness) enqueue(t *testing.T, key string) app.ExportJobResult {
	t.Helper()
	result, err := h.service.Enqueue(context.Background(), h.actor, h.request(t, key))
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	return result
}

// process runs one worker tick.
func (h *exportHarness) process(t *testing.T) {
	t.Helper()
	h.service.processOne(context.Background())
}

// get reloads one export through the authorized read.
func (h *exportHarness) get(t *testing.T, id domain.ExportID) domain.Export {
	t.Helper()
	export, err := h.service.GetExport(context.Background(), h.actor, id)
	if err != nil {
		t.Fatalf("get export: %v", err)
	}
	return export
}

// artifactPath is the private artifact path for one export.
func (h *exportHarness) artifactPath(id domain.ExportID) string {
	return filepath.Join(h.service.storage.artifacts, id+".zip")
}

// TestExportJobStateMachineAndCancellation walks admission, queued cancellation and sealing.
func TestExportJobStateMachineAndCancellation(t *testing.T) {
	h := newExportHarness(t, nil)
	first := h.enqueue(t, "first")
	if first.Export.Status() != contract.ExportStatusQueued || first.Export.Phase() != domain.ExportPhaseQueued {
		t.Fatalf("admitted export = %q/%q, want queued", first.Export.Status(), first.Export.Phase())
	}
	cancelled, err := h.service.CancelExport(context.Background(), h.actor, first.Export.ID, "operator request")
	if err != nil {
		t.Fatalf("cancel queued export: %v", err)
	}
	if cancelled.Status() != contract.ExportStatusCancelled ||
		cancelled.Phase() != domain.ExportPhaseCancelled {
		t.Fatalf("cancelled export = %q/%q", cancelled.Status(), cancelled.Phase())
	}
	h.process(t)
	if got := h.get(t, first.Export.ID); got.Status() != contract.ExportStatusCancelled {
		t.Fatalf("a cancelled queued job ran: %q", got.Status())
	}
	second := h.enqueue(t, "second")
	h.process(t)
	ready := h.get(t, second.Export.ID)
	if ready.Status() != contract.ExportStatusReady || ready.Phase() != domain.ExportPhaseSucceeded {
		t.Fatalf("sealed export = %q/%q, want ready/succeeded", ready.Status(), ready.Phase())
	}
	if ready.Integrity == nil || len(ready.Integrity.SHA256) != 64 {
		t.Fatalf("sealed export has no digest: %+v", ready.Integrity)
	}
	if _, err := os.Stat(h.artifactPath(ready.ID)); err != nil {
		t.Fatalf("sealed artifact is missing: %v", err)
	}
	manifest, err := h.service.ReadManifest(context.Background(), h.actor, ready.ID)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	if manifest.ExportID != ready.ID || manifest.Integrity.SHA256 != ready.Integrity.SHA256 {
		t.Fatalf("manifest does not describe the sealed package: %+v", manifest.Integrity)
	}
}

// TestExportDuplicateIdempotencyKeyReturnsOriginal proves the retry never creates a second job.
func TestExportDuplicateIdempotencyKeyReturnsOriginal(t *testing.T) {
	h := newExportHarness(t, nil)
	first := h.enqueue(t, "stable-key")
	second, err := h.service.Enqueue(context.Background(), h.actor, h.request(t, "stable-key"))
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !second.Replayed || second.Export.ID != first.Export.ID {
		t.Fatalf("replay = %+v, want the original %s", second, first.Export.ID)
	}
	page, err := h.service.ListExports(context.Background(), h.actor, app.ExportFilter{}, app.PageRequest{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("duplicate enqueue created %d exports, want 1", len(page.Items))
	}
}

// TestExportIdempotencyKeyConflictWithDifferentRequest proves a reused key is not a silent second job.
func TestExportIdempotencyKeyConflictWithDifferentRequest(t *testing.T) {
	h := newExportHarness(t, nil)
	h.enqueue(t, "reused-key")
	request := h.request(t, "reused-key")
	request.Documents[0].Content = []byte("different content")
	_, err := h.service.Enqueue(context.Background(), h.actor, request)
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeIdempotencyConflict {
		t.Fatalf("reused key with different content = %v, want idempotency_conflict", err)
	}
}

// TestExportQuotaLimits proves the daily, queue and package/storage limits.
func TestExportQuotaLimits(t *testing.T) {
	t.Run("daily", func(t *testing.T) {
		h := newExportHarness(t, func(config *Config) {
			config.Limits.DailyPerUser = 1
			config.Limits.UserQueue = 10
		})
		h.enqueue(t, "daily-1")
		_, err := h.service.Enqueue(context.Background(), h.actor, h.request(t, "daily-2"))
		var authErr *app.AuthError
		if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeRateLimited || authErr.Status != 429 {
			t.Fatalf("daily limit = %v, want 429 rate_limited", err)
		}
	})
	t.Run("queue", func(t *testing.T) {
		h := newExportHarness(t, func(config *Config) {
			config.Limits.UserQueue = 1
			config.Limits.InstanceQueue = 1
		})
		h.enqueue(t, "queue-1")
		_, err := h.service.Enqueue(context.Background(), h.actor, h.request(t, "queue-2"))
		var authErr *app.AuthError
		if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeRateLimited || authErr.Status != 429 {
			t.Fatalf("queue capacity = %v, want 429 rate_limited", err)
		}
	})
	t.Run("package", func(t *testing.T) {
		h := newExportHarness(t, func(config *Config) {
			config.Limits.MaxPackageBytes = 1024
			config.Limits.MaxDocumentBytes = 1024
			config.Limits.UserStorageBytes = 1 << 20
		})
		request := h.request(t, "package-too-large")
		request.Documents[0].Content = []byte(strings.Repeat("x", 2048))
		_, err := h.service.Enqueue(context.Background(), h.actor, request)
		var authErr *app.AuthError
		if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePayloadTooLarge || authErr.Status != 413 {
			t.Fatalf("package limit = %v, want 413 payload_too_large", err)
		}
	})
	t.Run("storage", func(t *testing.T) {
		h := newExportHarness(t, func(config *Config) {
			config.Limits.MaxPackageBytes = 64
			config.Limits.MaxDocumentBytes = 64
			config.Limits.UserStorageBytes = 64
			config.Limits.InstanceStorageBytes = 64
		})
		request := h.request(t, "storage-1")
		request.Documents[0].Content = []byte(strings.Repeat("s", 40))
		if _, err := h.service.Enqueue(context.Background(), h.actor, request); err != nil {
			t.Fatalf("first storage export: %v", err)
		}
		second := h.request(t, "storage-2")
		second.Documents[0].Content = []byte(strings.Repeat("t", 40))
		_, err := h.service.Enqueue(context.Background(), h.actor, second)
		var authErr *app.AuthError
		if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePayloadTooLarge || authErr.Status != 413 {
			t.Fatalf("storage quota = %v, want 413 payload_too_large", err)
		}
	})
}

// TestExportConcurrencyLimitIsEnforced proves the worker never runs more than the per-user cap.
func TestExportConcurrencyLimitIsEnforced(t *testing.T) {
	h := newExportHarness(t, func(config *Config) {
		config.Limits.UserConcurrent = 1
		config.Limits.InstanceConcurrent = 1
	})
	block := &exportTestRedaction{
		block: true, started: make(chan struct{}, 1), release: make(chan struct{}),
	}
	h.service.redaction = block
	first := h.enqueue(t, "concurrent-1")
	h.enqueue(t, "concurrent-2")
	done := make(chan struct{})
	go func() {
		h.service.processOne(context.Background())
		close(done)
	}()
	select {
	case <-block.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the first export never started")
	}
	h.service.processOne(context.Background())
	if block.calls != 1 {
		t.Fatalf("redaction calls while one job is running = %d, want 1", block.calls)
	}
	close(block.release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the first export did not finish")
	}
	ready := h.get(t, first.Export.ID)
	if ready.Status() != contract.ExportStatusReady {
		t.Fatalf("first export = %q, want ready", ready.Status())
	}
}

// TestExportTTLExpiresAndCleanupDeletesArtifact proves expiry, grace and metadata retention.
func TestExportTTLExpiresAndCleanupDeletesArtifact(t *testing.T) {
	h := newExportHarness(t, nil)
	job := h.enqueue(t, "ttl")
	h.process(t)
	ready := h.get(t, job.Export.ID)
	artifact := h.artifactPath(ready.ID)
	if _, err := os.Stat(artifact); err != nil {
		t.Fatalf("artifact missing: %v", err)
	}
	h.clock.Advance(time.Hour + time.Minute)
	if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("expiry sweep: %v", err)
	}
	expired := h.get(t, ready.ID)
	if expired.Status() != contract.ExportStatusExpired {
		t.Fatalf("export after TTL = %q, want expired", expired.Status())
	}
	if _, err := os.Stat(artifact); err != nil {
		t.Fatalf("artifact was deleted before the grace window: %v", err)
	}
	if _, err := h.service.ReadManifest(context.Background(), h.actor, ready.ID); err != nil {
		t.Fatalf("manifest did not survive expiry: %v", err)
	}
	h.clock.Advance(6 * time.Minute)
	if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("cleanup sweep: %v", err)
	}
	cleaned := h.get(t, ready.ID)
	if cleaned.ArtifactDeletedAt == nil {
		t.Fatalf("artifact was not marked deleted: %+v", cleaned)
	}
	if _, err := os.Stat(artifact); !os.IsNotExist(err) {
		t.Fatalf("artifact still exists after cleanup: %v", err)
	}
	if cleaned.Integrity == nil || cleaned.Integrity.SHA256 != ready.Integrity.SHA256 {
		t.Fatalf("package digest was not retained after cleanup")
	}
	if _, err := h.service.ReadManifest(context.Background(), h.actor, ready.ID); err != nil {
		t.Fatalf("manifest did not survive cleanup: %v", err)
	}
}

// TestExportCleanupDoesNotDeleteUnexpiredArtifact proves the sweep is not a blind directory clear.
func TestExportCleanupDoesNotDeleteUnexpiredArtifact(t *testing.T) {
	h := newExportHarness(t, nil)
	job := h.enqueue(t, "unexpired")
	h.process(t)
	ready := h.get(t, job.Export.ID)
	orphan := filepath.Join(h.service.storage.artifacts, "99999999-9999-4999-8999-999999999999.zip")
	if err := os.WriteFile(orphan, []byte("orphan"), 0o600); err != nil {
		t.Fatalf("write orphan: %v", err)
	}
	old := h.clock.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(orphan, old, old); err != nil {
		t.Fatalf("age orphan: %v", err)
	}
	if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if _, err := os.Stat(h.artifactPath(ready.ID)); err != nil {
		t.Fatalf("unexpired artifact was deleted: %v", err)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("old orphan was not removed: %v", err)
	}
}

// TestExportArtifactSHA256IsVerified proves corruption is detected before delivery.
func TestExportArtifactSHA256IsVerified(t *testing.T) {
	h := newExportHarness(t, nil)
	job := h.enqueue(t, "integrity")
	h.process(t)
	ready := h.get(t, job.Export.ID)
	if _, err := h.service.VerifyArtifact(context.Background(), h.actor, ready.ID); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := os.WriteFile(h.artifactPath(ready.ID), []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if _, err := h.service.VerifyArtifact(context.Background(), h.actor, ready.ID); err == nil {
		t.Fatal("tampered artifact passed verification")
	}
}

// TestExportDownloadRangeAndETag proves single-range delivery and If-Range fallback.
func TestExportDownloadRangeAndETag(t *testing.T) {
	h := newExportHarness(t, nil)
	job := h.enqueue(t, "download")
	h.process(t)
	ready := h.get(t, job.Export.ID)
	full, err := h.service.OpenDownload(context.Background(), h.actor, ready.ID, app.ExportDownloadRequest{})
	if err != nil {
		t.Fatalf("full download: %v", err)
	}
	fullBytes, _ := io.ReadAll(full.Reader)
	_ = full.Reader.Close()
	if int64(len(fullBytes)) != full.ContentLength || full.ETag == "" {
		t.Fatalf("full download = %d bytes, etag %q", len(fullBytes), full.ETag)
	}
	part, err := h.service.OpenDownload(context.Background(), h.actor, ready.ID,
		app.ExportDownloadRequest{Range: "bytes=2-5"})
	if err != nil {
		t.Fatalf("range download: %v", err)
	}
	partBytes, _ := io.ReadAll(part.Reader)
	_ = part.Reader.Close()
	if string(partBytes) != string(fullBytes[2:6]) || !part.Partial || part.ContentRange == "" {
		t.Fatalf("range = %q, want %q", partBytes, fullBytes[2:6])
	}
	stale, err := h.service.OpenDownload(context.Background(), h.actor, ready.ID,
		app.ExportDownloadRequest{Range: "bytes=2-5", IfRange: `"stale"`})
	if err != nil {
		t.Fatalf("stale If-Range: %v", err)
	}
	staleBytes, _ := io.ReadAll(stale.Reader)
	_ = stale.Reader.Close()
	if stale.Partial || len(staleBytes) != len(fullBytes) {
		t.Fatalf("stale If-Range did not fall back to the full representation")
	}
	_, err = h.service.OpenDownload(context.Background(), h.actor, ready.ID,
		app.ExportDownloadRequest{Range: "bytes=999999-"})
	var rangeErr *RangeError
	if !errors.As(err, &rangeErr) {
		t.Fatalf("unsatisfiable range = %v, want RangeError", err)
	}
}

// TestExportRefusesPathTraversalAndAbsolutePaths proves no caller string reaches the filesystem.
func TestExportRefusesPathTraversalAndAbsolutePaths(t *testing.T) {
	h := newExportHarness(t, nil)
	for _, name := range []string{"../etc/passwd", "/etc/passwd", `a\b`, "a:b", "a/../../b", ""} {
		request := h.request(t, "path-"+name)
		request.Documents[0].Name = name
		_, err := h.service.Enqueue(context.Background(), h.actor, request)
		var authErr *app.AuthError
		if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeValidationFailed {
			t.Fatalf("document path %q = %v, want validation_failed", name, err)
		}
	}
}

// TestExportAuthorizationDeniedIsAudited proves Viewer and out-of-scope refusals are recorded.
func TestExportAuthorizationDeniedIsAudited(t *testing.T) {
	h := newExportHarness(t, nil)
	viewer := h.actor
	viewer.Permissions = []domain.Permission{domain.PermissionEvidenceRead}
	if _, err := h.service.Enqueue(context.Background(), viewer, h.request(t, "viewer")); err == nil {
		t.Fatal("Viewer export was accepted")
	}
	before := h.denials.count()
	if _, err := h.service.Enqueue(context.Background(), h.other, h.request(t, "out-of-scope")); err == nil {
		t.Fatal("out-of-scope export was accepted")
	}
	if h.denials.count() <= before {
		t.Fatal("out-of-scope refusal was not recorded as authz.denied")
	}
}

// TestExportFailureCodesAreDistinct proves snapshot, scanner and storage failures stay separable.
func TestExportFailureCodesAreDistinct(t *testing.T) {
	t.Run("snapshot", func(t *testing.T) {
		h := newExportHarness(t, nil)
		h.snapshots.verifyErr = app.NewAuthError(app.AuthCodePreconditionFailed, "snapshot changed")
		job := h.enqueue(t, "snapshot-failure")
		h.process(t)
		failed := h.get(t, job.Export.ID)
		if failed.Status() != contract.ExportStatusFailed ||
			failed.FailureCode != string(domain.ExportFailureSnapshot) {
			t.Fatalf("snapshot failure = %q/%q", failed.Status(), failed.FailureCode)
		}
	})
	t.Run("scanner", func(t *testing.T) {
		h := newExportHarness(t, nil)
		h.redaction.err = app.NewAuthError(app.AuthCodeDependencyUnavailable, "scanner down")
		job := h.enqueue(t, "scanner-failure")
		h.process(t)
		failed := h.get(t, job.Export.ID)
		if failed.FailureCode != string(domain.ExportFailureScanner) {
			t.Fatalf("scanner failure code = %q", failed.FailureCode)
		}
	})
	t.Run("storage", func(t *testing.T) {
		h := newExportHarness(t, nil)
		job := h.enqueue(t, "storage-failure")
		if err := os.Mkdir(h.artifactPath(job.Export.ID), 0o700); err != nil {
			t.Fatalf("block artifact path: %v", err)
		}
		h.process(t)
		failed := h.get(t, job.Export.ID)
		if failed.Status() != contract.ExportStatusFailed {
			t.Fatalf("storage failure = %q", failed.Status())
		}
		if failed.FailureCode != string(domain.ExportFailureStorageWrite) &&
			failed.FailureCode != string(domain.ExportFailureStorageFull) {
			t.Fatalf("storage failure code = %q", failed.FailureCode)
		}
	})
}

// TestExportStoragePermissionsArePrivate proves the 0700/0600 rule.
func TestExportStoragePermissionsArePrivate(t *testing.T) {
	h := newExportHarness(t, nil)
	job := h.enqueue(t, "permissions")
	h.process(t)
	ready := h.get(t, job.Export.ID)
	rootInfo, err := os.Stat(h.service.storage.root)
	if err != nil {
		t.Fatalf("stat root: %v", err)
	}
	if rootInfo.Mode().Perm() != 0o700 {
		t.Fatalf("storage root mode = %o, want 700", rootInfo.Mode().Perm())
	}
	artifactInfo, err := os.Stat(h.artifactPath(ready.ID))
	if err != nil {
		t.Fatalf("stat artifact: %v", err)
	}
	if artifactInfo.Mode().Perm() != 0o600 {
		t.Fatalf("artifact mode = %o, want 600", artifactInfo.Mode().Perm())
	}
}

// TestExportDeleteRevokesAccessAndRetainsMetadata proves logical deletion is immediate.
func TestExportDeleteRevokesAccessAndRetainsMetadata(t *testing.T) {
	h := newExportHarness(t, nil)
	job := h.enqueue(t, "delete")
	h.process(t)
	ready := h.get(t, job.Export.ID)
	deleted, err := h.service.DeleteExport(context.Background(), h.actor, ready.ID, "operator request")
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if deleted.DeletedAt == nil {
		t.Fatal("delete did not mark the export")
	}
	if _, err := h.service.OpenDownload(context.Background(), h.actor, ready.ID,
		app.ExportDownloadRequest{}); err == nil {
		t.Fatal("deleted export was still downloadable")
	}
	if _, err := h.service.ReadManifest(context.Background(), h.actor, ready.ID); err != nil {
		t.Fatalf("manifest was not retained after deletion: %v", err)
	}
	if _, err := os.Stat(h.artifactPath(ready.ID)); err != nil {
		t.Fatalf("artifact was physically removed synchronously: %v", err)
	}
	if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("cleanup sweep: %v", err)
	}
	if _, err := os.Stat(h.artifactPath(ready.ID)); !os.IsNotExist(err) {
		t.Fatalf("deleted artifact was not cleaned: %v", err)
	}
}

// TestExportCancelRunningAtCheckpoint proves a running job stops at a safe point and deletes staging.
func TestExportCancelRunningAtCheckpoint(t *testing.T) {
	h := newExportHarness(t, nil)
	block := &exportTestRedaction{
		block: true, started: make(chan struct{}, 1), release: make(chan struct{}),
	}
	h.service.redaction = block
	job := h.enqueue(t, "cancel-running")
	done := make(chan struct{})
	go func() {
		h.service.processOne(context.Background())
		close(done)
	}()
	select {
	case <-block.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the export never reached the redaction stage")
	}
	if _, err := h.service.CancelExport(context.Background(), h.actor, job.Export.ID, "stop"); err != nil {
		t.Fatalf("request cancel: %v", err)
	}
	close(block.release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the export did not stop at the checkpoint")
	}
	cancelled := h.get(t, job.Export.ID)
	if cancelled.Status() != contract.ExportStatusCancelled {
		t.Fatalf("cancelled export = %q", cancelled.Status())
	}
	if _, err := os.Stat(h.artifactPath(job.Export.ID)); !os.IsNotExist(err) {
		t.Fatalf("a cancelled job left an artifact: %v", err)
	}
}

// TestExportExecutionQuotaIsRechecked proves a lowered limit fails an already-queued job.
func TestExportExecutionQuotaIsRechecked(t *testing.T) {
	h := newExportHarness(t, nil)
	job := h.enqueue(t, "execution-quota")
	h.service.limits.UserStorageBytes = 1
	h.process(t)
	failed := h.get(t, job.Export.ID)
	if failed.Status() != contract.ExportStatusFailed ||
		failed.FailureCode != string(domain.ExportFailureQuota) {
		t.Fatalf("execution quota = %q/%q", failed.Status(), failed.FailureCode)
	}
}

// TestExportRestartRecoversQueuedJob proves the queue is the database.
func TestExportRestartRecoversQueuedJob(t *testing.T) {
	h := newExportHarness(t, nil)
	job := h.enqueue(t, "restart")
	ctx := context.Background()
	audit, err := controlplaneaudit.New(controlplaneaudit.Config{Store: h.store, Clock: h.clock})
	if err != nil {
		t.Fatalf("audit after restart: %v", err)
	}
	restarted, err := New(Config{
		Store: h.store, AuditTx: audit, Denials: h.denials, Snapshots: h.snapshots,
		Redaction: h.redaction, Packager: NewBundlePackager(1 << 20),
		StorageDir: filepath.Join(h.dir, "exports"), Clock: h.clock,
		Limits: Limits{MaxPackageBytes: 1 << 20, MaxDocumentBytes: 1 << 20,
			MaxDocuments: 20, MaxAttachments: 20, UserConcurrent: 2, InstanceConcurrent: 4,
			UserQueue: 10, InstanceQueue: 20, DailyPerUser: 20,
			UserStorageBytes: 3 << 20, InstanceStorageBytes: 10 << 20, MinFreeBytes: 1},
		Retention: time.Hour, DownloadGrace: 5 * time.Minute, JobLease: 10 * time.Minute,
		OrphanGrace: time.Hour, CleanupLease: time.Minute, CleanupBaseDelay: time.Minute,
		CleanupMaxDelay: time.Hour, CleanupMaxAttempts: 3, CleanupBatch: 10,
	})
	if err != nil {
		t.Fatalf("rebuild service: %v", err)
	}
	restarted.processOne(ctx)
	ready := h.get(t, job.Export.ID)
	if ready.Status() != contract.ExportStatusReady {
		t.Fatalf("queued job after restart = %q, want ready", ready.Status())
	}
}

// TestExportInterruptedLeaseFailsAndSchedulesCleanup proves a crash mid-run never resumes.
func TestExportInterruptedLeaseFailsAndSchedulesCleanup(t *testing.T) {
	h := newExportHarness(t, nil)
	job := h.enqueue(t, "interrupted")
	now := h.clock.Now()
	claimed, found, err := h.store.Exports().ClaimNextExport(context.Background(), persistence.ExportClaim{
		WorkerID: "crashed-worker", Now: now, LeaseExpiresAt: now.Add(time.Second),
		MaxInstanceActive: 4, MaxUserActive: 2,
	})
	if err != nil || !found {
		t.Fatalf("claim: found=%v err=%v", found, err)
	}
	if err := claimed.Begin("crashed-worker", time.Second, now); err != nil {
		t.Fatalf("begin: %v", err)
	}
	lease := claimed.LeaseOwner
	if err := h.store.Exports().UpdateExport(context.Background(), claimed,
		contract.ExportStatusQueued, claimed.Attempt, lease, now); err != nil {
		t.Fatalf("persist running claim: %v", err)
	}
	h.clock.Advance(2 * time.Second)
	if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	failed := h.get(t, job.Export.ID)
	if failed.Status() != contract.ExportStatusFailed ||
		failed.FailureCode != string(domain.ExportFailureInterrupted) {
		t.Fatalf("interrupted export = %q/%q", failed.Status(), failed.FailureCode)
	}
	cleanup, err := h.store.Exports().ListExportCleanup(context.Background(),
		persistence.ExportCleanupFilter{ExportID: &failed.ID}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list cleanup: %v", err)
	}
	if len(cleanup.Items) == 0 {
		t.Fatal("interrupted export scheduled no cleanup")
	}
}

// TestExportLegalHoldSeamSkipsExpiry proves the #49 guard is consulted before cleanup.
func TestExportLegalHoldSeamSkipsExpiry(t *testing.T) {
	h := newExportHarness(t, func(config *Config) {
		config.LegalHold = exportTestHold{held: true}
	})
	job := h.enqueue(t, "held")
	h.process(t)
	h.clock.Advance(2 * time.Hour)
	if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	held := h.get(t, job.Export.ID)
	if held.Status() != contract.ExportStatusReady {
		t.Fatalf("held export was expired: %q", held.Status())
	}
}

// exportTestHold is a fixed Legal Hold guard.
type exportTestHold struct{ held bool }

func (h exportTestHold) Held(context.Context, domain.Export) (bool, error) { return h.held, nil }

// TestExportExpiryBlocksNewDownloads proves expiry revokes new delivery before cleanup.
func TestExportExpiryBlocksNewDownloads(t *testing.T) {
	h := newExportHarness(t, nil)
	job := h.enqueue(t, "expiry-download")
	h.process(t)
	ready := h.get(t, job.Export.ID)
	h.clock.Advance(time.Hour + time.Minute)
	if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("expiry sweep: %v", err)
	}
	_, err := h.service.OpenDownload(context.Background(), h.actor, ready.ID, app.ExportDownloadRequest{})
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Status != 409 {
		t.Fatalf("expired download = %v, want precondition_failed", err)
	}
}

// TestExportCleanupRetriesAndDoesNotBlockOtherArtifacts proves bounded retry and progress.
func TestExportCleanupRetriesAndDoesNotBlockOtherArtifacts(t *testing.T) {
	h := newExportHarness(t, nil)
	first := h.enqueue(t, "cleanup-fail")
	h.process(t)
	second := h.enqueue(t, "cleanup-ok")
	h.process(t)
	firstReady := h.get(t, first.Export.ID)
	secondReady := h.get(t, second.Export.ID)
	// Replace the first artifact with a non-empty directory so removal fails, while leaving the
	// second artifact intact.
	firstPath := h.artifactPath(firstReady.ID)
	if err := os.Remove(firstPath); err != nil {
		t.Fatalf("remove first artifact: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(firstPath, "blocker"), 0o700); err != nil {
		t.Fatalf("block first artifact: %v", err)
	}
	if _, err := h.service.DeleteExport(context.Background(), h.actor, firstReady.ID, "test"); err != nil {
		t.Fatalf("delete first: %v", err)
	}
	if _, err := h.service.DeleteExport(context.Background(), h.actor, secondReady.ID, "test"); err != nil {
		t.Fatalf("delete second: %v", err)
	}
	report, err := h.service.SweepExports(context.Background(), h.clock.Now())
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if report.ArtifactsDeleted < 1 || report.CleanupRetried < 1 {
		t.Fatalf("cleanup report = %+v", report)
	}
	if _, err := os.Stat(h.artifactPath(secondReady.ID)); !os.IsNotExist(err) {
		t.Fatalf("healthy artifact was blocked by the failing cleanup: %v", err)
	}
	cleanup, err := h.store.Exports().ListExportCleanup(context.Background(),
		persistence.ExportCleanupFilter{ExportID: &firstReady.ID}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list cleanup: %v", err)
	}
	foundPending := false
	for _, job := range cleanup.Items {
		if job.Kind == persistence.ExportCleanupArtifact && job.State == persistence.ExportCleanupPending {
			foundPending = true
			if job.Attempts != 1 {
				t.Fatalf("cleanup attempts = %d, want 1", job.Attempts)
			}
		}
	}
	if !foundPending {
		t.Fatalf("failed cleanup was not retried: %+v", cleanup.Items)
	}
}

// TestExportFairQueueRoundRobinsUsers proves a busy creator cannot starve another.
func TestExportFairQueueRoundRobinsUsers(t *testing.T) {
	h := newExportHarness(t, nil)
	h.other.Scopes = h.actor.Scopes
	a1 := h.enqueue(t, "fair-a1")
	h.enqueue(t, "fair-a2")
	h.enqueue(t, "fair-a3")
	h.enqueue(t, "fair-b1") // same creator in this harness; the second creator is exercised below
	_ = a1
	h.other.Principal = domain.Principal{Kind: contract.PrincipalKindUser, ID: exportTestOtherUser}
	if _, err := h.service.Enqueue(context.Background(), h.other, h.request(t, "fair-b2")); err != nil {
		t.Fatalf("enqueue second creator: %v", err)
	}
	now := h.clock.Now()
	first, found, err := h.store.Exports().ClaimNextExport(context.Background(), persistence.ExportClaim{
		WorkerID: "fair-worker", Now: now, LeaseExpiresAt: now.Add(time.Minute),
		MaxInstanceActive: 20, MaxUserActive: 5,
	})
	if err != nil || !found {
		t.Fatalf("claim first: found=%v err=%v", found, err)
	}
	if err := first.Begin("fair-worker", time.Minute, now); err != nil {
		t.Fatalf("begin first: %v", err)
	}
	if err := h.store.Exports().UpdateExport(context.Background(), first,
		contract.ExportStatusQueued, first.Attempt, first.LeaseOwner, now); err != nil {
		t.Fatalf("persist start: %v", err)
	}
	next, found, err := h.store.Exports().ClaimNextExport(context.Background(), persistence.ExportClaim{
		WorkerID: "fair-worker", Now: now, LeaseExpiresAt: now.Add(time.Minute),
		MaxInstanceActive: 20, MaxUserActive: 5,
	})
	if err != nil || !found {
		t.Fatalf("claim next: found=%v err=%v", found, err)
	}
	if next.CreatedBy.ID == first.CreatedBy.ID {
		t.Fatalf("fair queue picked the same creator twice: %s and %s", first.CreatedBy.ID, next.CreatedBy.ID)
	}
}

// exportTestNotifier records sustained cleanup failures.
type exportTestNotifier struct {
	mu    sync.Mutex
	calls []domain.ExportID
}

func (n *exportTestNotifier) NotifyCleanupFailure(_ context.Context, id domain.ExportID,
	_ int, _ string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls = append(n.calls, id)
	return nil
}

func (n *exportTestNotifier) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.calls)
}

// TestExportCleanupFailureBecomesTerminalAndNotifies proves retries are bounded and observable.
func TestExportCleanupFailureBecomesTerminalAndNotifies(t *testing.T) {
	notifier := &exportTestNotifier{}
	h := newExportHarness(t, func(config *Config) {
		config.CleanupMaxAttempts = 1
		config.Notifier = notifier
	})
	job := h.enqueue(t, "cleanup-terminal")
	h.process(t)
	ready := h.get(t, job.Export.ID)
	path := h.artifactPath(ready.ID)
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove artifact: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(path, "blocker"), 0o700); err != nil {
		t.Fatalf("block artifact: %v", err)
	}
	if _, err := h.service.DeleteExport(context.Background(), h.actor, ready.ID, "test"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	report, err := h.service.SweepExports(context.Background(), h.clock.Now())
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if report.CleanupFailed != 1 {
		t.Fatalf("cleanup report = %+v", report)
	}
	if notifier.count() != 1 {
		t.Fatalf("notifier calls = %d, want 1", notifier.count())
	}
	cleanup, err := h.store.Exports().ListExportCleanup(context.Background(),
		persistence.ExportCleanupFilter{ExportID: &ready.ID}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list cleanup: %v", err)
	}
	found := false
	for _, entry := range cleanup.Items {
		if entry.Kind == persistence.ExportCleanupArtifact {
			found = true
			if entry.State != persistence.ExportCleanupFailed || entry.Attempts != 1 {
				t.Fatalf("terminal cleanup = %+v", entry)
			}
		}
	}
	if !found {
		t.Fatalf("artifact cleanup record missing: %+v", cleanup.Items)
	}
}

// TestExportOrphanScanRemovesInterruptedTemporaryFile proves a crash before rename is cleanable.
func TestExportOrphanScanRemovesInterruptedTemporaryFile(t *testing.T) {
	h := newExportHarness(t, nil)
	job := h.enqueue(t, "interrupted-temp")
	h.process(t)
	ready := h.get(t, job.Export.ID)
	tempPath := filepath.Join(h.service.storage.artifacts, ".export-interrupted.tmp")
	if err := os.WriteFile(tempPath, []byte("partial package"), 0o600); err != nil {
		t.Fatalf("write interrupted temp: %v", err)
	}
	old := h.clock.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(tempPath, old, old); err != nil {
		t.Fatalf("age interrupted temp: %v", err)
	}
	report, err := h.service.SweepExports(context.Background(), h.clock.Now())
	if err != nil {
		t.Fatalf("sweep refused its own temporary file: %v", err)
	}
	if report.OrphansDeleted < 1 {
		t.Fatalf("orphan report = %+v", report)
	}
	if _, err := os.Stat(tempPath); !os.IsNotExist(err) {
		t.Fatalf("interrupted temporary file was not removed: %v", err)
	}
	if _, err := os.Stat(h.artifactPath(ready.ID)); err != nil {
		t.Fatalf("live artifact was removed with the temp file: %v", err)
	}
}

// TestExportAgentDeleteIsDeniedAndAudited proves the Agent refusal is recorded, not just returned.
func TestExportAgentDeleteIsDeniedAndAudited(t *testing.T) {
	h := newExportHarness(t, nil)
	job := h.enqueue(t, "agent-delete")
	agent := h.actor
	agent.Principal = domain.Principal{Kind: contract.PrincipalKindAgent,
		ID: "77777777-7777-4777-8777-777777777777"}
	agent.OwningUserID = &[]domain.UserID{exportTestUserID}[0]
	agent.GrantsResolved = true
	before := h.denials.count()
	_, err := h.service.DeleteExport(context.Background(), agent, job.Export.ID, "agent")
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePermissionDenied {
		t.Fatalf("Agent delete = %v, want permission_denied", err)
	}
	if h.denials.count() <= before {
		t.Fatal("Agent delete refusal was not audited")
	}
	found := false
	for _, reason := range h.denials.recordedReasons() {
		if reason == "agent_delete_denied" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Agent delete denial reasons = %v", h.denials.recordedReasons())
	}
}

// TestExportAgentDeleteWritesAuthzDenied proves the refusal reaches the real audit chain.
func TestExportAgentDeleteWritesAuthzDenied(t *testing.T) {
	h := newExportHarness(t, nil)
	h.service.denials = &exportAuditDenials{store: h.store, clock: h.clock}
	job := h.enqueue(t, "agent-delete-audit")
	agent := h.actor
	agent.Principal = domain.Principal{Kind: contract.PrincipalKindAgent,
		ID: "99999999-9999-4999-8999-999999999999"}
	agent.OwningUserID = &[]domain.UserID{exportTestUserID}[0]
	agent.GrantsResolved = true
	if _, err := h.service.DeleteExport(context.Background(), agent, job.Export.ID, "agent"); err == nil {
		t.Fatal("Agent delete was accepted")
	}
	action := domain.AuditActionAuthorizationDenied
	events, err := h.store.Audit().ListAuditEvents(context.Background(),
		persistence.AuditEventFilter{Action: &action}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list denial audit: %v", err)
	}
	found := false
	for _, event := range events.Items {
		if event.Detail["reason"] == "agent_delete_denied" {
			found = true
		}
	}
	if !found {
		t.Fatalf("authz.denied with agent_delete_denied not found: %+v", events.Items)
	}
}

// TestExportOwningUserCanManageAgentExport proves the owning user is not foreign to its Agent's job.
func TestExportOwningUserCanManageAgentExport(t *testing.T) {
	h := newExportHarness(t, nil)
	agent := h.actor
	agent.Principal = domain.Principal{Kind: contract.PrincipalKindAgent,
		ID: "88888888-8888-4888-8888-888888888888"}
	agent.OwningUserID = &[]domain.UserID{exportTestUserID}[0]
	agent.GrantsResolved = true
	job, err := h.service.Enqueue(context.Background(), agent, h.request(t, "agent-owned"))
	if err != nil {
		t.Fatalf("Agent enqueue: %v", err)
	}
	h.process(t)
	ready := h.get(t, job.Export.ID)
	deleted, err := h.service.DeleteExport(context.Background(), h.actor, ready.ID, "owner delete")
	if err != nil {
		t.Fatalf("owning user delete: %v", err)
	}
	if deleted.DeletedAt == nil {
		t.Fatal("owning user delete did not mark the Agent-created export")
	}
}

// TestExportExecutionFreeSpaceIsRechecked proves the filesystem headroom is checked again before generation.
func TestExportExecutionFreeSpaceIsRechecked(t *testing.T) {
	h := newExportHarness(t, nil)
	job := h.enqueue(t, "execution-free-space")
	h.service.limits.MinFreeBytes = 1 << 62
	h.process(t)
	failed := h.get(t, job.Export.ID)
	if failed.Status() != contract.ExportStatusFailed ||
		failed.FailureCode != string(domain.ExportFailureStorageFull) {
		t.Fatalf("execution free-space = %q/%q", failed.Status(), failed.FailureCode)
	}
}

// TestExportStagingKeyIsClearedAfterCleanup proves the staging reference is removed, not restored.
func TestExportStagingKeyIsClearedAfterCleanup(t *testing.T) {
	h := newExportHarness(t, nil)
	job := h.enqueue(t, "staging-key-clear")
	h.process(t)
	ready := h.get(t, job.Export.ID)
	if ready.StagingKey == "" {
		t.Fatal("sealed export has no staging key before cleanup")
	}
	if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("staging cleanup sweep: %v", err)
	}
	cleaned := h.get(t, job.Export.ID)
	if cleaned.StagingKey != "" {
		t.Fatalf("staging key was restored after cleanup: %q", cleaned.StagingKey)
	}
	if _, err := os.Stat(filepath.Join(h.service.storage.staging, ready.ID)); !os.IsNotExist(err) {
		t.Fatalf("staging directory still exists: %v", err)
	}
}

// TestExportCleanupFlagsChangeBackoffAndAttempts proves the cleanup tunables are not inert.
func TestExportCleanupFlagsChangeBackoffAndAttempts(t *testing.T) {
	cleanupArtifact := func(t *testing.T, h *exportHarness, id domain.ExportID) persistence.ExportCleanupJob {
		t.Helper()
		page, err := h.store.Exports().ListExportCleanup(context.Background(),
			persistence.ExportCleanupFilter{ExportID: &id}, persistence.Page{Limit: 10})
		if err != nil {
			t.Fatalf("list cleanup: %v", err)
		}
		for _, entry := range page.Items {
			if entry.Kind == persistence.ExportCleanupArtifact {
				return entry
			}
		}
		t.Fatalf("artifact cleanup record missing for %s: %+v", id, page.Items)
		return persistence.ExportCleanupJob{}
	}
	blockArtifact := func(t *testing.T, h *exportHarness, id domain.ExportID) {
		t.Helper()
		ready := h.get(t, id)
		path := h.artifactPath(ready.ID)
		if err := os.Remove(path); err != nil {
			t.Fatalf("remove artifact: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(path, "blocker"), 0o700); err != nil {
			t.Fatalf("block artifact: %v", err)
		}
		if _, err := h.service.DeleteExport(context.Background(), h.actor, id, "test"); err != nil {
			t.Fatalf("delete: %v", err)
		}
	}

	t.Run("attempts=1 is terminal after one failure", func(t *testing.T) {
		h := newExportHarness(t, func(config *Config) {
			config.CleanupBaseDelay = time.Second
			config.CleanupMaxDelay = 2 * time.Second
			config.CleanupMaxAttempts = 1
		})
		job := h.enqueue(t, "flag-attempts-one")
		h.process(t)
		blockArtifact(t, h, job.Export.ID)
		if _, err := h.service.SweepExports(context.Background(), h.clock.Now()); err != nil {
			t.Fatalf("sweep: %v", err)
		}
		entry := cleanupArtifact(t, h, job.Export.ID)
		if entry.State != persistence.ExportCleanupFailed || entry.Attempts != 1 {
			t.Fatalf("cleanup after first failure = %+v", entry)
		}
	})

	t.Run("configured base, max and attempts drive retries", func(t *testing.T) {
		h := newExportHarness(t, func(config *Config) {
			config.CleanupBaseDelay = time.Second
			config.CleanupMaxDelay = 2 * time.Second
			config.CleanupMaxAttempts = 3
		})
		job := h.enqueue(t, "flag-backoff")
		h.process(t)
		blockArtifact(t, h, job.Export.ID)
		start := h.clock.Now()
		if _, err := h.service.SweepExports(context.Background(), start); err != nil {
			t.Fatalf("first sweep: %v", err)
		}
		entry := cleanupArtifact(t, h, job.Export.ID)
		if entry.State != persistence.ExportCleanupPending || entry.Attempts != 1 ||
			!entry.NextAttemptAt.Equal(start.Add(time.Second)) {
			t.Fatalf("first retry = %+v, want pending at %s", entry, start.Add(time.Second))
		}
		second := start.Add(time.Second)
		if _, err := h.service.SweepExports(context.Background(), second); err != nil {
			t.Fatalf("second sweep: %v", err)
		}
		entry = cleanupArtifact(t, h, job.Export.ID)
		if entry.State != persistence.ExportCleanupPending || entry.Attempts != 2 ||
			!entry.NextAttemptAt.Equal(second.Add(2*time.Second)) {
			t.Fatalf("second retry = %+v, want pending at %s", entry, second.Add(2*time.Second))
		}
		third := second.Add(2 * time.Second)
		if _, err := h.service.SweepExports(context.Background(), third); err != nil {
			t.Fatalf("third sweep: %v", err)
		}
		entry = cleanupArtifact(t, h, job.Export.ID)
		if entry.State != persistence.ExportCleanupFailed || entry.Attempts != 3 {
			t.Fatalf("terminal cleanup = %+v", entry)
		}
	})
}
