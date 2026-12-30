package mcpexport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// fixedClock is one deterministic instant source.
type fixedClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fixedClock) Now() domain.Timestamp {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the deterministic clock without sleeping.
func (c *fixedClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// testHarness bundles the service and its fakes.
type testHarness struct {
	service     *Service
	clock       *fixedClock
	tasks       *fakeTasks
	agents      *fakeAgents
	users       *fakeUsers
	nodes       *fakeNodes
	groups      *fakeGroups
	grants      *fakeGrantRepo
	audit       *fakeAuditService
	denials     *fakeDenials
	jobs        *fakeJobs
	snapshots   *fakeSnapshots
	logs        *fakeLogs
	attachments *fakeAttachments
	notifier    *fakePreauthExpiryNotifier
	now         time.Time
	idMu        sync.Mutex
	nextID      int
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	audit := &fakeAuditService{}
	h := &testHarness{
		clock:       &fixedClock{now: now},
		tasks:       newFakeTasks(t, now, "task-1", "n1"),
		agents:      newFakeAgents(t, "agent-1", "user-owner", "n1"),
		users:       newFakeUsers("user-owner"),
		nodes:       newFakeNodes("n1", "n2"),
		groups:      &fakeGroups{},
		grants:      &fakeGrantRepo{items: map[string]domain.ExportPreauthorization{}},
		audit:       audit,
		denials:     &fakeDenials{audit: audit},
		jobs:        &fakeJobs{export: exportFixture(t, now, contract.ExportStatusQueued)},
		snapshots:   &fakeSnapshots{snapshot: snapshotFixture(t, now)},
		logs:        &fakeLogs{},
		attachments: &fakeAttachments{},
		notifier:    &fakePreauthExpiryNotifier{},
		now:         now,
	}
	h.jobs.open = downloadFixture(h.jobs.export)
	service, err := New(Config{
		Jobs:              h.jobs,
		Tasks:             h.tasks,
		Agents:            h.agents,
		Users:             h.users,
		Nodes:             h.nodes,
		NodeGroups:        h.groups,
		Grants:            h.grants,
		Snapshots:         h.snapshots,
		Logs:              h.logs,
		Attachments:       h.attachments,
		Auditor:           h.audit,
		Denials:           h.denials,
		ExpiryNotifier:    h.notifier,
		Clock:             h.clock,
		NewID:             h.newID,
		ResourceThreshold: 1024,
		ResolveActor: func(_ context.Context, actor app.Actor) (app.Actor, error) {
			if actor.Principal.IsAgent() {
				agent, err := h.agents.GetAgentIdentity(context.Background(), actor.Principal.ID)
				if err != nil {
					return app.Actor{}, err
				}
				owner := agent.OwningUserID
				actor.OwningUserID = &owner
				actor.Scopes = append([]domain.ResourceScope(nil), agent.EffectiveScope...)
			}
			return actor, nil
		},
	})
	if err != nil {
		t.Fatalf("build export service: %v", err)
	}
	h.service = service
	return h
}

func (h *testHarness) newID() (string, error) {
	h.idMu.Lock()
	defer h.idMu.Unlock()
	h.nextID++
	return fmt.Sprintf("%08d-0000-4000-8000-%012d", h.nextID, h.nextID), nil
}

func (h *testHarness) ownerActor() app.Actor {
	return app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		Role:        domain.RoleOwner,
		Permissions: []domain.Permission{domain.PermissionEvidenceExport},
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
		Transport:   domain.TransportMCP,
	}
}

func (h *testHarness) agentActor() app.Actor {
	owner := domain.UserID("user-owner")
	return app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-1"},
		OwningUserID:   &owner,
		Permissions:    []domain.Permission{domain.PermissionEvidenceExport},
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}},
		GrantsResolved: true,
		Transport:      domain.TransportMCP,
	}
}

func (h *testHarness) grantAgent(t *testing.T) domain.ExportPreauthorization {
	t.Helper()
	grant, err := h.service.CreatePreauthorization(context.Background(), h.ownerActor(),
		app.ExportPreauthorizationInput{
			AgentID:      "agent-1",
			Scope:        []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}},
			Categories:   []domain.EvidenceKind{domain.EvidenceKindLogFragment},
			ValidityDays: 90,
		})
	if err != nil {
		t.Fatalf("create preauthorization: %v", err)
	}
	return grant
}

func TestExportPreauthorizationExpiryReminderSendsOnceBeforeExpiry(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	grant := h.grantAgent(t)
	// 90-day grant: eight days before expiry is outside the seven-day reminder window.
	h.clock.Advance(82 * 24 * time.Hour)
	report, err := h.service.SweepPreauthorizationReminders(context.Background(), h.clock.Now())
	if err != nil {
		t.Fatalf("early reminder sweep: %v", err)
	}
	if report.Due != 0 || report.Reminded != 0 || h.notifier.callCount() != 0 {
		t.Fatalf("early reminder = %+v, calls=%d", report, h.notifier.callCount())
	}
	if h.audit.hasAction(domain.AuditActionEvidenceExportPreauthorizationExpiryReminded) {
		t.Fatal("an early sweep wrote a reminder audit event")
	}
	// Six days and twenty-three hours before expiry is inside the reminder window.
	h.clock.Advance(25 * time.Hour)
	report, err = h.service.SweepPreauthorizationReminders(context.Background(), h.clock.Now())
	if err != nil {
		t.Fatalf("due reminder sweep: %v", err)
	}
	if report.Due != 1 || report.Reminded != 1 || report.Failed != 0 {
		t.Fatalf("due reminder = %+v", report)
	}
	if calls := h.notifier.recordedCalls(); len(calls) != 1 || calls[0].ID != grant.ID {
		t.Fatalf("reminder calls = %+v", calls)
	}
	events := h.audit.eventsForAction(domain.AuditActionEvidenceExportPreauthorizationExpiryReminded)
	if len(events) != 1 {
		t.Fatalf("reminder audit events = %d, want 1", len(events))
	}
	if events[0].Detail["preauthorization_id"] != grant.ID ||
		events[0].Detail["agent_id"] != "agent-1" ||
		events[0].Detail["owning_user_id"] != "user-owner" {
		t.Fatalf("reminder audit detail = %+v", events[0].Detail)
	}
	stored := h.grants.items[grant.ID]
	if stored.ExpiryRemindedAt == nil || !stored.ExpiryRemindedAt.Equal(h.clock.Now()) {
		t.Fatalf("reminder marker = %v, want %v", stored.ExpiryRemindedAt, h.clock.Now())
	}
	// A second sweep, even after time passes, must not send a second reminder for this grant.
	h.clock.Advance(time.Hour)
	report, err = h.service.SweepPreauthorizationReminders(context.Background(), h.clock.Now())
	if err != nil {
		t.Fatalf("second reminder sweep: %v", err)
	}
	if report.Due != 0 || report.Reminded != 0 || h.notifier.callCount() != 1 {
		t.Fatalf("second reminder = %+v, calls=%d", report, h.notifier.callCount())
	}
	if got := len(h.audit.eventsForAction(domain.AuditActionEvidenceExportPreauthorizationExpiryReminded)); got != 1 {
		t.Fatalf("reminder audit events after second sweep = %d, want 1", got)
	}
}

func TestStartExportRequiresAnActivePreauthorization(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	_, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{
		TaskID: "task-1",
	})
	reason, ok := app.ExportFailureReasonOf(err)
	if !ok || reason != app.ExportReasonPreauthorizationRequired {
		t.Fatalf("reason = %q (%v), want %q", reason, err, app.ExportReasonPreauthorizationRequired)
	}
	if len(h.denials.reasons) == 0 || h.denials.reasons[0] != string(app.ExportReasonPreauthorizationRequired) {
		t.Fatalf("denial reasons = %v", h.denials.reasons)
	}
	if h.jobs.enqueueCount != 0 {
		t.Fatalf("enqueue count = %d, want 0", h.jobs.enqueueCount)
	}
}

func TestStartExportRejectsAESBeforeCreatingAJob(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.grantAgent(t)
	_, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{
		TaskID: "task-1",
		Format: contract.ExportFormatAES256Zip,
	})
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonFormatNotSupported {
		t.Fatalf("reason = %q (%v), want format_not_supported", reason, err)
	}
	if h.jobs.enqueueCount != 0 {
		t.Fatalf("enqueue count = %d, want 0", h.jobs.enqueueCount)
	}
}

func TestStartExportRejectsTaskOutsideTheGrant(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.grantAgent(t)
	task := taskFixture(t, h.now, "task-2", "n2")
	h.tasks.tasks[task.ID] = task
	_, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{
		TaskID: "task-2",
	})
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonScopeNotCovered {
		t.Fatalf("reason = %q (%v), want scope_not_covered", reason, err)
	}
	if h.jobs.enqueueCount != 0 {
		t.Fatalf("enqueue count = %d, want 0", h.jobs.enqueueCount)
	}
}

func TestStartExportMapsCategoryNotAllowed(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	grant, err := h.service.CreatePreauthorization(context.Background(), h.ownerActor(),
		app.ExportPreauthorizationInput{
			AgentID:      "agent-1",
			Scope:        []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}},
			ValidityDays: 90,
		})
	if err != nil {
		t.Fatalf("create preauthorization: %v", err)
	}
	if grant.AllowsCategory(domain.EvidenceKindLogFragment) {
		t.Fatal("test grant unexpectedly allows log fragments")
	}
	_, err = h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{
		TaskID:     "task-1",
		Categories: []domain.EvidenceKind{domain.EvidenceKindLogFragment},
	})
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonCategoryNotAllowed {
		t.Fatalf("reason = %q (%v), want category_not_allowed", reason, err)
	}
}

func TestStartExportMapsScannerUnavailable(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.grantAgent(t)
	h.snapshots.collectErr = app.NewAuthError(app.AuthCodeDependencyUnavailable, "scanner down")
	_, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{TaskID: "task-1"})
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonScannerUnavailable {
		t.Fatalf("reason = %q (%v), want scanner_unavailable", reason, err)
	}
	if h.jobs.enqueueCount != 0 {
		t.Fatalf("enqueue count = %d, want 0", h.jobs.enqueueCount)
	}
	if len(h.denials.reasons) == 0 || h.denials.reasons[0] != string(app.ExportReasonScannerUnavailable) {
		t.Fatalf("denial reasons = %v", h.denials.reasons)
	}
}

func TestStartExportMapsRedactionIncomplete(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.grantAgent(t)
	h.snapshots.collectErr = app.NewAuthError(app.AuthCodeValidationFailed, "redaction failed")
	_, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{TaskID: "task-1"})
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonRedactionIncomplete {
		t.Fatalf("reason = %q (%v), want redaction_incomplete", reason, err)
	}
	if len(h.denials.reasons) == 0 || h.denials.reasons[0] != string(app.ExportReasonRedactionIncomplete) {
		t.Fatalf("denial reasons = %v", h.denials.reasons)
	}
}

func TestStartExportEnqueuesInlineAttachmentsWithPolicyConfirmation(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	if _, err := h.service.CreatePreauthorization(context.Background(), h.ownerActor(),
		app.ExportPreauthorizationInput{
			AgentID:        "agent-1",
			Scope:          []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}},
			Categories:     []domain.EvidenceKind{domain.EvidenceKindLogFragment},
			ValidityDays:   90,
			AllowUnscanned: true,
		}); err != nil {
		t.Fatalf("create preauthorization: %v", err)
	}
	result, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{
		TaskID:         "task-1",
		IdempotencyKey: "export-inline-1",
		Attachments: []app.EvidenceAttachmentInput{{
			ID:           "inline-1",
			Path:         "attachments/notes.txt",
			DeclaredType: "text/plain",
			Content:      []byte("inline attachment"),
		}},
	})
	if err != nil {
		t.Fatalf("start export: %v", err)
	}
	if result.Replayed {
		t.Fatal("first start reported a replay")
	}
	if !h.jobs.request.AllowUnscanned {
		t.Fatal("the preauthorization Q294 confirmation was not carried into the durable request")
	}
	if len(h.jobs.request.Attachments) != 1 ||
		string(h.jobs.request.Attachments[0].Content) != "inline attachment" {
		t.Fatalf("request attachments = %+v", h.jobs.request.Attachments)
	}
}

func TestStartExportEnqueuesDurableJobWithDocumentsAndAttachments(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.grantAgent(t)
	h.attachments.items = []app.EvidenceAttachmentInput{{
		ID:           "att-1",
		Path:         "attachments/notes.txt",
		DeclaredType: "text/plain",
		Kind:         "regular",
		Content:      []byte("attachment-content"),
	}}
	result, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{
		TaskID:         "task-1",
		IdempotencyKey: "export-durable-1",
	})
	if err != nil {
		t.Fatalf("start export: %v", err)
	}
	if result.Replayed {
		t.Fatal("first start reported a replay")
	}
	if h.jobs.enqueueCount != 1 {
		t.Fatalf("enqueue count = %d, want 1", h.jobs.enqueueCount)
	}
	request := h.jobs.request
	if request.Format != contract.ExportFormatStrictRedactedZip ||
		request.Profile != contract.RedactionProfileStrict || request.AllowUnscanned {
		t.Fatalf("request format/profile = %q/%q/%v", request.Format, request.Profile, request.AllowUnscanned)
	}
	names := make([]string, 0, len(request.Documents))
	for _, document := range request.Documents {
		names = append(names, document.Name)
	}
	if !containsString(names, "metadata/snapshot.json") {
		t.Fatalf("documents = %v, want metadata/snapshot.json", names)
	}
	if !containsPrefix(names, "logs/") {
		t.Fatalf("documents = %v, want a log document", names)
	}
	if len(request.Attachments) != 1 || string(request.Attachments[0].Content) != "attachment-content" {
		t.Fatalf("attachments = %+v", request.Attachments)
	}
}

func TestStartExportMapsQuotaExceeded(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.grantAgent(t)
	h.jobs.enqueueErr = app.NewAuthError(app.AuthCodePayloadTooLarge, "the export queue is full")
	_, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{TaskID: "task-1"})
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonQuotaExceeded {
		t.Fatalf("reason = %q (%v), want quota_exceeded", reason, err)
	}
}

func TestGetExportMapsDurableJob(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.jobs.export = exportFixture(t, h.now, contract.ExportStatusReady)
	job, err := h.service.GetExport(context.Background(), h.agentActor(), "export-1")
	if err != nil {
		t.Fatalf("get export: %v", err)
	}
	if job.Status != contract.ExportStatusReady || job.SHA256 == "" || job.SizeBytes == 0 {
		t.Fatalf("job = %+v", job)
	}
	if job.Delivery != string(app.ExportDeliveryResource) {
		t.Fatalf("delivery = %q, want mcp_resource", job.Delivery)
	}
	if len(job.Sidecar) == 0 {
		t.Fatal("the ready view has no sidecar")
	}
}

func TestGetExportMapsStableFailureCodes(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	cases := []struct {
		code   domain.ExportFailureCode
		reason app.ExportFailureReason
	}{
		{domain.ExportFailureScanner, app.ExportReasonScannerUnavailable},
		{domain.ExportFailureRedaction, app.ExportReasonRedactionIncomplete},
		{domain.ExportFailureQuota, app.ExportReasonQuotaExceeded},
		{domain.ExportFailurePermission, app.ExportReasonPreauthorizationRevoked},
		{domain.ExportFailureIntegrity, app.ExportReasonIntegrity},
	}
	for _, testCase := range cases {
		t.Run(string(testCase.code), func(t *testing.T) {
			export := exportFixture(t, h.now, contract.ExportStatusFailed)
			export.FailureCode = string(testCase.code)
			h.jobs.export = export
			job, err := h.service.GetExport(context.Background(), h.agentActor(), "export-1")
			if err != nil {
				t.Fatalf("get export: %v", err)
			}
			if job.FailureReason != testCase.reason {
				t.Fatalf("reason = %q, want %q", job.FailureReason, testCase.reason)
			}
		})
	}
}

func TestExpiredExportIsRefusedOnGetAndOpen(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	export := exportFixture(t, h.now, contract.ExportStatusReady)
	export.ExpiresAt = h.now.Add(-time.Minute)
	h.jobs.export = export
	h.jobs.open = downloadFixture(export)
	job, err := h.service.GetExport(context.Background(), h.agentActor(), "export-1")
	if err != nil {
		t.Fatalf("get export: %v", err)
	}
	if job.Status != contract.ExportStatusExpired {
		t.Fatalf("status = %q, want expired", job.Status)
	}
	if job.SHA256 != "" || job.SizeBytes != 0 || job.Sidecar != nil || job.Delivery != "" {
		t.Fatalf("an expired query exposed package material: %+v", job)
	}
	_, err = h.service.OpenExport(context.Background(), h.agentActor(), "export-1")
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonExportExpired {
		t.Fatalf("reason = %q (%v), want export_expired", reason, err)
	}
	if len(h.denials.reasons) == 0 || h.denials.reasons[0] != string(app.ExportReasonExportExpired) {
		t.Fatalf("denial reasons = %v", h.denials.reasons)
	}
	if !h.audit.waitForAction(domain.AuditActionAuthorizationDenied) {
		t.Fatal("the expired download did not record authz.denied")
	}
}

func TestOpenExportRefusesOversizePackage(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.grantAgent(t)
	export := exportFixture(t, h.now, contract.ExportStatusReady)
	export.Integrity = &domain.PackageIntegrity{SHA256: digestHex([]byte("oversize")), SizeBytes: 2048}
	h.jobs.export = export
	_, err := h.service.OpenExport(context.Background(), h.agentActor(), "export-1")
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonQuotaExceeded {
		t.Fatalf("reason = %q (%v), want quota_exceeded", reason, err)
	}
	if len(h.denials.reasons) == 0 || h.denials.reasons[0] != string(app.ExportReasonQuotaExceeded) {
		t.Fatalf("denial reasons = %v", h.denials.reasons)
	}
}

func TestOpenExportDeliversStrictZipWithDigest(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.grantAgent(t)
	export := exportFixture(t, h.now, contract.ExportStatusReady)
	data := []byte("strict-zip-bytes")
	digest := digestHex(data)
	export.Integrity = &domain.PackageIntegrity{SHA256: digest, SizeBytes: int64(len(data))}
	h.jobs.export = export
	h.jobs.open = app.ExportDownload{
		Reader:        io.NopCloser(bytes.NewReader(data)),
		ContentLength: int64(len(data)),
		SHA256:        digest,
		Format:        contract.ExportFormatStrictRedactedZip,
		FileName:      "fleetops-export-export-1.zip",
	}
	artifact, err := h.service.OpenExport(context.Background(), h.agentActor(), "export-1")
	if err != nil {
		t.Fatalf("open export: %v", err)
	}
	if artifact.SHA256 != digest || !bytes.Equal(artifact.Data, data) {
		t.Fatalf("artifact = %+v", artifact)
	}
	if artifact.Delivery != string(app.ExportDeliveryResource) {
		t.Fatalf("delivery = %q", artifact.Delivery)
	}
	if !strings.HasPrefix(string(artifact.Sidecar), digest+"  ") {
		t.Fatalf("sidecar = %q", artifact.Sidecar)
	}
}

func TestDownloadRequiresEveryResourcePermission(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.grantAgent(t)
	export := exportFixture(t, h.now, contract.ExportStatusReady)
	export.Scope = []domain.ResourceScope{
		{Type: contract.ScopeTypeNode, ID: "n1"},
		{Type: contract.ScopeTypeNode, ID: "n2"},
	}
	h.jobs.export = export
	h.jobs.open = downloadFixture(export)
	_, err := h.service.OpenExport(context.Background(), h.agentActor(), "export-1")
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonScopeNotCovered {
		t.Fatalf("reason = %q (%v), want scope_not_covered", reason, err)
	}
	if len(h.denials.reasons) == 0 {
		t.Fatal("the refused download did not record a denial")
	}
	if !h.audit.waitForAction(domain.AuditActionEvidenceExportDenied) {
		t.Fatal("the refused download did not write an audit event")
	}
}

func TestRevocationBlocksDownloadButKeepsProgressRead(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	grant := h.grantAgent(t)
	export := exportFixture(t, h.now, contract.ExportStatusReady)
	h.jobs.export = export
	h.jobs.open = downloadFixture(export)
	if _, err := h.service.RevokePreauthorization(context.Background(), h.ownerActor(), grant.ID, "test"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := h.service.GetExport(context.Background(), h.agentActor(), "export-1"); err != nil {
		t.Fatalf("progress read after revoke: %v", err)
	}
	_, err := h.service.OpenExport(context.Background(), h.agentActor(), "export-1")
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonPreauthorizationRevoked {
		t.Fatalf("reason = %q (%v), want preauthorization_revoked", reason, err)
	}
	if len(h.denials.reasons) == 0 || h.denials.reasons[0] != string(app.ExportReasonPreauthorizationRevoked) {
		t.Fatalf("denials = %v", h.denials.reasons)
	}
}

func TestDownloadRevocationMidTransferStopsTheStream(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	grant := h.grantAgent(t)
	export := exportFixture(t, h.now, contract.ExportStatusReady)
	first := []byte("first-")
	rest := []byte("second")
	digest := digestHex(append(append([]byte(nil), first...), rest...))
	export.Integrity = &domain.PackageIntegrity{SHA256: digest, SizeBytes: int64(len(first) + len(rest))}
	h.jobs.export = export
	allowRest := make(chan struct{})
	reader := &chunkReader{first: first, rest: rest, firstRead: make(chan struct{}), allowRest: allowRest}
	h.jobs.open = app.ExportDownload{
		Reader:        reader,
		ContentLength: int64(len(first) + len(rest)),
		SHA256:        digest,
		Format:        contract.ExportFormatStrictRedactedZip,
		FileName:      "fleetops-export-export-1.zip",
	}
	go func() {
		<-reader.firstRead
		if _, err := h.service.RevokePreauthorization(context.Background(), h.ownerActor(), grant.ID, "mid-transfer"); err != nil {
			t.Errorf("revoke mid-transfer: %v", err)
		}
		close(allowRest)
	}()
	_, err := h.service.OpenExport(context.Background(), h.agentActor(), "export-1")
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonPreauthorizationRevoked {
		t.Fatalf("reason = %q (%v), want preauthorization_revoked", reason, err)
	}
	if !reader.closed {
		t.Fatal("the export stream was not closed after the revocation")
	}
	if len(h.denials.reasons) == 0 || h.denials.reasons[0] != string(app.ExportReasonPreauthorizationRevoked) {
		t.Fatalf("denial reasons = %v", h.denials.reasons)
	}
	if !h.audit.waitForAction(domain.AuditActionAuthorizationDenied) {
		t.Fatal("the mid-transfer revocation did not write authz.denied")
	}
}

func TestCancelExportMapsDurableState(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	export := exportFixture(t, h.now, contract.ExportStatusCancelled)
	h.jobs.cancel = export
	job, err := h.service.CancelExport(context.Background(), h.agentActor(), "export-1", "operator request")
	if err != nil {
		t.Fatalf("cancel export: %v", err)
	}
	if job.Status != contract.ExportStatusCancelled {
		t.Fatalf("status = %q, want cancelled", job.Status)
	}
	if !h.audit.hasAction(domain.AuditActionEvidenceExportCancelled) {
		t.Fatal("cancellation was not audited")
	}
}

func TestSameUserAgentSharesThePackage(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.grantAgent(t)
	second := h.agents.agents["agent-1"]
	second.ID = "agent-2"
	second.DisplayName = "agent-2"
	h.agents.agents["agent-2"] = second
	export := exportFixture(t, h.now, contract.ExportStatusReady)
	h.jobs.export = export
	h.jobs.open = downloadFixture(export)
	actor := h.agentActor()
	actor.Principal.ID = "agent-2"
	artifact, err := h.service.OpenExport(context.Background(), actor, "export-1")
	if err != nil {
		t.Fatalf("same-user Agent download: %v", err)
	}
	if artifact.ExportID != "export-1" {
		t.Fatalf("artifact = %+v", artifact)
	}
}

func TestGetExportRefusesAMissingPreauthorization(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	export := exportFixture(t, h.now, contract.ExportStatusReady)
	h.jobs.export = export
	h.jobs.open = downloadFixture(export)
	_, err := h.service.OpenExport(context.Background(), h.agentActor(), "export-1")
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonPreauthorizationRequired {
		t.Fatalf("reason = %q (%v), want preauthorization_required", reason, err)
	}
}

func TestOpenExportRefusesExpiredHeldExport(t *testing.T) {
	t.Parallel()
	for _, active := range []bool{false, true} {
		t.Run(fmt.Sprintf("active_hold_%v", active), func(t *testing.T) {
			h := newTestHarness(t)
			h.grantAgent(t)
			export := exportFixture(t, h.now, contract.ExportStatusHeld)
			export.ExpiresAt = h.now.Add(-time.Minute)
			export.Hold.Active = active
			h.jobs.export = export
			h.jobs.open = downloadFixture(export)
			view, err := h.service.GetExport(context.Background(), h.agentActor(), "export-1")
			if err != nil {
				t.Fatalf("get export: %v", err)
			}
			if active && view.Status != contract.ExportStatusHeld {
				t.Fatalf("active hold status = %q, want held", view.Status)
			}
			if !active && view.Status != contract.ExportStatusExpired {
				t.Fatalf("released hold status = %q, want expired", view.Status)
			}
			if view.SHA256 != "" || view.Delivery != "" {
				t.Fatalf("expired held query exposed package material: %+v", view)
			}
			_, err = h.service.OpenExport(context.Background(), h.agentActor(), "export-1")
			reason, _ := app.ExportFailureReasonOf(err)
			if reason != app.ExportReasonExportExpired {
				t.Fatalf("reason = %q (%v), want export_expired", reason, err)
			}
		})
	}
}

func TestOpenExportRefusesCleanedArtifact(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.grantAgent(t)
	export := exportFixture(t, h.now, contract.ExportStatusExpired)
	deleted := h.now
	export.ArtifactDeletedAt = &deleted
	h.jobs.export = export
	view, err := h.service.GetExport(context.Background(), h.agentActor(), "export-1")
	if err != nil {
		t.Fatalf("get export: %v", err)
	}
	if view.Status != contract.ExportStatusExpired || view.SHA256 != "" || view.Delivery != "" {
		t.Fatalf("cleaned export view = %+v", view)
	}
	_, err = h.service.OpenExport(context.Background(), h.agentActor(), "export-1")
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonExportExpired {
		t.Fatalf("reason = %q (%v), want export_expired", reason, err)
	}
}

func TestDeletedExportHidesDigestAndRefusesDownload(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.grantAgent(t)
	export := exportFixture(t, h.now, contract.ExportStatusReady)
	deleted := h.now
	export.DeletedAt = &deleted
	h.jobs.export = export
	h.jobs.open = downloadFixture(export)
	view, err := h.service.GetExport(context.Background(), h.agentActor(), "export-1")
	if err != nil {
		t.Fatalf("get export: %v", err)
	}
	if view.SHA256 != "" || view.Delivery != "" || view.Sidecar != nil {
		t.Fatalf("a deleted export query exposed package material: %+v", view)
	}
	_, err = h.service.OpenExport(context.Background(), h.agentActor(), "export-1")
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonExportNotFound {
		t.Fatalf("reason = %q (%v), want export_not_found", reason, err)
	}
}

func TestDownloadRefusalRecordsAuthzDeniedAndForbidden(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.grantAgent(t)
	export := exportFixture(t, h.now, contract.ExportStatusReady)
	export.Scope = []domain.ResourceScope{
		{Type: contract.ScopeTypeNode, ID: "n1"},
		{Type: contract.ScopeTypeNode, ID: "n2"},
	}
	h.jobs.export = export
	h.jobs.open = downloadFixture(export)
	_, err := h.service.OpenExport(context.Background(), h.agentActor(), "export-1")
	var failure *app.ExportFailure
	if !errors.As(err, &failure) || failure.Code() != contract.ErrorCodePermissionDenied {
		t.Fatalf("download refusal = %v, want permission_denied", err)
	}
	found := false
	for _, reason := range h.denials.reasons {
		if reason == string(app.ExportReasonScopeNotCovered) {
			found = true
		}
	}
	if !found {
		t.Fatalf("denial reasons = %v", h.denials.reasons)
	}
	if !h.audit.waitForAction(domain.AuditActionAuthorizationDenied) {
		t.Fatal("the refused download did not write authz.denied")
	}
	if !h.audit.waitForAction(domain.AuditActionEvidenceExportDenied) {
		t.Fatal("the refused download did not write the export denial event")
	}
}

func TestDownloadExpiryMidTransferStopsTheStream(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	h.grantAgent(t)
	export := exportFixture(t, h.now, contract.ExportStatusReady)
	first := []byte("first-")
	rest := []byte("second")
	digest := digestHex(append(append([]byte(nil), first...), rest...))
	export.ExpiresAt = h.now.Add(time.Second)
	export.Integrity = &domain.PackageIntegrity{SHA256: digest, SizeBytes: int64(len(first) + len(rest))}
	h.jobs.export = export
	allowRest := make(chan struct{})
	reader := &chunkReader{first: first, rest: rest, firstRead: make(chan struct{}), allowRest: allowRest}
	h.jobs.open = app.ExportDownload{
		Reader: reader, ContentLength: int64(len(first) + len(rest)), SHA256: digest,
		Format: contract.ExportFormatStrictRedactedZip, FileName: "fleetops-export-export-1.zip",
	}
	go func() {
		<-reader.firstRead
		h.clock.Advance(2 * time.Second)
		close(allowRest)
	}()
	_, err := h.service.OpenExport(context.Background(), h.agentActor(), "export-1")
	reason, _ := app.ExportFailureReasonOf(err)
	if reason != app.ExportReasonExportExpired {
		t.Fatalf("reason = %q (%v), want export_expired", reason, err)
	}
	if !reader.closed {
		t.Fatal("the export stream was not closed after expiry")
	}
}

// chunkReader returns one chunk, signals the test, then blocks until the next Read is called.
// The service re-authorizes before the second Read, so a mid-transfer revocation never consumes
// the rest of the package.
type chunkReader struct {
	mu        sync.Mutex
	first     []byte
	rest      []byte
	firstRead chan struct{}
	allowRest chan struct{}
	signalled bool
	closed    bool
}

func (r *chunkReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.signalled && len(r.first) > 0 {
		n := copy(p, r.first)
		r.first = r.first[n:]
		r.signalled = true
		close(r.firstRead)
		return n, nil
	}
	if len(r.rest) > 0 {
		if r.allowRest != nil {
			<-r.allowRest
		}
		n := copy(p, r.rest)
		r.rest = r.rest[n:]
		return n, nil
	}
	return 0, io.EOF
}

func (r *chunkReader) Close() error {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	return nil
}

// fakeJobs implements #47's durable export-job service for the adapter tests.
type fakeJobs struct {
	mu           sync.Mutex
	request      app.ExportRequest
	enqueueCount int
	enqueueErr   error
	export       domain.Export
	getErr       error
	cancel       domain.Export
	cancelErr    error
	open         app.ExportDownload
	openErr      error
}

func (f *fakeJobs) Enqueue(_ context.Context, _ app.Actor, request app.ExportRequest) (app.ExportJobResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.request = request
	f.enqueueCount++
	if f.enqueueErr != nil {
		return app.ExportJobResult{}, f.enqueueErr
	}
	return app.ExportJobResult{Export: f.export}, nil
}

func (f *fakeJobs) GetExport(context.Context, app.Actor, domain.ExportID) (domain.Export, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return domain.Export{}, f.getErr
	}
	return f.export, nil
}

func (f *fakeJobs) ListExports(context.Context, app.Actor, app.ExportFilter,
	app.PageRequest) (app.ListResult[domain.Export], error) {
	return app.ListResult[domain.Export]{}, errors.New("not used")
}

func (f *fakeJobs) ReadManifest(context.Context, app.Actor, domain.ExportID) (domain.EvidenceManifest, error) {
	return domain.EvidenceManifest{}, errors.New("not used")
}

func (f *fakeJobs) CancelExport(context.Context, app.Actor, domain.ExportID, string) (domain.Export, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cancelErr != nil {
		return domain.Export{}, f.cancelErr
	}
	return f.cancel, nil
}

func (f *fakeJobs) DeleteExport(context.Context, app.Actor, domain.ExportID, string) (domain.Export, error) {
	return domain.Export{}, errors.New("not used")
}

func (f *fakeJobs) OpenDownload(context.Context, app.Actor, domain.ExportID,
	app.ExportDownloadRequest) (app.ExportDownload, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.openErr != nil {
		return app.ExportDownload{}, f.openErr
	}
	return f.open, nil
}

func (f *fakeJobs) VerifyArtifact(context.Context, app.Actor, domain.ExportID) (domain.Export, error) {
	return domain.Export{}, errors.New("not used")
}

// fakeSnapshots returns one frozen snapshot.
type fakeSnapshots struct {
	snapshot   domain.EvidenceSnapshot
	collectErr error
	verifyErr  error
}

func (f *fakeSnapshots) Collect(context.Context, app.Actor,
	app.EvidenceCollectRequest) (domain.EvidenceSnapshot, error) {
	if f.collectErr != nil {
		return domain.EvidenceSnapshot{}, f.collectErr
	}
	return f.snapshot, nil
}

func (f *fakeSnapshots) Get(context.Context, app.Actor,
	domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error) {
	if f.collectErr != nil {
		return domain.EvidenceSnapshot{}, f.collectErr
	}
	return f.snapshot, nil
}

func (f *fakeSnapshots) List(context.Context, app.Actor, app.EvidenceSnapshotFilter,
	app.PageRequest) (app.ListResult[domain.EvidenceSnapshot], error) {
	return app.ListResult[domain.EvidenceSnapshot]{}, errors.New("not used")
}

func (f *fakeSnapshots) Verify(context.Context, app.Actor,
	domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error) {
	if f.verifyErr != nil {
		return domain.EvidenceSnapshot{}, f.verifyErr
	}
	if f.collectErr != nil {
		return domain.EvidenceSnapshot{}, f.collectErr
	}
	return f.snapshot, nil
}

// fakeLogs returns one bounded log line.
type fakeLogs struct{}

func (f *fakeLogs) Query(_ context.Context, _ app.Actor, node domain.NodeID,
	_ app.LogQueryInput) (domain.LogResult, error) {
	return domain.LogResult{
		NodeID: node,
		Source: contract.LogSourceKindJournal,
		Lines: []domain.LogLine{{
			Timestamp: time.Date(2026, 12, 14, 11, 0, 0, 0, time.UTC),
			Stream:    contract.LogStreamNameStdout,
			Message:   "export log line",
		}},
	}, nil
}

// fakeAttachments returns one attachment supplied by an adapter.
type fakeAttachments struct{ items []app.EvidenceAttachmentInput }

func (f *fakeAttachments) Attachments(context.Context, app.Actor,
	domain.EvidenceSnapshot) ([]app.EvidenceAttachmentInput, error) {
	return f.items, nil
}

// The remaining fakes mirror the narrow persistence ports; they are intentionally small because
// the service only reads through these methods.
type fakeTasks struct{ tasks map[domain.TaskID]domain.Task }

func newFakeTasks(t *testing.T, now time.Time, id, node string) *fakeTasks {
	t.Helper()
	task := taskFixture(t, now, id, node)
	return &fakeTasks{tasks: map[domain.TaskID]domain.Task{task.ID: task}}
}

func (f *fakeTasks) GetTask(_ context.Context, id domain.TaskID) (domain.Task, error) {
	task, ok := f.tasks[id]
	if !ok {
		return domain.Task{}, persistence.ErrNotFound
	}
	return task, nil
}

type fakeAgents struct {
	agents map[domain.AgentIdentityID]domain.AgentIdentity
}

func newFakeAgents(t *testing.T, id, owner, node string) *fakeAgents {
	t.Helper()
	agent, err := domain.HydrateAgentIdentity(id, contract.AgentIdentityStatusActive, node,
		"fingerprint", contract.AgentKeyAlgorithmMLDsaX65)
	if err != nil {
		t.Fatalf("hydrate agent: %v", err)
	}
	agent.DisplayName = id
	agent.OwningUserID = owner
	agent.EffectiveScope = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: node}}
	return &fakeAgents{agents: map[domain.AgentIdentityID]domain.AgentIdentity{agent.ID: *agent}}
}

func (f *fakeAgents) GetAgentIdentity(_ context.Context,
	id domain.AgentIdentityID) (domain.AgentIdentity, error) {
	agent, ok := f.agents[id]
	if !ok {
		return domain.AgentIdentity{}, persistence.ErrNotFound
	}
	return agent, nil
}

type fakeUsers struct {
	users map[domain.UserID]persistence.UserAccount
}

func newFakeUsers(ids ...domain.UserID) *fakeUsers {
	users := make(map[domain.UserID]persistence.UserAccount, len(ids))
	for _, id := range ids {
		users[id] = persistence.UserAccount{ID: id, Username: id, Status: persistence.UserStatusActive}
	}
	return &fakeUsers{users: users}
}

func (f *fakeUsers) GetUser(_ context.Context, id domain.UserID) (persistence.UserAccount, error) {
	user, ok := f.users[id]
	if !ok {
		return persistence.UserAccount{}, persistence.ErrNotFound
	}
	return user, nil
}

type fakeNodes struct{ nodes map[domain.NodeID]domain.Node }

func newFakeNodes(ids ...domain.NodeID) *fakeNodes {
	nodes := make(map[domain.NodeID]domain.Node, len(ids))
	for _, id := range ids {
		node, _ := domain.HydrateNode(id, contract.NodeStatusActive, id)
		nodes[id] = *node
	}
	return &fakeNodes{nodes: nodes}
}

func (f *fakeNodes) GetNode(_ context.Context, id domain.NodeID) (domain.Node, error) {
	node, ok := f.nodes[id]
	if !ok {
		return domain.Node{}, persistence.ErrNotFound
	}
	return node, nil
}

type fakeGroups struct{}

func (f *fakeGroups) ListDescendantGroupIDs(context.Context, domain.NodeGroupID) ([]domain.NodeGroupID, error) {
	return nil, nil
}

type fakeGrantRepo struct {
	mu    sync.Mutex
	items map[string]domain.ExportPreauthorization
}

type fakeGrantRepos struct {
	persistence.Repositories
	grants *fakeGrantRepo
}

func (r fakeGrantRepos) ExportAuthorizations() persistence.ExportAuthorizationRepository {
	return r.grants
}

func (f *fakeGrantRepo) ExportAuthorizations() persistence.ExportAuthorizationRepository {
	return f
}

func (f *fakeGrantRepo) WriteTx(ctx context.Context, fn func(context.Context, persistence.Repositories) error) error {
	return fn(ctx, fakeGrantRepos{grants: f})
}

func (f *fakeGrantRepo) CreatePreauthorization(_ context.Context,
	grant domain.ExportPreauthorization) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.items[grant.ID]; exists {
		return persistence.ErrConflict
	}
	f.items[grant.ID] = grant
	return nil
}

func (f *fakeGrantRepo) GetPreauthorization(_ context.Context,
	id string) (domain.ExportPreauthorization, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	grant, ok := f.items[id]
	if !ok {
		return domain.ExportPreauthorization{}, persistence.ErrNotFound
	}
	return grant, nil
}

func (f *fakeGrantRepo) GetActivePreauthorization(_ context.Context, kind domain.PrincipalKind,
	id string, now domain.Timestamp) (domain.ExportPreauthorization, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, grant := range f.items {
		if grant.GranteeKind == kind && grant.GranteeID == id &&
			grant.StatusAt(now) == domain.ExportPreauthorizationActive {
			return grant, nil
		}
	}
	return domain.ExportPreauthorization{}, persistence.ErrNotFound
}

func (f *fakeGrantRepo) ListPreauthorizations(_ context.Context,
	filter persistence.ExportAuthorizationFilter, _ persistence.Page) (persistence.ExportAuthorizationPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	items := make([]domain.ExportPreauthorization, 0)
	for _, grant := range f.items {
		if filter.GranteeKind != nil && grant.GranteeKind != *filter.GranteeKind {
			continue
		}
		if filter.GranteeID != "" && grant.GranteeID != filter.GranteeID {
			continue
		}
		if filter.Status != nil && grant.StatusAt(filter.Now) != *filter.Status {
			continue
		}
		items = append(items, grant)
	}
	return persistence.ExportAuthorizationPage{Items: items}, nil
}

func (f *fakeGrantRepo) RevokePreauthorization(_ context.Context, id string, now domain.Timestamp,
	by domain.Principal, reason string) (domain.ExportPreauthorization, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	grant, ok := f.items[id]
	if !ok {
		return domain.ExportPreauthorization{}, persistence.ErrNotFound
	}
	if grant.RevokedAt != nil {
		return domain.ExportPreauthorization{}, persistence.ErrConflict
	}
	grant.RevokedAt = &now
	grant.RevokedBy = &by
	grant.RevokeReason = reason
	f.items[id] = grant
	return grant, nil
}

func (f *fakeGrantRepo) ListPreauthorizationsDueForExpiryReminder(_ context.Context,
	now, before domain.Timestamp, limit int) ([]domain.ExportPreauthorization, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	items := make([]domain.ExportPreauthorization, 0)
	for _, grant := range f.items {
		if grant.RevokedAt != nil || grant.ExpiryRemindedAt != nil ||
			!grant.ExpiresAt.After(now) || grant.ExpiresAt.After(before) {
			continue
		}
		items = append(items, grant)
	}
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	return items, nil
}

func (f *fakeGrantRepo) MarkPreauthorizationReminded(_ context.Context, id string,
	expectedExpiresAt, remindedAt domain.Timestamp) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	grant, ok := f.items[id]
	if !ok || grant.RevokedAt != nil || grant.ExpiryRemindedAt != nil ||
		!grant.ExpiresAt.Equal(expectedExpiresAt) {
		return persistence.ErrConflict
	}
	marker := remindedAt
	grant.ExpiryRemindedAt = &marker
	f.items[id] = grant
	return nil
}

// fakePreauthExpiryNotifier records expiry reminder calls.
type fakePreauthExpiryNotifier struct {
	mu    sync.Mutex
	calls []domain.ExportPreauthorization
}

func (f *fakePreauthExpiryNotifier) NotifyExportPreauthorizationExpiry(_ context.Context,
	grant domain.ExportPreauthorization) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, grant)
	return nil
}

func (f *fakePreauthExpiryNotifier) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakePreauthExpiryNotifier) recordedCalls() []domain.ExportPreauthorization {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]domain.ExportPreauthorization(nil), f.calls...)
}

type fakeAuditService struct {
	mu     sync.Mutex
	events []domain.AuditEvent
}

func (f *fakeAuditService) Record(_ context.Context, event domain.AuditEvent) (domain.AuditEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, event)
	return event, nil
}

func (f *fakeAuditService) RecordTx(ctx context.Context, _ persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error) {
	return f.Record(ctx, event)
}

func (f *fakeAuditService) ListAuditEvents(_ context.Context, _ app.Actor, _ app.AuditFilter,
	_ app.PageRequest) (app.ListResult[domain.AuditEvent], error) {
	return app.ListResult[domain.AuditEvent]{}, errors.New("not used")
}

func (f *fakeAuditService) waitForAction(action string) bool {
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if f.hasAction(action) {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return false
}

func (f *fakeAuditService) eventsForAction(action string) []domain.AuditEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]domain.AuditEvent, 0)
	for _, event := range f.events {
		if event.Action == action {
			out = append(out, event)
		}
	}
	return out
}

func (f *fakeAuditService) hasAction(action string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, event := range f.events {
		if event.Action == action {
			return true
		}
	}
	return false
}

type fakeDenials struct {
	mu      sync.Mutex
	reasons []string
	audit   *fakeAuditService
}

func (f *fakeDenials) RecordDenial(ctx context.Context, actor app.Actor,
	_ []domain.ResourceScope, reason string) error {
	f.mu.Lock()
	f.reasons = append(f.reasons, reason)
	audit := f.audit
	f.mu.Unlock()
	if audit == nil {
		return nil
	}
	_, err := audit.Record(ctx, domain.AuditEvent{
		Action:  domain.AuditActionAuthorizationDenied,
		Outcome: contract.AuditOutcomeDenied,
		Actor:   domain.AuditActor{Principal: actor.Principal, PrincipalKind: actor.Principal.Kind},
		Detail:  map[string]any{"reason": reason},
	})
	return err
}

// taskFixture builds one task with a single node target.
func taskFixture(t *testing.T, now time.Time, id domain.TaskID, node domain.NodeID) domain.Task {
	t.Helper()
	principal, err := domain.NewPrincipal(contract.PrincipalKindUser, "user-owner")
	if err != nil {
		t.Fatalf("principal: %v", err)
	}
	task, err := domain.NewTask(id, "evidence.export", contract.RiskLevelLow, principal, now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("task: %v", err)
	}
	task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: node}}
	return *task
}

// snapshotFixture builds one frozen snapshot with a log fragment.
func snapshotFixture(t *testing.T, now time.Time) domain.EvidenceSnapshot {
	t.Helper()
	nodeID := domain.NodeID("n1")
	taskID := domain.TaskID("task-1")
	principal, err := domain.NewPrincipal(contract.PrincipalKindUser, "user-owner")
	if err != nil {
		t.Fatalf("principal: %v", err)
	}
	items := []domain.EvidenceItem{
		{
			ID:          "item-node",
			Kind:        domain.EvidenceKindNodeStatus,
			Subject:     domain.EvidenceSubject{NodeID: &nodeID},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    "n1",
			Collector:   "control_plane",
			CollectedAt: now.Add(-time.Hour),
			NodeStatus: &domain.NodeStatusEvidenceReference{
				NodeID:    "n1",
				Status:    contract.NodeStatusActive,
				ClockSync: domain.ClockSyncState{Synchronized: true, Confidence: "high"},
			},
		},
		{
			ID:          "item-task",
			Kind:        domain.EvidenceKindTaskRecord,
			Subject:     domain.EvidenceSubject{TaskID: &taskID},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    "task-1",
			Collector:   "control_plane",
			CollectedAt: now.Add(-time.Hour),
			Task: &domain.TaskEvidenceReference{
				TaskID:    "task-1",
				TaskType:  "evidence.export",
				Status:    contract.TaskStatusSucceeded,
				CreatedAt: now.Add(-time.Hour),
			},
		},
		{
			ID:          "item-audit",
			Kind:        domain.EvidenceKindAuditChainPosition,
			Subject:     domain.EvidenceSubject{TaskID: &taskID},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    "audit-1",
			Collector:   "control_plane",
			CollectedAt: now.Add(-time.Hour),
			AuditChain: &domain.AuditChainPosition{
				FirstSequence: 1,
				LastSequence:  1,
				EventCount:    1,
			},
		},
		{
			ID:          "item-log",
			Kind:        domain.EvidenceKindLogFragment,
			Subject:     domain.EvidenceSubject{NodeID: &nodeID},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    "log-1",
			Collector:   "control_plane",
			CollectedAt: now.Add(-time.Hour),
			LogFragment: &domain.LogFragmentReference{
				NodeID:    nodeID,
				Source:    "journal",
				Target:    "fleetops.service",
				From:      now.Add(-2 * time.Hour),
				To:        now.Add(-time.Hour),
				LineCount: 10,
			},
		},
	}
	snapshot, err := domain.NewEvidenceSnapshot(domain.EvidenceSnapshotRequest{
		ID:        "88888888-8888-4888-8888-888888888888",
		TaskID:    taskID,
		Scope:     []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}},
		CutoffAt:  now.Add(-time.Minute),
		CreatedBy: principal,
		Items:     items,
		AuditChain: domain.AuditChainPosition{
			FirstSequence: 1,
			LastSequence:  1,
			EventCount:    1,
		},
	}, now)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	return *snapshot
}

// exportFixture builds one durable export row in the requested lifecycle state.
func exportFixture(t *testing.T, now time.Time, status contract.ExportStatus) domain.Export {
	t.Helper()
	export, err := domain.HydrateExport("export-1", status, contract.ExportFormatStrictRedactedZip)
	if err != nil {
		t.Fatalf("hydrate export: %v", err)
	}
	export.TaskID = ptrTaskID("task-1")
	export.Scope = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}}
	export.CreatedAt = now
	export.ExpiresAt = now.Add(24 * time.Hour)
	export.CreatedBy = domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"}
	agent := domain.AgentIdentityID("agent-1")
	export.CreatedByAgentID = &agent
	snapshot := domain.EvidenceSnapshotID("88888888-8888-4888-8888-888888888888")
	export.SnapshotID = &snapshot
	run := "redaction-run-1"
	export.RedactionRunID = &run
	export.Redaction.Profile = contract.RedactionProfileStrict
	export.Progress = 100
	export.Integrity = &domain.PackageIntegrity{
		SHA256:    digestHex([]byte("strict-zip-bytes")),
		SizeBytes: int64(len("strict-zip-bytes")),
	}
	return *export
}

func ptrTaskID(id domain.TaskID) *domain.TaskID { return &id }

// downloadFixture builds a complete download of the export fixture's bytes.
func downloadFixture(export domain.Export) app.ExportDownload {
	data := []byte("strict-zip-bytes")
	digest := digestHex(data)
	return app.ExportDownload{
		Reader:        io.NopCloser(bytes.NewReader(data)),
		ContentLength: int64(len(data)),
		SHA256:        digest,
		Format:        contract.ExportFormatStrictRedactedZip,
		FileName:      "fleetops-export-" + export.ID + ".zip",
	}
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func containsPrefix(values []string, prefix string) bool {
	for _, value := range values {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}
