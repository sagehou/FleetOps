package evidence_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/evidence"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/drift"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Issue #44 evidence snapshot service.
//
// Every test runs against the real SQLite store and the real audit chain: a snapshot whose audit
// record was not chained, or a denial that was not written, fails the test rather than passing on a
// mock.

const (
	evidenceUserID  = "11111111-1111-4111-8111-111111111111"
	evidenceViewer  = "22222222-2222-4222-8222-222222222222"
	evidenceNodeID  = "33333333-3333-4333-8333-333333333333"
	evidenceOtherID = "44444444-4444-4444-8444-444444444444"
	evidenceGroupID = "55555555-5555-4555-8555-555555555555"
	evidenceTaskID  = "66666666-6666-4666-8666-666666666666"
	evidencePlanID  = "77777777-7777-4777-8777-777777777777"
	evidenceAgentID = "88888888-8888-4888-8888-888888888888"
)

var evidenceNow = time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)

// The fixtures keep a record's *landing* instant distinct from the instant it describes, and keep the
// landing instants ordered task < approval < audit < node. That ordering lets one cutoff isolate each
// rule: the collection reads them in that order, so the first record that breaks the window is the
// one under test.
var (
	evidenceTaskFinishedAt   = evidenceNow.Add(-70 * time.Minute)
	evidenceAuditHappenedAt  = evidenceNow.Add(-60 * time.Minute)
	evidenceApprovalLandedAt = evidenceNow.Add(-40 * time.Minute)
	evidenceNodeHeartbeatAt  = evidenceNow.Add(-95 * time.Minute)
	evidenceNodeLandedAt     = evidenceNow.Add(-20 * time.Minute)
)

// evidenceClock is a fixed clock so a snapshot instant is deterministic.
type evidenceClock struct{ now time.Time }

func (c *evidenceClock) Now() domain.Timestamp { return c.now.UTC() }

// evidenceDenials writes authz.denied through the real audit repository.
type evidenceDenials struct {
	store *sqlitestore.Store
	clock *evidenceClock
}

func (d *evidenceDenials) RecordDenial(ctx context.Context, actor app.Actor,
	_ []domain.ResourceScope, reason string) error {
	eventID, err := idgen.UUID()
	if err != nil {
		return err
	}
	now := d.clock.Now()
	_, err = d.store.Audit().AppendAuditEvent(ctx, domain.AuditEvent{
		ID:          eventID,
		OccurredAt:  now,
		RecordedAt:  now,
		Action:      domain.AuditActionAuthorizationDenied,
		Outcome:     contract.AuditOutcomeDenied,
		Actor:       domain.AuditActor{Principal: actor.Principal, PrincipalKind: actor.Principal.Kind},
		Transport:   domain.TransportREST,
		Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile: contract.RedactionProfileStandard, RulesApplied: []contract.RedactionRule{},
			RedactedFields: []string{}, RedactedFieldCount: 0,
		},
		Detail: map[string]any{"reason_code": reason},
	})
	return err
}

// evidenceHarness holds one migrated store, the service and the seeded fixtures.
type evidenceHarness struct {
	store   *sqlitestore.Store
	service *evidence.Service
	audit   *controlplaneaudit.Service
	clock   *evidenceClock
	ctx     context.Context
}

// newEvidenceHarness builds the store, the audit chain, the service and the fixtures.
func newEvidenceHarness(t *testing.T) *evidenceHarness {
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
	clock := &evidenceClock{now: evidenceNow}
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: clock})
	if err != nil {
		t.Fatalf("build audit: %v", err)
	}
	service, err := evidence.New(evidence.Config{
		Store: store, Audit: auditService, Clock: clock,
		Denials: &evidenceDenials{store: store, clock: clock},
	})
	if err != nil {
		t.Fatalf("build evidence service: %v", err)
	}
	h := &evidenceHarness{store: store, service: service, audit: auditService, clock: clock, ctx: ctx}
	h.seed(t)
	return h
}

// seed creates two nodes, one group, and one finished task with its audit trail and a drift row.
func (h *evidenceHarness) seed(t *testing.T) {
	t.Helper()
	ctx := h.ctx
	if err := h.store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: evidenceUserID, Username: "evidence-owner", DisplayName: "Evidence Owner",
		Status: persistence.UserStatusActive, CreatedAt: evidenceNow, UpdatedAt: evidenceNow,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	group, err := domain.NewNodeGroup(evidenceGroupID, "evidence-group", evidenceNow)
	if err != nil {
		t.Fatalf("build group: %v", err)
	}
	if err := h.store.NodeGroups().CreateNodeGroup(ctx, *group); err != nil {
		t.Fatalf("create group: %v", err)
	}
	for _, nodeID := range []domain.NodeID{evidenceNodeID, evidenceOtherID} {
		node, err := domain.NewNode(nodeID, "evidence-"+nodeID[:8], evidenceNow)
		if err != nil {
			t.Fatalf("build node: %v", err)
		}
		if nodeID == evidenceNodeID {
			groupID := domain.NodeGroupID(evidenceGroupID)
			node.NodeGroupID = &groupID
			node.ClockSync = domain.ClockSyncState{Synchronized: true, Confidence: "high"}
			heartbeat := evidenceNodeHeartbeatAt
			node.LastHeartbeatAt = &heartbeat
		}
		if err := node.ApplyTrigger("enrollment_completed", evidenceNow); err != nil {
			t.Fatalf("activate node: %v", err)
		}
		if nodeID == evidenceNodeID {
			// The row itself is written later than the heartbeat it carries, so a test can tell the
			// landing instant from the heartbeat instant. It is set after the trigger because a
			// lifecycle transition stamps its own instant.
			node.UpdatedAt = evidenceNodeLandedAt
		}
		if err := h.store.Nodes().CreateNode(ctx, *node); err != nil {
			t.Fatalf("create node: %v", err)
		}
	}
	// An Agent identity is needed because configuration drift is reported by an Agent, not
	// generated by the Control Plane.
	identity, err := domain.NewAgentIdentity(evidenceAgentID, evidenceNodeID,
		"fingerprint-"+evidenceAgentID[:8], contract.AgentKeyAlgorithmMLDsaX65, evidenceNow)
	if err != nil {
		t.Fatalf("build agent: %v", err)
	}
	if err := h.store.Agents().CreateAgentIdentity(ctx, *identity, evidenceUserID); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", evidenceNow); err != nil {
		t.Fatalf("activate agent: %v", err)
	}
	if err := h.store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("store active agent: %v", err)
	}
	// A plan-bound task that finished before the collection instant.
	h.createTask(t)
	// A configuration fingerprint reported by the Agent for the covered node.
	h.recordDrift(t)
}

// createTask stores one succeeded, plan-bound task and its audit trail.
func (h *evidenceHarness) createTask(t *testing.T) {
	t.Helper()
	ctx := h.ctx
	planID := domain.PlanID(evidencePlanID)
	approvalID := domain.ApprovalID("99999999-9999-4999-8999-999999999999")
	principal := evidencePrincipal(t, domain.PrincipalKindUser, evidenceUserID)
	task, err := domain.NewTask(evidenceTaskID, "package.upgrade", contract.RiskLevelHigh,
		principal, evidenceNow.Add(-2*time.Hour))
	if err != nil {
		t.Fatalf("build task: %v", err)
	}
	task.PlanID = &planID
	task.PlanFingerprint = "sha256:plan-fingerprint"
	task.ApprovalID = &approvalID
	nodeScope, err := domain.NewResourceScope(contract.ScopeTypeNode, evidenceNodeID)
	if err != nil {
		t.Fatalf("build scope: %v", err)
	}
	task.Targets = []domain.ResourceScope{nodeScope}
	// The plan exists and is approved before the task binds to it: since #42 the binding is refused
	// unless the plan is approved, unexpired and unbound.
	plan := evidencePlan(t, planID)
	if err := h.store.Plans().CreatePlan(ctx, *plan, "plan-idempotency-key"); err != nil {
		t.Fatalf("create plan: %v", err)
	}
	if err := h.store.Plans().SetPlanStatus(ctx, planID,
		contract.PlanStatusProposed, contract.PlanStatusApproved); err != nil {
		t.Fatalf("approve plan: %v", err)
	}

	// Create the task while it is still running, then drive it to its terminal state through the
	// real state machine: the row's finished_at is written by SetTaskState, not by the insert.
	expiresAt := evidenceNow.Add(24 * time.Hour)
	task.ExpiresAt = &expiresAt
	for _, trigger := range []string{
		"approval_required", "approval_granted", "agent_claimed", "execution_started",
	} {
		if err := task.ApplyTrigger(trigger, evidenceNow.Add(-time.Hour)); err != nil {
			t.Fatalf("task trigger %q: %v", trigger, err)
		}
	}
	if err := h.store.Tasks().CreateTask(ctx, *task); err != nil {
		t.Fatalf("create task: %v", err)
	}
	if err := task.ApplyTrigger("completed", evidenceTaskFinishedAt); err != nil {
		t.Fatalf("finish task: %v", err)
	}
	if err := h.store.Tasks().SetTaskState(ctx, *task, contract.TaskStatusRunning); err != nil {
		t.Fatalf("persist finished task: %v", err)
	}

	// The approval row the evidence references. It is created pending and then granted through the
	// real lifecycle, so nothing here fabricates a decided approval without the decision.
	requestedAt := evidenceNow.Add(-3 * time.Hour)
	approval, err := domain.NewApproval(approvalID, plan, principal, requestedAt)
	if err != nil {
		t.Fatalf("build approval: %v", err)
	}
	if err := h.store.Plans().CreateApproval(ctx, *approval); err != nil {
		t.Fatalf("create approval: %v", err)
	}
	// A high-risk approval window is 30 minutes, so the decision lands well inside it.
	decidedAt := requestedAt.Add(10 * time.Minute)
	// Decide through the real approval path: a granted approval needs a declared step-up method and
	// a human decider, which is exactly what Issue #25 enforces.
	if err := approval.Decide(domain.DecisionRequest{
		Approve:      true,
		At:           decidedAt,
		Reason:       "reviewed",
		StepUpMethod: contract.StepUpMethodWebauthn,
		StepUpAt:     decidedAt,
	}, plan, principal); err != nil {
		t.Fatalf("decide approval: %v", err)
	}
	// The row lands later than the decision it records: an approval decision can be taken and only
	// then persisted, and the cutoff rule judges the persisted instant.
	if err := h.store.Plans().SetApprovalStatus(ctx, *approval,
		contract.ApprovalStatusPending, evidenceApprovalLandedAt); err != nil {
		t.Fatalf("store granted approval: %v", err)
	}

	// Two audit rows bound to the task, so the interval has a real first and last sequence.
	for _, action := range []string{"task.created", "task.succeeded"} {
		eventID, err := idgen.UUID()
		if err != nil {
			t.Fatalf("generate event id: %v", err)
		}
		taskID := task.ID
		if _, err := h.audit.Record(ctx, domain.AuditEvent{
			ID: eventID, OccurredAt: evidenceAuditHappenedAt, RecordedAt: evidenceAuditHappenedAt,
			Action: action, Outcome: contract.AuditOutcomeSuccess,
			Actor:       domain.AuditActor{Principal: principal, PrincipalKind: principal.Kind},
			TaskID:      &taskID,
			Transport:   domain.TransportInternal,
			Sensitivity: contract.SensitivityInternal,
			Redaction: domain.RedactionRecord{
				Profile: contract.RedactionProfileStandard, RulesApplied: []contract.RedactionRule{},
				RedactedFields: []string{}, RedactedFieldCount: 0,
			},
		}); err != nil {
			t.Fatalf("record audit event: %v", err)
		}
	}
}

// recordDrift reports one configuration fingerprint through the Agent event path, which is what
// writes the #22 projection the evidence service reads.
func (h *evidenceHarness) recordDrift(t *testing.T) {
	t.Helper()
	h.reportDrift(t, "batch-drift-1", "event-drift-1", drift.KindSystemdUnit, "sshd.service",
		[]drift.FieldChange{{
			Field: "exec_start", Change: drift.ChangeModified,
			Before: "/usr/sbin/sshd -D", After: "/usr/sbin/sshd -D -e",
		}}, "sha256:sshd", evidenceNow.Add(-time.Hour))
}

// reportDrift builds one drift change, reports it as an Agent event and lets the Control Plane write
// its projection.
func (h *evidenceHarness) reportDrift(t *testing.T, batchID, eventID string, kind drift.Kind,
	resourceKey string, changes []drift.FieldChange, digest string, occurredAt time.Time) {
	t.Helper()
	change := drift.Change{
		Kind:           kind,
		Key:            resourceKey,
		DisplayName:    resourceKey,
		Type:           drift.ChangeModified,
		Classification: drift.ClassificationUnplanned,
		Fields:         changes,
		DiffDigest:     digest,
	}
	nodeID := domain.NodeID(evidenceNodeID)
	payload, err := encodeDriftPayload(change)
	if err != nil {
		t.Fatalf("encode drift payload: %v", err)
	}
	if _, err := h.store.Telemetry().ApplyEventReport(h.ctx, domain.EventReport{
		BatchID: batchID,
		NodeID:  nodeID,
		AgentID: evidenceAgentID,
		Events: []domain.Event{{
			ID:         eventID,
			Type:       contract.EventTypeConfigDriftDetected,
			Severity:   contract.SeverityWarning,
			OccurredAt: occurredAt,
			NodeID:     &nodeID,
			Source:     "agent_drift",
			Payload:    payload,
		}},
	}, occurredAt); err != nil {
		t.Fatalf("apply drift event: %v", err)
	}
}

// encodeDriftPayload renders the drift change exactly as the Agent reports it.
func encodeDriftPayload(change drift.Change) (map[string]any, error) {
	rendered := change.Payload(1, 5*time.Minute)
	encoded, err := json.Marshal(rendered)
	if err != nil {
		return nil, err
	}
	var payload map[string]any
	if err := json.Unmarshal(encoded, &payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// plan returns a minimal plan the approval can bind to.
func evidencePlan(t *testing.T, planID domain.PlanID) *domain.Plan {
	t.Helper()
	principal := evidencePrincipal(t, domain.PrincipalKindUser, evidenceUserID)
	plan, err := domain.NewPlan(planID, "package.upgrade", contract.RiskLevelHigh,
		"sha256:plan-fingerprint", principal, evidenceNow.Add(-4*time.Hour))
	if err != nil {
		t.Fatalf("build plan: %v", err)
	}
	nodeScope, err := domain.NewResourceScope(contract.ScopeTypeNode, evidenceNodeID)
	if err != nil {
		t.Fatalf("build scope: %v", err)
	}
	plan.Targets = []domain.ResourceScope{nodeScope}
	// The binding precondition is `expires_at > task.created_at`, so the plan must outlive the task
	// it is bound to.
	plan.ExpiresAt = evidenceNow.Add(24 * time.Hour)
	return plan
}

// evidencePrincipal builds one validated principal.
func evidencePrincipal(t *testing.T, kind domain.PrincipalKind, id string) domain.Principal {
	t.Helper()
	principal, err := domain.NewPrincipal(kind, id)
	if err != nil {
		t.Fatalf("NewPrincipal: %v", err)
	}
	return principal
}

// ownerActor is an instance-scoped Owner who may collect and read evidence.
func ownerActor(t *testing.T) app.Actor {
	t.Helper()
	return app.Actor{
		Principal: evidencePrincipal(t, domain.PrincipalKindUser, evidenceUserID),
		Permissions: []domain.Permission{
			domain.PermissionEvidenceRead,
			domain.PermissionEvidenceExport,
		},
		Scopes: []domain.ResourceScope{domain.InstanceScope()},
	}
}

// viewerActor is a node-scoped Viewer: it may read but never export or collect.
func viewerActor(t *testing.T, nodeIDs ...domain.NodeID) app.Actor {
	t.Helper()
	principal, err := domain.NewPrincipal(domain.PrincipalKindUser, evidenceViewer)
	if err != nil {
		t.Fatalf("NewPrincipal: %v", err)
	}
	scopes := make([]domain.ResourceScope, 0, len(nodeIDs))
	for _, nodeID := range nodeIDs {
		scope, err := domain.NewResourceScope(contract.ScopeTypeNode, nodeID)
		if err != nil {
			t.Fatalf("build scope: %v", err)
		}
		scopes = append(scopes, scope)
	}
	return app.Actor{
		Principal:   principal,
		Scopes:      scopes,
		Permissions: []domain.Permission{domain.PermissionEvidenceRead},
	}
}

// collectRequest builds one collection for the seeded task and node.
func collectRequest(t *testing.T) app.EvidenceCollectRequest {
	t.Helper()
	scope, err := domain.NewResourceScope(contract.ScopeTypeNode, evidenceNodeID)
	if err != nil {
		t.Fatalf("build scope: %v", err)
	}
	return app.EvidenceCollectRequest{
		TaskID: evidenceTaskID,
		Scope:  []domain.ResourceScope{scope},
	}
}

// TestEvidenceCollectFreezesACompleteCoreSnapshot covers the happy path end to end: the snapshot is
// frozen, stored, verified and audited, and it carries every required core kind.
func TestEvidenceCollectFreezesACompleteCoreSnapshot(t *testing.T) {
	h := newEvidenceHarness(t)
	snapshot, err := h.service.Collect(h.ctx, ownerActor(t), collectRequest(t))
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if snapshot.ID == "" || snapshot.ContentDigest == "" {
		t.Fatalf("snapshot identity or digest missing: %+v", snapshot)
	}
	if snapshot.TaskID != evidenceTaskID {
		t.Fatalf("task id = %q", snapshot.TaskID)
	}
	if err := snapshot.ValidateCore(); err != nil {
		t.Fatalf("ValidateCore: %v", err)
	}
	// Every core kind the task required is present.
	kinds := make(map[domain.EvidenceKind]bool, len(snapshot.Items))
	for _, item := range snapshot.Items {
		kinds[item.Kind] = true
		if item.SourceID == "" || item.Collector == "" || item.CollectedAt.IsZero() {
			t.Errorf("item %q has no provenance", item.ID)
		}
	}
	for _, kind := range domain.RequiredEvidenceKinds(snapshot) {
		if !kinds[kind] {
			t.Errorf("required core kind %q is missing", kind)
		}
	}
	// The audit interval is a reference, not a copy: it names the chain range that covers the task.
	if snapshot.AuditChain.FirstSequence < 1 || snapshot.AuditChain.LastSequence < snapshot.AuditChain.FirstSequence {
		t.Fatalf("audit interval = %+v", snapshot.AuditChain)
	}
	if snapshot.AuditChain.EventCount != int(snapshot.AuditChain.LastSequence-snapshot.AuditChain.FirstSequence+1) {
		t.Fatalf("audit event count = %d for %d..%d", snapshot.AuditChain.EventCount,
			snapshot.AuditChain.FirstSequence, snapshot.AuditChain.LastSequence)
	}

	// The snapshot is durable and its creation is chained.
	stored, err := h.store.Evidence().GetSnapshot(h.ctx, snapshot.ID)
	if err != nil {
		t.Fatalf("read stored snapshot: %v", err)
	}
	if stored.ContentDigest != snapshot.ContentDigest {
		t.Fatalf("stored digest = %s, want %s", stored.ContentDigest, snapshot.ContentDigest)
	}
	if count := h.countAuditEvents(t, domain.AuditActionEvidenceSnapshotCreated); count != 1 {
		t.Fatalf("evidence.snapshot_created events = %d, want 1", count)
	}
}

// TestEvidenceSnapshotIsWriteOnceAtTheServiceLevel covers the immutability rule through the public
// surface: a second identical collection is a new snapshot, and the first one never changes.
func TestEvidenceSnapshotIsWriteOnceAtTheServiceLevel(t *testing.T) {
	h := newEvidenceHarness(t)
	first, err := h.service.Collect(h.ctx, ownerActor(t), collectRequest(t))
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	second, err := h.service.Collect(h.ctx, ownerActor(t), collectRequest(t))
	if err != nil {
		t.Fatalf("second Collect: %v", err)
	}
	if first.ID == second.ID {
		t.Fatal("re-collecting reused the snapshot id; a snapshot is never overwritten")
	}
	reread, err := h.store.Evidence().GetSnapshot(h.ctx, first.ID)
	if err != nil {
		t.Fatalf("read the first snapshot: %v", err)
	}
	if reread.ContentDigest != first.ContentDigest {
		t.Fatal("the first snapshot changed when a second was collected")
	}
	if len(reread.Items) != len(first.Items) {
		t.Fatal("the first snapshot's items changed when a second was collected")
	}
}

// TestEvidenceSnapshotRejectsACutoffBeforeTheTaskFinished covers the frozen-window rule: evidence
// that landed after the cutoff can never join the snapshot.
func TestEvidenceSnapshotRejectsACutoffBeforeTheTaskFinished(t *testing.T) {
	h := newEvidenceHarness(t)
	request := collectRequest(t)
	// The task finished 70 minutes before the collection instant.
	request.CutoffAt = evidenceNow.Add(-80 * time.Minute)
	if _, err := h.service.Collect(h.ctx, ownerActor(t), request); err == nil {
		t.Fatal("a snapshot with a cutoff before the task finished was accepted")
	}
	if count := h.countAuditEvents(t, domain.AuditActionEvidenceSnapshotCreated); count != 0 {
		t.Fatalf("a refused collection created %d snapshots", count)
	}
	// The refusal is recorded so an operator can see why no evidence exists.
	if count := h.countAuditEvents(t, domain.AuditActionEvidenceSnapshotRejected); count == 0 {
		t.Fatal("a refused collection left no audit record")
	}
}

// TestEvidenceSnapshotVerifiesAndReportsTampering covers the integrity rule through the service.
func TestEvidenceSnapshotVerifiesAndReportsTampering(t *testing.T) {
	h := newEvidenceHarness(t)
	snapshot, err := h.service.Collect(h.ctx, ownerActor(t), collectRequest(t))
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	verified, err := h.service.Verify(h.ctx, ownerActor(t), snapshot.ID)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if verified.ContentDigest != snapshot.ContentDigest {
		t.Fatal("Verify returned a different snapshot")
	}
	if count := h.countAuditEvents(t, domain.AuditActionEvidenceSnapshotVerified); count != 1 {
		t.Fatalf("evidence.snapshot_verified events = %d, want 1", count)
	}

	// Corruption is reported, never repaired: the row is altered behind the service's back.
	if _, err := h.store.Database().Writer().ExecContext(h.ctx, "DROP TRIGGER evidence_items_immutable"); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	if _, err := h.store.Database().Writer().ExecContext(h.ctx,
		"UPDATE evidence_items SET collector = 'tampered' WHERE snapshot_id = ?", snapshot.ID); err != nil {
		t.Fatalf("tamper item: %v", err)
	}
	if _, err := h.service.Get(h.ctx, ownerActor(t), snapshot.ID); err == nil {
		t.Fatal("a tampered snapshot was returned as valid evidence")
	} else {
		authErr, ok := app.AsAuthError(err)
		if !ok || authErr.Status != 500 {
			t.Fatalf("tampered read = %v, want a 500 integrity failure", err)
		}
	}
}

// TestEvidenceDistinctConfigurationRecordsAreNotAConflict covers the false-positive direction of
// the conflict rule: two different configuration records on one node share that node as their
// subject, and treating them as disagreeing sources would report a conflict that does not exist.
//
// The retained-conflict rule itself is proved where it can occur — domain
// TestEvidenceConflictingSourcesAreBothRetained and storage
// TestEvidenceConflictingSourcesAreAllStored — because this collection reads one owning module per
// record and therefore cannot observe two sources for one claim.
func TestEvidenceDistinctConfigurationRecordsAreNotAConflict(t *testing.T) {
	h := newEvidenceHarness(t)
	// A second, different unit on the same node: same subject, different claim.
	h.reportDrift(t, "batch-drift-2", "event-drift-2", drift.KindSystemdUnit, "nginx.service",
		[]drift.FieldChange{{
			Field: "exec_start", Change: drift.ChangeModified,
			Before: "/usr/sbin/nginx", After: "/usr/sbin/nginx -g",
		}}, "sha256:nginx", evidenceNow.Add(-40*time.Minute))

	snapshot, err := h.service.Collect(h.ctx, ownerActor(t), collectRequest(t))
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	fingerprints := 0
	for _, item := range snapshot.Items {
		if item.Kind == domain.EvidenceKindConfigFingerprint {
			fingerprints++
		}
	}
	if fingerprints < 2 {
		t.Fatalf("config fingerprint items = %d, want 2", fingerprints)
	}
	if len(snapshot.Conflicts) != 0 {
		t.Fatalf("two different configuration records were reported as %d conflicting claims",
			len(snapshot.Conflicts))
	}
	if count := h.countAuditEvents(t, domain.AuditActionEvidenceConflictRecorded); count != 0 {
		t.Fatalf("a false conflict produced %d audit records", count)
	}
}

// TestEvidenceCollectRefusesATargetOutsideTheScope covers the write-side half of the authorization
// rule: a request whose coverage is not the task's own targets is refused instead of producing a
// snapshot whose declared scope is narrower than its rows.
//
// Widening is refused for the same reason. A write-once snapshot cannot be narrowed afterwards, so
// an item collected from a node the scope does not name would be permanently readable by anyone the
// scope admitted.
func TestEvidenceCollectRefusesATargetOutsideTheScope(t *testing.T) {
	h := newEvidenceHarness(t)
	outside, err := domain.NewResourceScope(contract.ScopeTypeNode, evidenceOtherID)
	if err != nil {
		t.Fatalf("build scope: %v", err)
	}
	inside, err := domain.NewResourceScope(contract.ScopeTypeNode, evidenceNodeID)
	if err != nil {
		t.Fatalf("build scope: %v", err)
	}

	for name, scope := range map[string][]domain.ResourceScope{
		"a node that is not a task target": {outside},
		"a wider scope than the task":      {inside, outside},
		"only part of the task":            {},
	} {
		request := collectRequest(t)
		request.Scope = scope
		_, err := h.service.Collect(h.ctx, ownerActor(t), request)
		if err == nil {
			t.Errorf("%s: the collection was accepted", name)
			continue
		}
		authErr, ok := app.AsAuthError(err)
		if !ok || authErr.Code != app.AuthCodeValidationFailed {
			t.Errorf("%s: error = %v, want validation_failed", name, err)
		}
	}
	if count := h.countAuditEvents(t, domain.AuditActionEvidenceSnapshotCreated); count != 0 {
		t.Fatalf("a refused collection created %d snapshots", count)
	}
	if count := h.countAuditEvents(t, domain.AuditActionEvidenceSnapshotRejected); count == 0 {
		t.Fatal("a refused collection left no audit record")
	}
}

// TestEvidenceMixedScopeSnapshotIsNotReadable covers the read-side half: a snapshot whose rows name a
// node outside its own scope is refused whole with 403 and an authz.denied record.
//
// The write path makes such a snapshot impossible, so the fixture simulates a row written before that
// guard existed. The read path must not depend on the guard holding: a scope authorizing one node
// while the rows disclosed another is exactly the disclosure a write-once snapshot cannot undo.
func TestEvidenceMixedScopeSnapshotIsNotReadable(t *testing.T) {
	h := newEvidenceHarness(t)
	snapshot, err := h.service.Collect(h.ctx, ownerActor(t), collectRequest(t))
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	h.tamperIntoMixedScope(t, snapshot, domain.NodeID(evidenceOtherID))

	before := h.countAuditEvents(t, domain.AuditActionAuthorizationDenied)
	if _, err := h.service.Get(h.ctx, viewerActor(t, evidenceNodeID), snapshot.ID); err == nil {
		t.Fatal("a mixed-scope snapshot was readable by a caller covering only part of it")
	} else {
		authErr, ok := app.AsAuthError(err)
		if !ok || authErr.Status != 403 {
			t.Fatalf("Get on a mixed-scope snapshot = %v, want a 403", err)
		}
	}
	if h.countAuditEvents(t, domain.AuditActionAuthorizationDenied) <= before {
		t.Fatal("the refusal wrote no authz.denied event")
	}

	// An instance-scoped owner still reads it: the snapshot is not corrupt, only out of reach.
	if _, err := h.service.Get(h.ctx, ownerActor(t), snapshot.ID); err != nil {
		t.Fatalf("an instance-scoped read of the mixed snapshot failed: %v", err)
	}
}

// TestEvidenceMixedScopeSnapshotIsNotListed covers the same rule on the list path, where a silently
// shorter page would claim "this is everything you may see" while withholding part of it.
func TestEvidenceMixedScopeSnapshotIsNotListed(t *testing.T) {
	h := newEvidenceHarness(t)
	snapshot, err := h.service.Collect(h.ctx, ownerActor(t), collectRequest(t))
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	h.tamperIntoMixedScope(t, snapshot, domain.NodeID(evidenceOtherID))

	before := h.countAuditEvents(t, domain.AuditActionAuthorizationDenied)
	_, err = h.service.List(h.ctx, viewerActor(t, evidenceNodeID), app.EvidenceSnapshotFilter{},
		app.PageRequest{})
	if err == nil {
		t.Fatal("a list containing a partly visible snapshot was answered")
	}
	authErr, ok := app.AsAuthError(err)
	if !ok || authErr.Status != 403 {
		t.Fatalf("List with a mixed-scope snapshot = %v, want a 403", err)
	}
	if h.countAuditEvents(t, domain.AuditActionAuthorizationDenied) <= before {
		t.Fatal("the refusal wrote no authz.denied event")
	}
	// The unrestricted owner still lists it.
	result, err := h.service.List(h.ctx, ownerActor(t), app.EvidenceSnapshotFilter{}, app.PageRequest{})
	if err != nil {
		t.Fatalf("an instance-scoped list failed: %v", err)
	}
	if len(result.Items) != 1 {
		t.Fatalf("an instance-scoped list returned %d snapshots, want 1", len(result.Items))
	}
}

// TestEvidenceSnapshotRejectsAnApprovalLandingAfterTheCutoff covers the cutoff rule for the approval
// record: the window is judged by when the row landed, not by the decision instant it carries.
func TestEvidenceSnapshotRejectsAnApprovalLandingAfterTheCutoff(t *testing.T) {
	h := newEvidenceHarness(t)
	request := collectRequest(t)
	// After the decision, before the row landed in the Control Plane.
	request.CutoffAt = evidenceApprovalLandedAt.Add(-time.Minute)
	if !request.CutoffAt.Before(evidenceApprovalLandedAt) {
		t.Fatal("the fixture cutoff does not precede the approval landing instant")
	}
	_, err := h.service.Collect(h.ctx, ownerActor(t), request)
	if err == nil {
		t.Fatal("a snapshot whose approval landed after the cutoff was accepted")
	}
	if count := h.countAuditEvents(t, domain.AuditActionEvidenceSnapshotRejected); count == 0 {
		t.Fatal("the refusal left no audit record")
	}
	// A cutoff after every landing instant is accepted, so the check is not rejecting everything.
	request.CutoffAt = evidenceNodeLandedAt.Add(time.Minute)
	if _, err := h.service.Collect(h.ctx, ownerActor(t), request); err != nil {
		t.Fatalf("a cutoff after the approval landing instant was refused: %v", err)
	}
}

// TestEvidenceSnapshotRejectsANodeUpdatedAfterTheCutoff covers the same rule for the node record: the
// window is judged by the node row's landing instant, not by the heartbeat instant it carries.
func TestEvidenceSnapshotRejectsANodeUpdatedAfterTheCutoff(t *testing.T) {
	h := newEvidenceHarness(t)
	request := collectRequest(t)
	// After the heartbeat, before the node row was last written.
	request.CutoffAt = evidenceNodeLandedAt.Add(-time.Minute)
	if !request.CutoffAt.After(evidenceNodeHeartbeatAt) {
		t.Fatal("the fixture cutoff does not fall between the heartbeat and the node landing instant")
	}
	_, err := h.service.Collect(h.ctx, ownerActor(t), request)
	if err == nil {
		t.Fatal("a snapshot whose node row landed after the cutoff was accepted")
	}
	// A cutoff after the node's landing instant is accepted.
	request.CutoffAt = evidenceNodeLandedAt.Add(time.Minute)
	if _, err := h.service.Collect(h.ctx, ownerActor(t), request); err != nil {
		t.Fatalf("a cutoff after the node landing instant was refused: %v", err)
	}
}

// tamperIntoMixedScope rewrites one stored snapshot so its rows name a second node the scope omits.
//
// The write path refuses such a snapshot, so this simulates a row written before that guard existed.
// The digest and the node index are both rewritten, so the only thing wrong with the row is the
// property under test and the read path cannot dismiss it as ordinary corruption.
func (h *evidenceHarness) tamperIntoMixedScope(t *testing.T, snapshot domain.EvidenceSnapshot,
	extraNode domain.NodeID) {
	t.Helper()
	writer := h.store.Database().Writer()
	for _, trigger := range []string{
		"evidence_items_immutable", "evidence_snapshot_nodes_immutable",
		"evidence_snapshots_immutable",
	} {
		if _, err := writer.ExecContext(h.ctx, "DROP TRIGGER "+trigger); err != nil {
			t.Fatalf("drop trigger %s: %v", trigger, err)
		}
	}

	// Move one node-scoped item onto the extra node.
	target := ""
	mutated := snapshot
	for index, item := range mutated.Items {
		if item.Kind != domain.EvidenceKindNodeStatus {
			continue
		}
		target = item.ID
		node := extraNode
		mutated.Items[index].Subject.NodeID = &node
		break
	}
	if target == "" {
		t.Fatal("the fixture snapshot has no node status item to move")
	}
	if _, err := writer.ExecContext(h.ctx,
		"UPDATE evidence_items SET subject_node_id = ? WHERE snapshot_id = ? AND id = ?",
		extraNode, snapshot.ID, target); err != nil {
		t.Fatalf("move item to the extra node: %v", err)
	}
	if _, err := writer.ExecContext(h.ctx,
		"INSERT INTO evidence_snapshot_nodes (snapshot_id, node_id) VALUES (?, ?)",
		snapshot.ID, extraNode); err != nil {
		t.Fatalf("index the extra node: %v", err)
	}
	// Keep the digest coherent so the row is refused for its scope, not for looking corrupted.
	digest := domain.EvidenceSnapshotDigest(mutated)
	if _, err := writer.ExecContext(h.ctx,
		"UPDATE evidence_snapshots SET content_digest = ? WHERE id = ?", digest, snapshot.ID); err != nil {
		t.Fatalf("update the frozen digest: %v", err)
	}
}

// TestEvidenceReadIsForbiddenAndAudited covers the authorization-negative path: an out-of-scope read
// returns 403 and writes authz.denied.
func TestEvidenceReadIsForbiddenAndAudited(t *testing.T) {
	h := newEvidenceHarness(t)
	snapshot, err := h.service.Collect(h.ctx, ownerActor(t), collectRequest(t))
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	// A Viewer scoped to another node may not read this snapshot.
	_, err = h.service.Get(h.ctx, viewerActor(t, evidenceOtherID), snapshot.ID)
	assertForbidden(t, err)
	denials := h.countAuditEvents(t, domain.AuditActionAuthorizationDenied)
	if denials == 0 {
		t.Fatal("an out-of-scope evidence read wrote no authz.denied event")
	}

	// The same Viewer cannot collect: collection is an export-adjacent action.
	_, err = h.service.Collect(h.ctx, viewerActor(t, evidenceNodeID), collectRequest(t))
	assertForbidden(t, err)
	if h.countAuditEvents(t, domain.AuditActionAuthorizationDenied) <= denials {
		t.Fatal("a refused collection wrote no authz.denied event")
	}

	// In-scope reading still works for the same Viewer.
	if _, err := h.service.Get(h.ctx, viewerActor(t, evidenceNodeID), snapshot.ID); err != nil {
		t.Fatalf("an in-scope read was refused: %v", err)
	}
}

// TestEvidenceListIsScopeFiltered covers the fail-closed list rule.
func TestEvidenceListIsScopeFiltered(t *testing.T) {
	h := newEvidenceHarness(t)
	if _, err := h.service.Collect(h.ctx, ownerActor(t), collectRequest(t)); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	for name, actor := range map[string]app.Actor{
		"owner":        ownerActor(t),
		"in scope":     viewerActor(t, evidenceNodeID),
		"out of scope": viewerActor(t, evidenceOtherID),
	} {
		result, err := h.service.List(h.ctx, actor, app.EvidenceSnapshotFilter{}, app.PageRequest{})
		if err != nil {
			t.Fatalf("%s: List: %v", name, err)
		}
		want := 0
		if name != "out of scope" {
			want = 1
		}
		if len(result.Items) != want {
			t.Errorf("%s: items = %d, want %d", name, len(result.Items), want)
		}
	}
	// An out-of-scope Viewer that filters by the task is refused rather than given an empty page.
	taskID := domain.TaskID(evidenceTaskID)
	if _, err := h.service.List(h.ctx, viewerActor(t, evidenceOtherID),
		app.EvidenceSnapshotFilter{TaskID: &taskID}, app.PageRequest{}); err == nil {
		t.Fatal("a task filter outside the caller's scope was answered")
	}
}

// countAuditEvents counts the chained records for one action.
func (h *evidenceHarness) countAuditEvents(t *testing.T, action string) int {
	t.Helper()
	var count int
	if err := h.store.Database().Reader().QueryRowContext(h.ctx,
		"SELECT COUNT(*) FROM audit_events WHERE action = ?", action).Scan(&count); err != nil {
		t.Fatalf("count audit events: %v", err)
	}
	return count
}

// assertForbidden requires a 403 with the stable permission_denied code.
func assertForbidden(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("the operation was allowed")
	}
	authErr, ok := app.AsAuthError(err)
	if !ok {
		t.Fatalf("error = %v, want an AuthError", err)
	}
	if authErr.Status != 403 {
		t.Fatalf("status = %d, want 403 (%v)", authErr.Status, err)
	}
	if authErr.Code != app.AuthCodePermissionDenied && authErr.Code != app.AuthCodeNotFound {
		t.Fatalf("code = %q, want permission_denied or not_found", authErr.Code)
	}
}
