package integration

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/evidence"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

type recoveryClock struct{ now time.Time }

func (clock *recoveryClock) Now() domain.Timestamp { return clock.now }

func exerciseUnknownRecovery(t *testing.T, c *caseRecorder) {
	ctx := t.Context()
	dir := t.TempDir()
	clock := &recoveryClock{now: time.Now().UTC()}
	var store *sqlitestore.Store
	var engine *tasks.Service
	var recorder *audit.Service
	open := func() {
		if store != nil {
			c.NoError(store.Close(), "stop the task store")
		}
		var err error
		store, err = sqlitestore.New(ctx, sqlitestore.Config{
			Path:             filepath.Join(dir, "controlplane.sqlite"),
			BackupDirectory:  filepath.Join(dir, "backups"),
			RestoreWorkspace: filepath.Join(dir, "restore"),
		})
		c.NoError(err, "open the recovery database")
		_, err = store.Migrate(ctx)
		c.NoError(err, "migrate the recovery database")
		recorder, err = audit.New(audit.Config{Store: store, Clock: clock})
		c.NoError(err, "wire the audit recorder")
		engine, err = tasks.New(tasks.Config{Store: store, Tx: store, ReadTx: store, AuditTx: recorder, Clock: clock})
		c.NoError(err, "wire the durable task engine")
	}
	defer func() {
		if store != nil {
			_ = store.Close()
		}
	}()
	open()

	const (
		userID              = "aaaa0001-1111-4111-8111-aaaaaaaaaaaa"
		nodeID              = "bbbb0002-2222-4222-8222-bbbbbbbbbbbb"
		agentID             = "33333333-3333-4333-8333-333333333333"
		systemdWriterRoleID = "aaaa0003-3333-4333-8333-aaaaaaaaaaaa"
	)
	c.NoError(store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: userID, Username: "recovery-owner", Status: persistence.UserStatusActive,
		CreatedAt: clock.now, UpdatedAt: clock.now,
	}), "seed the synthetic account")
	c.NoError(store.Auth().SetRole(ctx, userID, domain.RoleOperator, userID, clock.now), "grant owner role")
	c.NoError(store.Auth().SetScopes(ctx, userID, []domain.ResourceScope{domain.InstanceScope()}), "grant owner scopes")
	writerRole := domain.CustomRole{
		ID:          systemdWriterRoleID,
		Name:        "recovery-unit-writer",
		Description: "Minimal persistent systemd unit write grant",
		Permissions: []domain.Permission{domain.PermissionSystemdUnitWrite},
		CreatedAt:   clock.now,
		UpdatedAt:   clock.now,
		CreatedBy:   userID,
	}
	c.NoError(store.RBAC().CreateCustomRole(ctx, writerRole), "persist minimal systemd unit write role")
	c.NoError(store.RBAC().SetUserCustomRoles(ctx, userID, []domain.CustomRoleID{writerRole.ID}, userID, clock.now),
		"assign minimal systemd unit write role")
	node, err := domain.NewNode(nodeID, "recovery-node", clock.now)
	c.NoError(err, "create the recovery node")
	c.NoError(node.ApplyTrigger("enrollment_completed", clock.now), "activate the node")
	c.NoError(store.Nodes().CreateNode(ctx, *node), "persist the node")
	identity, err := domain.NewAgentIdentity(agentID, nodeID, "synthetic-recovery-key", contract.AgentKeyAlgorithmMLDsaX65, clock.now)
	c.NoError(err, "create the synthetic Agent")
	c.NoError(identity.ApplyTrigger("enrollment_consumed", clock.now), "activate the Agent")
	identity.Capabilities = []domain.AgentCapability{{Kind: contract.AgentCapabilityKindSystemdLifecycle}}
	c.NoError(store.Agents().CreateAgentIdentity(ctx, *identity, userID), "persist the Agent")
	c.NoError(store.RBAC().SetAgentPermissionGrants(ctx, agentID,
		[]domain.Permission{domain.PermissionSystemdUnitWrite}, userID, clock.now),
		"grant the Agent explicit systemd unit write")
	unitID := resourceid.Unit(nodeID, "nginx.service")
	nodeDomainID := nodeID
	report := domain.InventoryReport{
		BatchID:     "recovery-inventory",
		NodeID:      nodeID,
		AgentID:     agentID,
		CollectedAt: clock.now,
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources: []domain.Resource{
			{
				ID: nodeID, Kind: contract.ResourceKindNode, NodeID: &nodeDomainID,
				DisplayName: "recovery-node", Visibility: contract.ResourceVisibilityActive,
				Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: clock.now},
			},
			{
				ID: unitID, Kind: contract.ResourceKindSystemdUnit, NodeID: &nodeDomainID,
				DisplayName: "nginx.service", Visibility: contract.ResourceVisibilityActive,
				Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: clock.now},
			},
		},
	}
	_, err = store.Telemetry().ApplyInventoryReport(ctx, report, clock.now, domain.RelationshipPolicy{})
	c.NoError(err, "seed the observed systemd unit")
	owner := app.Actor{
		Principal:    domain.Principal{Kind: contract.PrincipalKindUser, ID: userID},
		Role:         domain.RoleOwner,
		Permissions:  domain.PermissionsForRole(domain.RoleOwner),
		Scopes:       []domain.ResourceScope{domain.InstanceScope()},
		StepUpAt:     clock.now,
		StepUpMethod: contract.StepUpMethodTOTP,
		Transport:    domain.TransportREST,
	}
	target := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: nodeID}
	unitTarget := domain.ResourceScope{Type: contract.ScopeTypeResource, ID: unitID}
	ownerID := userID
	agent := app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: agentID},
		OwningUserID:   &ownerID,
		Permissions:    []domain.Permission{domain.PermissionSystemdUnitWrite},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
		GrantsResolved: true,
		Scopes:         []domain.ResourceScope{target},
		Transport:      domain.TransportAgent,
	}
	created, err := engine.CreatePlan(ctx, owner, app.PlanInput{
		TaskType: domain.OperationSystemdRestart,
		Targets:  []domain.ResourceScope{target, unitTarget},
		Steps: []app.PlanStepInput{{
			StepID:     "restart",
			Operation:  domain.OperationSystemdRestart,
			Parameters: map[string]any{domain.OperationParameterResourceID: unitID},
		}},
	})
	c.NoError(err, "create a recovery plan")
	plan := created.Value
	_, err = engine.DecideApproval(ctx, owner, plan.ID, domain.DecisionRequest{Approve: true, ExpectedFingerprint: plan.Fingerprint})
	c.NoError(err, "approve the synthetic restart")
	submit := func() app.IdempotentResult[domain.Task] {
		result, err := engine.SubmitTask(ctx, owner, plan.ID, plan.Fingerprint, "recovery-submit")
		c.NoError(err, "submit the bound plan")
		return result
	}
	taskID := submit().Value.ID
	claim := func() app.TaskClaim {
		result, err := engine.ClaimTask(ctx, agent, app.ClaimInput{
			AgentID:               agentID,
			SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
		})
		c.NoError(err, "poll for work")
		return result
	}
	first := claim()
	c.Require(first.Task != nil && first.Task.ID == taskID && first.Attempt == 1, "expected the first lease")
	running, err := engine.StartExecution(ctx, agent, taskID, first.Attempt)
	c.NoError(err, "start the leased task")
	c.Require(running.Status() == contract.TaskStatusRunning, "task did not start")

	// The synthetic host keeps its receipt separately. Drop the response before
	// the Control Plane learns the outcome. Only the human fixture reads it later.
	receipt := filepath.Join(dir, "synthetic-host-receipt")
	c.NoError(os.WriteFile(receipt, []byte(taskID), 0o600), "record the simulated side effect")
	clock.now = first.LeaseExpiry.Add(time.Second)
	open()
	expired, err := engine.ExpireLeases(ctx, clock.now)
	c.NoError(err, "expire the interrupted attempt after restart")
	c.Require(len(expired) == 1 && expired[0].ID == taskID && expired[0].Status() == contract.TaskStatusUnknown,
		"an interrupted running task must become Unknown")
	checkReplay := func(status contract.TaskStatus) {
		retry := submit()
		c.Require(retry.Replayed && retry.Value.ID == taskID && retry.Value.Status() == status, "plan replay changed the task")
		c.Require(claim().Task == nil, "a retry offered the interrupted operation again")
		attempts, err := store.Tasks().ListTaskAttempts(ctx, taskID)
		c.NoError(err, "read the execution attempts")
		c.Require(len(attempts) == 1 && attempts[0].Attempt == 1, "unexpected second attempt")
	}
	checkReplay(contract.TaskStatusUnknown)
	c.Step("lost the synthetic Agent result, reopened SQLite and expired the running lease into Unknown without re-execution")

	owner.StepUpAt = clock.now
	collector, err := evidence.New(evidence.Config{Store: store, Audit: recorder, Clock: clock})
	c.NoError(err, "wire the evidence collector")
	// Evidence covers the complete node set. The unit remains in the frozen plan.
	snapshot, err := collector.Collect(ctx, owner, app.EvidenceCollectRequest{
		TaskID: taskID, Scope: []domain.ResourceScope{target}, CutoffAt: expired[0].UpdatedAt,
	})
	c.NoError(err, "freeze evidence for the uncertain attempt")
	c.Require(snapshot.ID != "" && snapshot.PlanFingerprint == plan.Fingerprint, "wrong evidence binding")
	for i := 0; i <= domain.MaxAutomaticUnknownChecks; i++ {
		if i == 1 {
			open()
		}
		n, err := engine.SweepUnknownOutcomes(ctx, clock.now)
		c.NoError(err, "run the automatic check")
		want := 1
		if i == domain.MaxAutomaticUnknownChecks {
			want = 0
		}
		c.Require(n == want, "sweep %d recorded %d checks, want %d", i, n, want)
	}
	checkReplay(contract.TaskStatusUnknown)
	c.Step("automatic checks re-read frozen evidence, preserved Unknown and respected the durable budget after another restart")

	// The independent remote observation pass queued one bounded read-only request for the
	// active same-node Agent even after local checks were exhausted. A simulated Agent claims and
	// reports it; the task stays Unknown until a human decision cites a new frozen snapshot.
	observations, err := store.Tasks().ListUnknownObservations(ctx, taskID)
	c.NoError(err, "read queued observations")
	c.Require(len(observations) == 1 && observations[0].Status == domain.ObservationStatusPending,
		"expected one pending observation request, got %+v", observations)
	observationRequest := observations[0]
	claimed, err := engine.ClaimUnknownObservations(ctx, agent, agentID)
	c.NoError(err, "claim the read-only observation")
	c.Require(len(claimed) == 1 && claimed[0].ID == observationRequest.ID &&
		claimed[0].Status == domain.ObservationStatusDispatched, "observation claim = %+v", claimed)
	ack, err := engine.ReportUnknownObservation(ctx, agent, observationRequest.ID, app.ObservationResult{
		RequestID: observationRequest.ID, TaskID: taskID, Attempt: 1,
		PlanFingerprint: plan.Fingerprint, NodeID: nodeID, AgentID: agentID,
		Status: domain.ObservationResultObserved, ObservedAt: clock.now,
		Findings: []domain.ObservationFinding{{
			TargetResourceID: unitID, Kind: "systemd_unit", Found: true,
			State:      map[string]string{"active_state": "active", "unit_file_state": "enabled"},
			ObservedAt: clock.now,
		}},
	})
	c.NoError(err, "report the simulated read-only observation")
	c.Require(ack.Accepted && !ack.Duplicate, "observation result was not stored")
	stillUnknown, err := engine.GetTask(ctx, owner, taskID)
	c.NoError(err, "read task after observation")
	c.Require(stillUnknown.Status() == contract.TaskStatusUnknown, "observation changed the task state")
	collector, err = evidence.New(evidence.Config{Store: store, Audit: recorder, Clock: clock})
	c.NoError(err, "rewire the evidence collector after restart")
	observationSnapshot, err := collector.Collect(ctx, owner, app.EvidenceCollectRequest{
		TaskID: taskID, Scope: []domain.ResourceScope{target}, CutoffAt: clock.now,
	})
	c.NoError(err, "freeze evidence including the observation")
	foundObservation := false
	for _, item := range observationSnapshot.Items {
		if item.Observation != nil {
			c.Require(item.Observation.ObservationID == observationRequest.ID &&
				item.Observation.NodeID == nodeID && item.Observation.Attempt == 1 &&
				len(item.Observation.Findings) == 1 && item.Observation.Findings[0].State["active_state"] == "active",
				"observation evidence item lost its binding")
			foundObservation = true
		}
	}
	c.Require(foundObservation, "new evidence snapshot does not include the completed observation")
	initialSnapshotID := snapshot.ID
	snapshot = observationSnapshot
	c.Step("simulated Agent claimed and reported one bounded read-only observation; a new frozen snapshot preserved it and the task stayed Unknown")

	manual := func(outcome domain.TaskOutcome, reason, key string) domain.Task {
		clock.now = clock.now.Add(time.Second)
		owner.StepUpAt = clock.now
		result, err := engine.ReconcileUnknownIdempotent(ctx, owner, taskID, app.ReconciliationResolution{
			Outcome: outcome, Evidence: snapshot.ID, Note: reason, IdempotencyKey: key,
		})
		c.NoError(err, "append an evidence-backed decision")
		c.Require(!result.Replayed, "first reconciliation was marked replayed")
		return result.Value
	}
	pending := manual(domain.TaskOutcomeUnknown, "The control plane did not receive the result", "reconcile-unresolved-1")
	c.Require(pending.Status() == contract.TaskStatusUnknown && pending.FinishedAt == nil, "unresolved decision finished the task")
	data, err := os.ReadFile(receipt)
	c.NoError(err, "inspect the independent simulated host receipt")
	c.Require(string(data) == taskID, "the synthetic host receipt does not match the task")
	confirmed := manual(domain.TaskOutcomeSucceeded, "Reviewer matched the simulated host receipt to this task", "reconcile-confirmed-1")
	c.Require(confirmed.Status() == contract.TaskStatusSucceeded && confirmed.FinishedAt != nil, "confirmation did not close the task")
	// A retry with the same key and body replays the decision instead of appending a correction.
	clock.now = clock.now.Add(time.Second)
	owner.StepUpAt = clock.now
	replayed, err := engine.ReconcileUnknownIdempotent(ctx, owner, taskID, app.ReconciliationResolution{
		Outcome: domain.TaskOutcomeSucceeded, Evidence: snapshot.ID,
		Note: "Reviewer matched the simulated host receipt to this task", IdempotencyKey: "reconcile-confirmed-1",
	})
	c.NoError(err, "replay the confirmed reconciliation")
	c.Require(replayed.Replayed && replayed.Value.Status() == contract.TaskStatusSucceeded, "idempotent replay was not recognized")
	_, err = engine.ReconcileUnknownIdempotent(ctx, owner, taskID, app.ReconciliationResolution{
		Outcome: domain.TaskOutcomeFailed, Evidence: snapshot.ID,
		Note: "different content", IdempotencyKey: "reconcile-confirmed-1",
	})
	var conflict *app.AuthError
	c.Require(errors.As(err, &conflict) && conflict.Code == app.AuthCodeIdempotencyConflict,
		"idempotency key reuse with different content = %v, want idempotency_conflict", err)
	history, err := engine.ListReconciliations(ctx, owner, taskID)
	c.NoError(err, "read reconciliation history")
	c.Require(len(history) == domain.MaxAutomaticUnknownChecks+2 &&
		history[len(history)-1].IdempotencyKey == "reconcile-confirmed-1",
		"reconciliation history lost decisions or idempotency metadata")
	agentActor := app.Actor{Principal: domain.Principal{Kind: contract.PrincipalKindAgent, ID: agentID},
		Permissions: []domain.Permission{domain.PermissionTasksRead}, Scopes: []domain.ResourceScope{target}}
	if _, err := engine.ListReconciliations(ctx, agentActor, taskID); err == nil {
		c.Fail("Agent principal read human reconciliation history")
	}
	open()
	checkReplay(contract.TaskStatusSucceeded)
	records, err := store.Tasks().ListReconciliations(ctx, taskID)
	c.NoError(err, "read the decision ledger")
	c.Require(len(records) == domain.MaxAutomaticUnknownChecks+2, "unexpected decision count")
	page, err := store.Audit().ListAuditEvents(ctx, persistence.AuditEventFilter{TaskID: &taskID}, persistence.Page{Limit: 100})
	c.NoError(err, "read recovery audits")
	for i, record := range records {
		action, kind := domain.AuditActionTaskUnknownChecked, "automatic"
		decision, outcome := domain.ReconciliationUnresolved, contract.AuditOutcomeUnknown
		if i >= domain.MaxAutomaticUnknownChecks {
			action, kind = domain.AuditActionTaskReconciled, "manual"
		}
		if i == len(records)-1 {
			decision, outcome = domain.ReconciliationConfirmedApplied, contract.AuditOutcomeSuccess
		}
		wantEvidence := snapshot.ID
		if i < domain.MaxAutomaticUnknownChecks {
			wantEvidence = initialSnapshotID
		}
		c.Require(record.Kind == kind && record.Decision == decision && record.Attempt == 1 &&
			record.EvidenceSnapshotID == wantEvidence, "wrong decision or evidence binding at index %d", i)
		matches := 0
		for _, event := range page.Items {
			if event.Action == action && event.Outcome == outcome && event.Detail["reconciliation_id"] == record.ID &&
				event.Detail["evidence_snapshot_id"] == wantEvidence {
				matches++
			}
		}
		c.Require(matches == 1, "decision %d has %d matching audits", i, matches)
	}
	c.Step("manual review kept the result unresolved until a simulated receipt was checked, then persisted one decision trail and one attempt")
}
