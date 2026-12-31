package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/resourcegraph"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// driftClock fixes one instant so approval, step-up and audit windows are deterministic.
type driftClock struct{ now time.Time }

func (c driftClock) Now() domain.Timestamp { return c.now.UTC() }

// exerciseApprovalDrift covers Issue #154: a related graph change after approval
// atomically invalidates the unbound plan and revokes its grant, while unrelated
// changes, new plan versions and other targets keep the right separation.
func exerciseApprovalDrift(t *testing.T, c *caseRecorder) {
	ctx := context.Background()
	directory := t.TempDir()
	path := filepath.Join(directory, "controlplane.sqlite")
	now := time.Now().UTC()
	clock := driftClock{now: now}
	const (
		operatorID = "11111111-1111-4111-8111-111111111111"
		ownerID    = "22222222-2222-4222-8222-222222222222"
		nodeID     = "33333333-3333-4333-8333-333333333333"
		agentID    = "44444444-4444-4444-8444-444444444444"
	)
	const (
		containerA domain.ResourceID = "drift-container-a"
		containerB domain.ResourceID = "drift-container-b"
		containerC domain.ResourceID = "drift-container-c"
		unit1      domain.ResourceID = "29000000-0000-4000-8000-000000000001"
		unit2      domain.ResourceID = "29000000-0000-4000-8000-000000000002"
		unit3      domain.ResourceID = "29000000-0000-4000-8000-000000000003"
		unit4      domain.ResourceID = "29000000-0000-4000-8000-000000000004"
		unit5      domain.ResourceID = "29000000-0000-4000-8000-000000000005"
	)

	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             path,
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	c.NoError(err, "open temporary SQLite store")
	defer func() { _ = store.Close() }()
	_, err = store.Migrate(ctx)
	c.NoError(err, "migrate temporary SQLite store")
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: clock})
	c.NoError(err, "build audit service")
	graph, err := resourcegraph.New(resourcegraph.Config{Store: store, Clock: clock})
	c.NoError(err, "build impact analysis")
	engine, err := tasks.New(tasks.Config{Store: store, AuditTx: auditService, Tx: store, ReadTx: store, Impact: graph, Clock: clock})
	c.NoError(err, "build task service")

	for _, account := range []persistence.UserAccount{
		{ID: operatorID, Username: "drift-operator", DisplayName: "Drift Operator", Status: persistence.UserStatusActive, CreatedAt: now, UpdatedAt: now},
		{ID: ownerID, Username: "drift-owner", DisplayName: "Drift Owner", Status: persistence.UserStatusActive, CreatedAt: now, UpdatedAt: now},
	} {
		c.NoError(store.Users().CreateUser(ctx, account), "seed synthetic account")
	}
	c.NoError(store.Auth().SetRole(ctx, operatorID, domain.RoleOperator, ownerID, now), "persist submitter role")
	c.NoError(store.Auth().SetScopes(ctx, operatorID, []domain.ResourceScope{domain.InstanceScope()}), "persist submitter scope")
	writerRole := domain.CustomRole{
		ID:          "dddd0004-4444-4444-8444-dddddddddddd",
		Name:        "drift-unit-writer",
		Description: "Minimal persistent systemd unit write grant",
		Permissions: []domain.Permission{domain.PermissionSystemdUnitWrite},
		CreatedAt:   now,
		UpdatedAt:   now,
		CreatedBy:   ownerID,
	}
	c.NoError(store.RBAC().CreateCustomRole(ctx, writerRole), "persist minimal systemd unit write role")
	c.NoError(store.RBAC().SetUserCustomRoles(ctx, operatorID, []domain.CustomRoleID{writerRole.ID}, ownerID, now),
		"assign minimal systemd unit write role")
	node, err := domain.NewNode(nodeID, "drift-node", now)
	c.NoError(err, "build node")
	c.NoError(node.ApplyTrigger("enrollment_completed", now), "activate node")
	c.NoError(store.Nodes().CreateNode(ctx, *node), "store node")
	identity, err := domain.NewAgentIdentity(agentID, nodeID, "drift-agent-key", contract.AgentKeyAlgorithmMLDsaX65, now)
	c.NoError(err, "build agent identity")
	c.NoError(identity.ApplyTrigger("enrollment_consumed", now), "activate agent identity")
	identity.Capabilities = []domain.AgentCapability{{Kind: contract.AgentCapabilityKindInventory}}
	c.NoError(store.Agents().CreateAgentIdentity(ctx, *identity, operatorID), "store agent identity")

	makeResource := func(id domain.ResourceID, kind domain.ResourceKind) domain.Resource {
		owner := nodeID
		return domain.Resource{ID: id, Kind: kind, NodeID: &owner, DisplayName: string(kind) + " " + id, Visibility: contract.ResourceVisibilityActive, Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: now}}
	}
	resources := []domain.Resource{
		makeResource(nodeID, contract.ResourceKindNode), makeResource(containerA, contract.ResourceKindContainer),
		makeResource(containerB, contract.ResourceKindContainer),
		makeResource(containerC, contract.ResourceKindContainer),
		makeResource(unit1, contract.ResourceKindSystemdUnit),
		makeResource(unit2, contract.ResourceKindSystemdUnit),
		makeResource(unit3, contract.ResourceKindSystemdUnit),
		makeResource(unit4, contract.ResourceKindSystemdUnit),
		makeResource(unit5, contract.ResourceKindSystemdUnit),
	}
	report := domain.InventoryReport{
		BatchID:     "drift-graph-seed",
		NodeID:      nodeID,
		AgentID:     agentID,
		CollectedAt: now,
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources:   resources,
	}
	_, err = store.Telemetry().ApplyInventoryReport(ctx, report, now, domain.RelationshipPolicy{})
	c.NoError(err, "seed inventory resources")

	operator := app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: operatorID, DisplayName: "Drift Operator"},
		Role:        domain.RoleOperator,
		Permissions: domain.EffectivePermissions(domain.RoleOperator, writerRole.Permissions),
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
		Transport:   domain.TransportREST,
	}
	owner := app.Actor{
		Principal:    domain.Principal{Kind: contract.PrincipalKindUser, ID: ownerID, DisplayName: "Drift Owner"},
		Role:         domain.RoleOwner,
		Scopes:       []domain.ResourceScope{domain.InstanceScope()},
		StepUpMethod: contract.StepUpMethodTOTP,
		StepUpAt:     now,
		Transport:    domain.TransportREST,
	}
	nodeTarget := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: nodeID}
	allUnits := []domain.ResourceID{unit1, unit2, unit3, unit4, unit5}
	reorderedUnits := []domain.ResourceID{unit5, unit4, unit3, unit2, unit1}
	restartPlanInput := func(key string, units []domain.ResourceID) app.PlanInput {
		targets := make([]domain.ResourceScope, 0, len(units)+1)
		targets = append(targets, nodeTarget)
		steps := make([]app.PlanStepInput, 0, len(units))
		for index, unit := range units {
			targets = append(targets, domain.ResourceScope{Type: contract.ScopeTypeResource, ID: unit})
			dependsOn := []string{}
			if index > 0 {
				dependsOn = []string{fmt.Sprintf("restart-%d", index)}
			}
			steps = append(steps, app.PlanStepInput{
				StepID:     fmt.Sprintf("restart-%d", index+1),
				Operation:  domain.OperationSystemdRestart,
				DependsOn:  dependsOn,
				Parameters: map[string]any{domain.OperationParameterResourceID: unit},
			})
		}
		return app.PlanInput{
			TaskType:       domain.OperationSystemdRestart,
			Targets:        targets,
			Steps:          steps,
			IdempotencyKey: key,
		}
	}
	requireCode := func(err error, code, what string) {
		authErr, ok := app.AsAuthError(err)
		c.Require(ok && authErr.Code == code, "%s: got %v, want %s", what, err, code)
	}
	observe := func(from, to domain.ResourceID, kind contract.RelationshipType, source contract.RelationshipSource, visibility contract.ResourceVisibility, confirmedBy string) {
		obs := domain.RelationshipObservation{FromResourceID: from, ToResourceID: to, Type: kind, Source: source, Visibility: visibility, ObservedAt: now, ConfirmedBy: confirmedBy}
		_, err := store.ResourceGraph().ApplyRelationships(ctx, []domain.RelationshipObservation{obs}, now)
		c.NoError(err, "apply relationship observation")
	}
	eventsFor := func(id domain.PlanID) []domain.AuditEvent {
		page, err := store.Audit().ListAuditEvents(ctx, persistence.AuditEventFilter{}, persistence.Page{Limit: 500})
		c.NoError(err, "read audit chain")
		events := make([]domain.AuditEvent, 0, 16)
		for _, event := range page.Items {
			if event.PlanID != nil && *event.PlanID == id {
				events = append(events, event)
			}
		}
		return events
	}

	created, err := engine.CreatePlan(ctx, operator, restartPlanInput("drift-main-plan", allUnits))
	c.NoError(err, "create main high-risk plan")
	mainPlan := created.Value
	c.Require(mainPlan.Risk == contract.RiskLevelHigh && mainPlan.RequiresApproval && mainPlan.ApprovalID != nil, "main plan risk=%q requiresApproval=%v approval=%v", mainPlan.Risk, mainPlan.RequiresApproval, mainPlan.ApprovalID != nil)
	c.Require(mainPlan.ImpactProvenance.Source == domain.PlanImpactSourceGraph, "impact source = %q, want graph", mainPlan.ImpactProvenance.Source)
	c.Step("created a high-risk plan whose frozen impact came from the resource graph")
	approval, err := engine.DecideApproval(ctx, owner, mainPlan.ID, domain.DecisionRequest{Approve: true, ExpectedFingerprint: mainPlan.Fingerprint, Reason: "synthetic approval with TOTP step-up"})
	c.NoError(err, "approve main plan with TOTP step-up")
	c.Require(approval.Status() == contract.ApprovalStatusGranted, "approval status = %q, want granted", approval.Status())
	c.Step("granted the approval with synthetic TOTP evidence")

	observe(unit1, containerA, contract.RelationshipTypeContains, contract.RelationshipSourceAgentDiscovery, contract.ResourceVisibilityUnverified, "")
	_, err = engine.SubmitTask(ctx, operator, mainPlan.ID, mainPlan.Fingerprint, "drift-main-submit")
	requireCode(err, app.AuthCodePreconditionFailed, "submit after related dependency")
	c.Step("submission after the related graph change returned precondition_failed")

	_, err = store.Tasks().FindTaskByPlan(ctx, mainPlan.ID)
	c.Require(errors.Is(err, persistence.ErrNotFound), "a drifted plan must not create a task: %v", err)
	storedPlan, err := store.Plans().GetPlan(ctx, mainPlan.ID)
	c.NoError(err, "read invalidated plan")
	c.Require(storedPlan.Status == contract.PlanStatusInvalidated, "drifted plan status = %q, want invalidated", storedPlan.Status)
	storedApproval, err := store.Plans().GetApproval(ctx, approval.ID)
	c.NoError(err, "read revoked approval")
	c.Require(storedApproval.Status == contract.ApprovalStatusRevoked, "drifted approval status = %q, want revoked", storedApproval.Status)
	hasRefusal, hasRevocation, hasInvalidation := false, false, false
	for _, event := range eventsFor(mainPlan.ID) {
		detail, err := json.Marshal(event.Detail)
		c.NoError(err, "read audit detail")
		for _, unit := range allUnits {
			c.Require(!strings.Contains(string(detail), unit), "audit disclosed a plan parameter")
		}
		driftReason := event.Detail["reason_code"] == "impact_snapshot_drift" &&
			event.Detail["approval_id"] == approval.ID && event.Detail["plan_fingerprint"] == mainPlan.Fingerprint
		switch event.Action {
		case domain.AuditActionPlanExecutionRefused:
			hasRefusal = hasRefusal || (driftReason && event.Outcome == contract.AuditOutcomeDenied)
		case domain.AuditActionApprovalRevoked:
			hasRevocation = hasRevocation || (driftReason && event.Outcome == contract.AuditOutcomeSuccess)
		case domain.AuditActionPlanInvalidated:
			hasInvalidation = hasInvalidation || (driftReason && event.Outcome == contract.AuditOutcomeSuccess)
		}
	}
	c.Require(hasRefusal && hasRevocation && hasInvalidation, "missing drift audits: refusal=%v revocation=%v invalidation=%v", hasRefusal, hasRevocation, hasInvalidation)
	c.Step("invalidated the plan, revoked the approval, and recorded refusal, revocation and invalidation audits")

	observe(unit1, containerA, contract.RelationshipTypeContains, contract.RelationshipSourceAdmin, contract.ResourceVisibilityRemoved, ownerID)
	provenance := mainPlan.ImpactProvenance
	restored, err := graph.VerifyImpactComplete(ctx, operator, app.ImpactRequest{
		Targets: provenance.Seeds,
		Depth:   provenance.Depth,
		Types:   provenance.Types,
	})
	c.NoError(err, "check restored graph")
	c.Require(domain.ImpactSnapshotDigest(restored) == provenance.GraphVersion, "original graph impact was not restored")
	_, err = engine.SubmitTask(ctx, operator, mainPlan.ID, mainPlan.Fingerprint, "drift-restored-submit")
	requireCode(err, app.AuthCodePlanNotExecutable, "submit after restoring graph")
	_, err = store.Tasks().FindTaskByPlan(ctx, mainPlan.ID)
	c.Require(errors.Is(err, persistence.ErrNotFound), "restored graph must not create a task: %v", err)
	_, err = engine.DecideApproval(ctx, owner, mainPlan.ID, domain.DecisionRequest{Approve: true})
	requireCode(err, app.AuthCodeStateTransitionRejected, "re-approve a revoked plan")
	c.Step("restored the graph; the old approval stayed revoked and could not execute")

	created, err = engine.CreatePlan(ctx, operator, restartPlanInput("drift-unrelated-plan", []domain.ResourceID{unit1}))
	c.NoError(err, "create plan for unrelated graph change")
	unrelatedPlan := created.Value
	_, err = engine.DecideApproval(ctx, owner, unrelatedPlan.ID, domain.DecisionRequest{Approve: true, ExpectedFingerprint: unrelatedPlan.Fingerprint})
	c.NoError(err, "approve plan for unrelated graph change")
	observe(containerB, containerC, contract.RelationshipTypeDependsOn, contract.RelationshipSourceAgentDiscovery, contract.ResourceVisibilityUnverified, "")
	submitted, err := engine.SubmitTask(ctx, operator, unrelatedPlan.ID, unrelatedPlan.Fingerprint, "drift-unrelated-submit")
	c.NoError(err, "submit after an unrelated graph change")
	c.Require(submitted.Value.PlanID != nil && *submitted.Value.PlanID == unrelatedPlan.ID, "task is not bound to the submitted plan")
	storedUnrelatedApproval, err := store.Plans().GetApprovalForPlan(ctx, unrelatedPlan.ID)
	c.NoError(err, "read approval after unrelated change")
	c.Require(storedUnrelatedApproval.Status == contract.ApprovalStatusGranted, "unrelated change revoked the approval: %q", storedUnrelatedApproval.Status)
	c.Step("an unrelated graph relationship did not block the approved plan from submitting")

	created, err = engine.CreatePlan(ctx, operator, restartPlanInput("drift-param-old", allUnits))
	c.NoError(err, "create first parameter version")
	oldParamPlan := created.Value
	oldParamApproval, err := engine.DecideApproval(ctx, owner, oldParamPlan.ID, domain.DecisionRequest{Approve: true, ExpectedFingerprint: oldParamPlan.Fingerprint})
	c.NoError(err, "approve first parameter version")
	created, err = engine.CreatePlan(ctx, operator, restartPlanInput("drift-param-new", reorderedUnits))
	c.NoError(err, "create changed parameter version")
	newParamPlan := created.Value
	bound, err := store.Plans().GetPlan(ctx, unrelatedPlan.ID)
	c.NoError(err, "read bound plan after supersession")
	c.Require(bound.TaskID != nil && *bound.TaskID == submitted.Value.ID, "supersession changed the bound task")
	grant, err := store.Plans().GetApprovalForPlan(ctx, bound.ID)
	c.NoError(err, "read bound approval after supersession")
	c.Require(grant.Status == contract.ApprovalStatusGranted, "supersession revoked the bound approval")
	hasTaskAudit := false
	for _, event := range eventsFor(bound.ID) {
		if event.Action == domain.AuditActionTaskCreated && event.TaskID != nil && *event.TaskID == submitted.Value.ID {
			hasTaskAudit = true
		}
	}
	c.Require(hasTaskAudit, "missing task creation audit for bound plan")
	c.Require(newParamPlan.ID != oldParamPlan.ID && newParamPlan.Fingerprint != oldParamPlan.Fingerprint, "parameter change must create a new plan with a new fingerprint")
	c.Require(oldParamPlan.TargetKey == newParamPlan.TargetKey, "reordered bindings must keep the same target set")
	c.Require(oldParamPlan.Steps[0].ParametersHash != newParamPlan.Steps[0].ParametersHash, "parameter change must rebind the first step")
	storedOld, err := store.Plans().GetPlan(ctx, oldParamPlan.ID)
	c.NoError(err, "read superseded plan")
	c.Require(storedOld.Status == contract.PlanStatusInvalidated && storedOld.SupersededBy != nil && *storedOld.SupersededBy == newParamPlan.ID, "superseded plan status=%q successor=%v", storedOld.Status, storedOld.SupersededBy)
	storedOldApproval, err := store.Plans().GetApproval(ctx, oldParamApproval.ID)
	c.NoError(err, "read superseded approval")
	c.Require(storedOldApproval.Status == contract.ApprovalStatusRevoked, "superseded approval status = %q, want revoked", storedOldApproval.Status)
	hasSupersededAudit, hasSupersededRevocation := false, false
	for _, event := range eventsFor(oldParamPlan.ID) {
		if event.Action == domain.AuditActionPlanSuperseded {
			hasSupersededAudit = true
		}
		if event.Action == domain.AuditActionApprovalRevoked && event.Detail["reason_code"] == "plan_superseded" {
			hasSupersededRevocation = true
		}
	}
	c.Require(hasSupersededAudit && hasSupersededRevocation, "missing supersession audits: superseded=%v revoked=%v", hasSupersededAudit, hasSupersededRevocation)
	_, err = engine.SubmitTask(ctx, operator, oldParamPlan.ID, oldParamPlan.Fingerprint, "drift-old-version-submit")
	requireCode(err, app.AuthCodePlanNotExecutable, "submit superseded version")
	_, err = engine.DecideApproval(ctx, owner, newParamPlan.ID, domain.DecisionRequest{Approve: true, ExpectedFingerprint: oldParamPlan.Fingerprint})
	requireCode(err, app.AuthCodePlanFingerprintMismatch, "approve new version with old fingerprint")
	_, err = engine.SubmitTask(ctx, operator, newParamPlan.ID, oldParamPlan.Fingerprint, "drift-new-version-old-fp")
	requireCode(err, app.AuthCodePlanFingerprintMismatch, "submit new version with old fingerprint")
	c.Step("a parameter change produced a new plan version and revoked the superseded approval")

	created, err = engine.CreatePlan(ctx, operator, restartPlanInput("drift-target-b", []domain.ResourceID{unit2}))
	c.NoError(err, "create plan for a different target")
	targetPlan := created.Value
	c.Require(targetPlan.Fingerprint != oldParamPlan.Fingerprint, "a different target reused the old fingerprint")
	_, err = engine.DecideApproval(ctx, owner, targetPlan.ID, domain.DecisionRequest{Approve: true, ExpectedFingerprint: oldParamPlan.Fingerprint})
	requireCode(err, app.AuthCodePlanFingerprintMismatch, "approve different target with old fingerprint")
	_, err = engine.SubmitTask(ctx, operator, targetPlan.ID, oldParamPlan.Fingerprint, "drift-target-old-fp")
	requireCode(err, app.AuthCodePlanFingerprintMismatch, "submit different target with old fingerprint")
	_, err = store.Tasks().FindTaskByPlan(ctx, targetPlan.ID)
	c.Require(errors.Is(err, persistence.ErrNotFound), "reused fingerprint created a task: %v", err)
	storedTarget, err := store.Plans().GetPlan(ctx, targetPlan.ID)
	c.NoError(err, "read plan after old fingerprint rejection")
	c.Require(storedTarget.Status == contract.PlanStatusProposed, "wrong fingerprint changed plan status to %q", storedTarget.Status)
	c.Step("a different target produced a distinct fingerprint and rejected the old fingerprint")
}
