package tasks_test

import (
	"context"
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Frozen impact scope regression (Issue #290).
//
// The plan's direct node target is visible to the caller, but every resource referenced by the
// frozen impact snapshot must also be visible. A hidden indirect resource, path entry or blocked
// relationship endpoint must deny reading, deciding and submitting the plan without deciding the
// approval or binding a task.

const (
	frozenImpactVisibleIndirect domain.ResourceID = "frozen-impact-visible-indirect"
	frozenImpactVisiblePath     domain.ResourceID = "frozen-impact-visible-path"
	frozenImpactHiddenIndirect  domain.ResourceID = "frozen-impact-hidden-indirect"
	frozenImpactHiddenPath      domain.ResourceID = "frozen-impact-hidden-path"
	frozenImpactHiddenFrom      domain.ResourceID = "frozen-impact-hidden-from"
	frozenImpactHiddenTo        domain.ResourceID = "frozen-impact-hidden-to"
)

func TestFrozenImpactScopeEnforcement(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		key      string
		snapshot domain.ImpactSnapshot
	}{
		{
			name: "indirect resource on another node",
			key:  "hidden-indirect",
			snapshot: domain.ImpactSnapshot{
				DirectlyChanged: frozenImpactDirect(),
				IndirectlyAffected: []domain.ImpactedResource{{
					ResourceID: frozenImpactHiddenIndirect,
					Kind:       contract.ResourceKindSystemdUnit,
					Confidence: contract.ImpactConfidenceActive,
				}},
			},
		},
		{
			name: "path resource on another node",
			key:  "hidden-path",
			snapshot: domain.ImpactSnapshot{
				DirectlyChanged: frozenImpactDirect(),
				IndirectlyAffected: []domain.ImpactedResource{{
					ResourceID: frozenImpactVisibleIndirect,
					Kind:       contract.ResourceKindSystemdUnit,
					Confidence: contract.ImpactConfidenceActive,
					Path:       []domain.ResourceID{frozenImpactHiddenPath, frozenImpactVisibleIndirect},
				}},
			},
		},
		{
			name: "blocked relationship source on another node",
			key:  "hidden-blocked-source",
			snapshot: domain.ImpactSnapshot{
				DirectlyChanged: frozenImpactDirect(),
				BlockedRelationships: []domain.ResourceRelationship{{
					FromResourceID:   frozenImpactHiddenFrom,
					ToResourceID:     testSystemdResource,
					RelationshipType: contract.RelationshipTypeDependsOn,
					Visibility:       contract.ResourceVisibilityUnverified,
					Source:           contract.RelationshipSourceAgentDiscovery,
				}},
			},
		},
		{
			name: "blocked relationship target on another node",
			key:  "hidden-blocked-target",
			snapshot: domain.ImpactSnapshot{
				DirectlyChanged: frozenImpactDirect(),
				BlockedRelationships: []domain.ResourceRelationship{{
					FromResourceID:   testSystemdResource,
					ToResourceID:     frozenImpactHiddenTo,
					RelationshipType: contract.RelationshipTypeDependsOn,
					Visibility:       contract.ResourceVisibilityUnverified,
					Source:           contract.RelationshipSourceAgentDiscovery,
				}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			h := newHarness(t)
			seedFrozenImpactResources(t, h)
			plan := createFrozenImpactPlan(t, h, tc.key, tc.snapshot)
			reader := frozenImpactReader()
			approver := frozenImpactApprover()

			if _, err := h.engine.GetPlan(ctx, reader, plan.ID); !isPermissionDenied(err) {
				t.Fatalf("GetPlan hidden frozen impact = %v, want permission_denied", err)
			}
			requireFrozenImpactPending(t, h, plan.ID)

			if _, err := h.engine.DecideApproval(ctx, approver, plan.ID, domain.DecisionRequest{
				Approve:             true,
				ExpectedFingerprint: plan.Fingerprint,
			}); !isPermissionDenied(err) {
				t.Fatalf("DecideApproval hidden frozen impact = %v, want permission_denied", err)
			}
			requireFrozenImpactPending(t, h, plan.ID)

			if _, err := h.engine.DecideApproval(ctx, planApprover(testNow), plan.ID,
				domain.DecisionRequest{Approve: true, ExpectedFingerprint: plan.Fingerprint}); err != nil {
				t.Fatalf("approve with instance scope: %v", err)
			}
			if _, err := h.engine.RevokeApproval(ctx, approver, plan.ID, "hidden impact"); !isPermissionDenied(err) {
				t.Fatalf("revoke hidden impact: %v", err)
			}
			if _, err := h.engine.GrantEmergencyOverride(ctx, approver, plan.ID, domain.EmergencyOverride{}); !isPermissionDenied(err) {
				t.Fatalf("override hidden impact: %v", err)
			}
			result, err := h.engine.SubmitTask(ctx, reader, plan.ID, plan.Fingerprint, "frozen-impact-"+tc.key)
			if !isPermissionDenied(err) || result.Value.ID != "" || result.Replayed {
				t.Fatalf("SubmitTask hidden frozen impact = %+v, %v; want permission_denied", result, err)
			}
			requireFrozenImpactApprovedUnbound(t, h, plan.ID)
		})
	}

	t.Run("visible frozen impact", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		h := newHarness(t)
		seedFrozenImpactResources(t, h)
		plan := createFrozenImpactPlan(t, h, "visible", domain.ImpactSnapshot{
			DirectlyChanged: frozenImpactDirect(),
			IndirectlyAffected: []domain.ImpactedResource{{
				ResourceID: frozenImpactVisibleIndirect,
				Kind:       contract.ResourceKindSystemdUnit,
				Confidence: contract.ImpactConfidenceActive,
				Path:       []domain.ResourceID{frozenImpactVisiblePath, frozenImpactVisibleIndirect},
			}},
		})
		reader := frozenImpactReader()
		approver := frozenImpactApprover()
		if !reader.Can(domain.PermissionGraphRead) || !reader.Can(domain.PermissionResourcesRead) ||
			!approver.Can(domain.PermissionGraphRead) || !approver.Can(domain.PermissionResourcesRead) {
			t.Fatal("frozen impact actors must hold graph.read and resources.read")
		}

		for _, missing := range []domain.Permission{domain.PermissionGraphRead, domain.PermissionResourcesRead} {
			restricted := reader
			restricted.Permissions = nil
			for _, permission := range reader.Permissions {
				if permission != missing {
					restricted.Permissions = append(restricted.Permissions, permission)
				}
			}
			if _, err := h.engine.GetPlan(ctx, restricted, plan.ID); !isPermissionDenied(err) {
				t.Fatalf("read without %s: %v", missing, err)
			}
		}
		stored, err := h.engine.GetPlan(ctx, reader, plan.ID)
		if err != nil || stored.ID != plan.ID {
			t.Fatalf("GetPlan visible frozen impact = %v, %v", stored, err)
		}
		if _, err := h.engine.DecideApproval(ctx, approver, plan.ID, domain.DecisionRequest{
			Approve:             true,
			ExpectedFingerprint: plan.Fingerprint,
		}); err != nil {
			t.Fatalf("DecideApproval visible frozen impact: %v", err)
		}
		result, err := h.engine.SubmitTask(ctx, reader, plan.ID, plan.Fingerprint, "frozen-impact-visible-submit")
		if err != nil || result.Value.ID == "" || result.Value.PlanID == nil || *result.Value.PlanID != plan.ID {
			t.Fatalf("SubmitTask visible frozen impact = %+v, %v", result, err)
		}
	})
}

func frozenImpactDirect() []domain.ImpactedResource {
	return []domain.ImpactedResource{{
		ResourceID: testSystemdResource,
		Kind:       contract.ResourceKindSystemdUnit,
		Confidence: contract.ImpactConfidenceActive,
	}}
}

func frozenImpactReader() app.Actor {
	actor := planCreator()
	actor.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}}
	return actor
}

func frozenImpactApprover() app.Actor {
	actor := planApprover(testNow)
	actor.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}}
	return actor
}

func seedFrozenImpactResources(t *testing.T, h *harness) {
	t.Helper()
	observed := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	for _, resource := range []struct {
		id   domain.ResourceID
		node domain.NodeID
	}{
		{frozenImpactVisibleIndirect, testNodeID},
		{frozenImpactVisiblePath, testNodeID},
		{frozenImpactHiddenIndirect, testOtherNodeID},
		{frozenImpactHiddenPath, testOtherNodeID},
		{frozenImpactHiddenFrom, testOtherNodeID},
		{frozenImpactHiddenTo, testOtherNodeID},
	} {
		if _, err := h.store.Database().Writer().ExecContext(context.Background(), `INSERT INTO resources
			(id, kind, node_id, display_name, visibility, provenance_source,
			 provenance_observed_at, updated_at)
			VALUES (?, 'systemd_unit', ?, ?, 'active', 'agent_discovery', ?, ?)`,
			resource.id, resource.node, resource.id, observed, observed); err != nil {
			t.Fatalf("seed frozen impact resource %s: %v", resource.id, err)
		}
	}
}

func createFrozenImpactPlan(t *testing.T, h *harness, key string, snapshot domain.ImpactSnapshot) domain.Plan {
	t.Helper()
	result, err := h.engine.CreatePlan(context.Background(), planCreator(), app.PlanInput{
		TaskType: domain.OperationSystemdRestart,
		Targets: []domain.ResourceScope{
			{Type: contract.ScopeTypeNode, ID: testNodeID},
			{Type: contract.ScopeTypeResource, ID: testSystemdResource},
		},
		Steps: []app.PlanStepInput{{
			StepID:    "restart",
			Operation: domain.OperationSystemdRestart,
			DependsOn: []string{},
			Parameters: map[string]any{
				domain.OperationParameterResourceID: testSystemdResource,
			},
		}},
		Impact:         &snapshot,
		IdempotencyKey: "frozen-impact-" + key,
	})
	if err != nil {
		t.Fatalf("create frozen impact plan %s: %v", key, err)
	}
	return result.Value
}

func requireFrozenImpactPending(t *testing.T, h *harness, planID domain.PlanID) {
	t.Helper()
	ctx := context.Background()
	stored, err := h.store.Plans().GetPlan(ctx, planID)
	if err != nil {
		t.Fatalf("read plan %s: %v", planID, err)
	}
	if stored.Status != contract.PlanStatusProposed || stored.TaskID != nil || stored.ApprovalID == nil {
		t.Fatalf("refused operation changed plan %s: status=%s task=%v approval=%v",
			planID, stored.Status, stored.TaskID, stored.ApprovalID)
	}
	approval, err := h.store.Plans().GetApproval(ctx, *stored.ApprovalID)
	if err != nil {
		t.Fatalf("read approval for plan %s: %v", planID, err)
	}
	if approval.Status != contract.ApprovalStatusPending || approval.DecidedBy != nil || approval.DecidedAt != nil {
		t.Fatalf("refused operation decided approval for plan %s: %+v", planID, approval)
	}
	if _, err := h.store.Tasks().FindTaskByPlan(ctx, planID); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("refused operation bound a task for plan %s: %v", planID, err)
	}
}

func requireFrozenImpactApprovedUnbound(t *testing.T, h *harness, planID domain.PlanID) {
	t.Helper()
	ctx := context.Background()
	stored, err := h.store.Plans().GetPlan(ctx, planID)
	if err != nil {
		t.Fatalf("read plan %s: %v", planID, err)
	}
	if stored.Status != contract.PlanStatusApproved || stored.TaskID != nil {
		t.Fatalf("refused submit changed plan %s: status=%s task=%v",
			planID, stored.Status, stored.TaskID)
	}
	approval, err := h.store.Plans().GetApprovalForPlan(ctx, planID)
	if err != nil {
		t.Fatalf("read approval for plan %s: %v", planID, err)
	}
	if approval.Status != contract.ApprovalStatusGranted {
		t.Fatalf("refused submit changed approval for plan %s to %s", planID, approval.Status)
	}
	if _, err := h.store.Tasks().FindTaskByPlan(ctx, planID); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("refused submit bound a task for plan %s: %v", planID, err)
	}
	tasks, err := h.store.Tasks().ListTasks(ctx,
		persistence.TaskFilter{Scoped: true, Unrestricted: true}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list tasks: %v", err)
	}
	if len(tasks.Items) != 0 {
		t.Fatalf("refused submit left %d task rows", len(tasks.Items))
	}
}
