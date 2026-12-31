package tasks

import (
	"context"
	"errors"
	"sort"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Dry Run impact capture and execution prechecks (Issue #42).
//
// Plan creation freezes the #41 analysis result into the plan; the plan fingerprint then binds
// that exact snapshot to the approval. Submission is the last point at which the Control Plane can
// still refuse to start work, so it re-derives the three material facts:
//
//   - the plan content still hashes to the stored fingerprint;
//   - the approval is still granted for that fingerprint and inside its window;
//   - every target still resolves and owns the expected node, and the recorded impact analysis
//     still produces the same content digest.
//
// Any disagreement is a precondition failure with a stable reason code in the audit record. The
// duplicate-submission path runs before these checks on purpose: a retry of an already bound plan
// must return the original task, not a new refusal.

const (
	planDriftFingerprint = "plan_fingerprint_drift"
	planDriftApproval    = "approval_binding_drift"
	planDriftTarget      = "plan_target_drift"
	planDriftImpact      = "impact_snapshot_drift"
	planDriftRecord      = "plan_record_integrity"
)

// freezePlanImpact produces the immutable impact value and its reproducible provenance.
//
// A planner-owned snapshot is content-bound as supplied: the package planner (#24) already knows
// which package resources change and a graph re-analysis cannot reconstruct that list. Otherwise
// the target set is translated into graph seeds and Issue #41 performs the one analysis that the
// plan freezes.
func (s *Service) freezePlanImpact(ctx context.Context, actor app.Actor,
	targets []domain.ResourceScope, supplied *domain.ImpactSnapshot,
	now domain.Timestamp) (domain.ImpactSnapshot, domain.PlanImpactProvenance, error) {
	if supplied != nil {
		impact, err := validatePlanImpact(*supplied, now)
		if err != nil {
			return domain.ImpactSnapshot{}, domain.PlanImpactProvenance{}, err
		}
		return impact, domain.PlanImpactProvenance{
			Source:       domain.PlanImpactSourceCaller,
			GraphVersion: domain.ImpactSnapshotDigest(impact),
		}, nil
	}

	seeds := planImpactSeeds(targets)
	if len(seeds) == 0 || s.impact == nil {
		impact := emptyPlanImpact(now)
		return impact, domain.PlanImpactProvenance{
			Source:       domain.PlanImpactSourceEmpty,
			GraphVersion: domain.ImpactSnapshotDigest(impact),
		}, nil
	}

	analysis, err := s.impact.AnalyzeImpact(ctx, actor, app.ImpactRequest{
		Targets: seeds,
		Depth:   domain.DefaultImpactDepth,
	})
	if err != nil {
		return domain.ImpactSnapshot{}, domain.PlanImpactProvenance{}, err
	}
	impact, err := validatePlanImpact(analysis.Snapshot, now)
	if err != nil {
		return domain.ImpactSnapshot{}, domain.PlanImpactProvenance{}, err
	}
	return impact, domain.PlanImpactProvenance{
		Source:       domain.PlanImpactSourceGraph,
		Seeds:        seeds,
		Depth:        domain.DefaultImpactDepth,
		GraphVersion: domain.ImpactSnapshotDigest(impact),
	}, nil
}

// emptyPlanImpact is the explicit no-impact value, never a guessed one.
func emptyPlanImpact(now domain.Timestamp) domain.ImpactSnapshot {
	return domain.ImpactSnapshot{
		CapturedAt:           now,
		DirectlyChanged:      []domain.ImpactedResource{},
		IndirectlyAffected:   []domain.ImpactedResource{},
		BlockedRelationships: []domain.ResourceRelationship{},
	}
}

// planImpactSeeds translates execution scopes into directly changed Resource Graph identities.
//
// A controlled plan carries the node as an execution placement and one resource per step. Seeding
// the node would claim every container on it is directly changed, so resource targets win whenever
// any exist. A node-only plan (host reboot, for example) has no resource target and seeds the node
// itself, which the Agent inventory reports as a stable resource identity.
func planImpactSeeds(targets []domain.ResourceScope) []domain.ResourceID {
	resources := make([]domain.ResourceID, 0, len(targets))
	nodes := make([]domain.ResourceID, 0, len(targets))
	for _, target := range targets {
		switch target.Type {
		case contract.ScopeTypeResource:
			resources = append(resources, target.ID)
		case contract.ScopeTypeNode:
			nodes = append(nodes, target.ID)
		default:
			// A node group or the whole instance has no single directly changed graph identity.
		}
	}
	seeds := resources
	if len(seeds) == 0 {
		seeds = nodes
	}
	sort.Slice(seeds, func(left, right int) bool { return seeds[left] < seeds[right] })
	unique := make([]domain.ResourceID, 0, len(seeds))
	for index, seed := range seeds {
		if index > 0 && seed == seeds[index-1] {
			continue
		}
		unique = append(unique, seed)
	}
	return unique
}

// revalidatePlanForExecution re-derives the plan facts immediately before binding a task.
//
// A legacy row written before migration 0027 has no analysis input to reproduce, so it is left to
// the lifecycle checks above. Every plan created by this service carries a source, including the
// explicit `empty` value, and therefore goes through the full precheck.
func (s *Service) revalidatePlanForExecution(ctx context.Context, actor app.Actor,
	stored persistence.StoredPlan, now domain.Timestamp) error {
	plan, err := planFromStorage(stored)
	if err != nil {
		return mapPlanStoreError(err)
	}
	if stored.ImpactProvenance.Source == "" {
		return s.refusePlanExecution(ctx, actor, plan, "plan_provenance_missing",
			app.AuthCodePreconditionFailed, map[string]any{
				"reason": "the plan has no reproducible impact provenance",
			})
	}
	if stored.SupersededBy != nil && *stored.SupersededBy != "" {
		return s.refusePlanExecution(ctx, actor, plan, "plan_superseded",
			app.AuthCodePlanNotExecutable, map[string]any{
				"superseded_by": *stored.SupersededBy,
			})
	}

	recomputed, err := domain.PlanFingerprint(&plan)
	if err != nil {
		return s.refusePlanExecution(ctx, actor, plan, planDriftRecord,
			app.AuthCodePreconditionFailed, map[string]any{"error": err.Error()})
	}
	if recomputed != plan.Fingerprint {
		return s.refusePlanExecution(ctx, actor, plan, planDriftFingerprint,
			app.AuthCodePreconditionFailed, map[string]any{
				"stored_fingerprint":     plan.Fingerprint,
				"recomputed_fingerprint": recomputed,
			})
	}
	if err := s.revalidatePlanApproval(ctx, actor, plan, now); err != nil {
		return err
	}
	if err := s.revalidatePlanTargets(ctx, actor, plan); err != nil {
		return err
	}
	if err := s.validatePackageUpgradeSubmission(ctx, stored, now); err != nil {
		return err
	}
	return s.revalidatePlanImpact(ctx, actor, plan)
}

// revalidatePlanApproval checks the row that authorized the plan, not just the plan status.
//
// Three facts are re-derived, in this order, because each one answers a different question:
//
//  1. the approval is still granted for this exact plan and fingerprint and inside its window;
//  2. for a deploy/admin plan, the fresh MFA presentation that justified the decision is still
//     inside the step-up window. An approval can stay open for 30 minutes while its step-up lasts
//     5, so "approved" alone is not "authorized to start now";
//  3. a Critical plan still blocked by Unverified/Stale relationships carries an Owner override
//     that clears exactly that block. Without it the frozen impact snapshot is an unresolved
//     safety question, and starting the work would treat an unknown as a confirmed one.
func (s *Service) revalidatePlanApproval(ctx context.Context, actor app.Actor,
	plan domain.Plan, now domain.Timestamp) error {
	if plan.ApprovalID == nil {
		if plan.RequiresApproval {
			return s.refusePlanExecution(ctx, actor, plan, planDriftApproval,
				app.AuthCodePreconditionFailed, map[string]any{"reason": "required approval is missing"})
		}
		return s.requireEmergencyOverride(ctx, actor, plan, nil, now)
	}
	stored, err := s.store.Plans().GetApproval(ctx, *plan.ApprovalID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return s.refusePlanExecution(ctx, actor, plan, planDriftApproval,
				app.AuthCodePreconditionFailed, map[string]any{"reason": "approval row is missing"})
		}
		return mapPlanStoreError(err)
	}
	if stored.PlanID != plan.ID || stored.PlanFingerprint != plan.Fingerprint ||
		stored.Status != contract.ApprovalStatusGranted {
		return s.refusePlanExecution(ctx, actor, plan, planDriftApproval,
			app.AuthCodePreconditionFailed, map[string]any{
				"approval_status": string(stored.Status),
			})
	}
	if !now.Before(stored.ExpiresAt) {
		return s.refusePlanExecution(ctx, actor, plan, "approval_window_closed",
			app.AuthCodeApprovalExpired, map[string]any{
				"approval_expires_at": formatTimestamp(stored.ExpiresAt),
			})
	}
	if err := s.requireApprovalStepUp(ctx, actor, plan, stored, now); err != nil {
		return err
	}
	return s.requireEmergencyOverride(ctx, actor, plan, &stored, now)
}

// revalidatePlanTargets proves every target still exists and still belongs where it did at plan
// time. The shape is checked in two passes so a resource target can be matched against a node
// target declared later in the request.
func (s *Service) revalidatePlanTargets(ctx context.Context, actor app.Actor, plan domain.Plan) error {
	if len(plan.Targets) == 0 {
		return s.refusePlanExecution(ctx, actor, plan, planDriftTarget,
			app.AuthCodePreconditionFailed, map[string]any{"reason": "plan has no targets"})
	}

	nodes := make(map[domain.NodeID]struct{}, len(plan.Targets))
	for index, target := range plan.Targets {
		switch target.Type {
		case contract.ScopeTypeNode:
			node, err := s.store.Nodes().GetNode(ctx, target.ID)
			if err != nil {
				if errors.Is(err, persistence.ErrNotFound) {
					return s.refusePlanExecution(ctx, actor, plan, planDriftTarget,
						app.AuthCodePreconditionFailed, map[string]any{
							"target_index": index,
							"target_type":  string(target.Type),
							"reason":       "target no longer exists",
						})
				}
				return mapPlanStoreError(err)
			}
			switch node.Status() {
			case contract.NodeStatusActive, contract.NodeStatusDegraded, contract.NodeStatusUnreachable:
			default:
				return s.refusePlanExecution(ctx, actor, plan, planDriftTarget,
					app.AuthCodePreconditionFailed, map[string]any{
						"target_index": index,
						"target_type":  string(target.Type),
						"node_status":  string(node.Status()),
					})
			}
			nodes[target.ID] = struct{}{}
		case contract.ScopeTypeNodeGroup:
			group, err := s.store.NodeGroups().GetNodeGroup(ctx, target.ID)
			if err != nil {
				if errors.Is(err, persistence.ErrNotFound) {
					return s.refusePlanExecution(ctx, actor, plan, planDriftTarget,
						app.AuthCodePreconditionFailed, map[string]any{
							"target_index": index,
							"target_type":  string(target.Type),
							"reason":       "target no longer exists",
						})
				}
				return mapPlanStoreError(err)
			}
			if group.Status() != contract.NodeGroupStatusActive {
				return s.refusePlanExecution(ctx, actor, plan, planDriftTarget,
					app.AuthCodePreconditionFailed, map[string]any{
						"target_index": index,
						"target_type":  string(target.Type),
						"group_status": string(group.Status()),
					})
			}
		case contract.ScopeTypeResource, contract.ScopeTypeInstance:
		default:
			return s.refusePlanExecution(ctx, actor, plan, planDriftTarget,
				app.AuthCodePreconditionFailed, map[string]any{
					"target_index": index,
					"target_type":  string(target.Type),
					"reason":       "undeclared target scope",
				})
		}
	}

	for index, target := range plan.Targets {
		if target.Type != contract.ScopeTypeResource {
			continue
		}
		resource, err := s.store.Telemetry().GetResource(ctx, target.ID)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return s.refusePlanExecution(ctx, actor, plan, planDriftTarget,
					app.AuthCodePreconditionFailed, map[string]any{
						"target_index": index,
						"target_type":  string(target.Type),
						"reason":       "target resource is no longer observed",
					})
			}
			return mapPlanStoreError(err)
		}
		if resource.Visibility == contract.ResourceVisibilityRemoved || resource.NodeID == nil {
			return s.refusePlanExecution(ctx, actor, plan, planDriftTarget,
				app.AuthCodePreconditionFailed, map[string]any{
					"target_index": index,
					"target_type":  string(target.Type),
					"reason":       "target resource is not executable",
				})
		}
		if plan.TaskType == corepackages.TaskTypePackageUpgrade && resource.Kind != contract.ResourceKindPackage {
			return s.refusePlanExecution(ctx, actor, plan, planDriftTarget,
				app.AuthCodePreconditionFailed, map[string]any{
					"target_index": index,
					"reason":       "target is no longer a package",
				})
		}
		if len(nodes) > 0 {
			if _, covered := nodes[*resource.NodeID]; !covered {
				return s.refusePlanExecution(ctx, actor, plan, planDriftTarget,
					app.AuthCodePreconditionFailed, map[string]any{
						"target_index": index,
						"target_type":  string(target.Type),
						"reason":       "target resource moved to another node",
					})
			}
		}
	}
	return nil
}

// revalidatePlanImpact verifies the frozen snapshot and, when it came from the graph, re-runs the
// recorded analysis. CapturedAt is provenance and is excluded from the digest, so a replay at a
// later instant is not drift.
func (s *Service) revalidatePlanImpact(ctx context.Context, actor app.Actor, plan domain.Plan) error {
	expected := domain.ImpactSnapshotDigest(plan.Impact)
	if expected != plan.ImpactProvenance.GraphVersion {
		return s.refusePlanExecution(ctx, actor, plan, planDriftRecord,
			app.AuthCodePreconditionFailed, map[string]any{
				"expected_graph_version": plan.ImpactProvenance.GraphVersion,
				"actual_graph_version":   expected,
			})
	}
	if plan.ImpactProvenance.Source != domain.PlanImpactSourceGraph {
		return nil
	}
	if s.impact == nil {
		return s.refusePlanExecution(ctx, actor, plan, "impact_analyzer_unavailable",
			app.AuthCodeDependencyUnavailable, nil)
	}
	fresh, err := s.impact.VerifyImpactComplete(ctx, actor, app.ImpactRequest{
		Targets: plan.ImpactProvenance.Seeds,
		Depth:   plan.ImpactProvenance.Depth,
		Types:   plan.ImpactProvenance.Types,
	})
	if err != nil {
		s.recordPlanExecutionRefusal(ctx, actor, plan, "impact_snapshot_not_verifiable",
			map[string]any{"error": err.Error()})
		return err
	}
	actual := domain.ImpactSnapshotDigest(fresh)
	if actual != expected {
		return s.refusePlanExecution(ctx, actor, plan, planDriftImpact,
			app.AuthCodePreconditionFailed, map[string]any{
				"expected_impact_digest": expected,
				"actual_impact_digest":   actual,
			})
	}
	return nil
}

// refusePlanExecution records the refusal durably and returns the stable problem.
//
// Confirmed material changes must commit the denial with the lifecycle transitions.
// A bad request, unavailable analysis or authorization failure is not proof of drift.
func (s *Service) refusePlanExecution(ctx context.Context, actor app.Actor, plan domain.Plan,
	reason, code string, detail map[string]any) error {
	switch reason {
	case planDriftImpact, planDriftTarget:
		if err := s.invalidateDriftedPlan(ctx, actor, plan, reason, detail); err != nil {
			if problem, ok := app.AsAuthError(err); ok && problem.Code == app.AuthCodePermissionDenied {
				return problem
			}
			return app.NewAuthError(app.AuthCodeDependencyUnavailable, "could not persist the plan invalidation")
		}
	default:
		s.recordPlanExecutionRefusal(ctx, actor, plan, reason, detail)
	}
	if code == "" {
		code = app.AuthCodePreconditionFailed
	}
	return app.NewAuthError(code, "plan execution precheck failed: "+reason)
}

// invalidateDriftedPlan re-reads the binding under the writer lock. A concurrent
// submit, supersession or revocation may already have settled this plan.
func (s *Service) invalidateDriftedPlan(ctx context.Context, actor app.Actor, checked domain.Plan,
	reason string, detail map[string]any) error {
	return s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		stored, err := repos.Plans().GetPlan(ctx, checked.ID)
		if err != nil {
			return err
		}
		if stored.Fingerprint != checked.Fingerprint {
			return persistence.ErrConflict
		}
		if err := checkSubmission(ctx, repos, actor, stored); err != nil {
			return err
		}
		plan, err := planFromStorage(stored)
		if err != nil {
			return err
		}
		if plan.TaskID == nil && plan.Status() == contract.PlanStatusApproved {
			now := s.Now()
			if err := plan.ApplyTrigger("material_change_detected", now); err != nil {
				return err
			}
			if err := repos.Plans().SetPlanStatus(ctx, plan.ID, stored.Status, plan.Status()); err != nil {
				return err
			}
			if err := s.revokeChangedApproval(ctx, repos, actor, plan, reason, now); err != nil {
				return err
			}
			if err := s.recordPlanAudit(ctx, repos, actor, domain.AuditActionPlanInvalidated,
				plan, plan.ApprovalID, map[string]any{"reason_code": reason}); err != nil {
				return err
			}
		}
		payload := map[string]any{"reason_code": reason}
		for key, value := range detail {
			payload[key] = value
		}
		return s.recordPlanAuditOutcome(ctx, repos, actor, domain.AuditActionPlanExecutionRefused,
			contract.AuditOutcomeDenied, plan, plan.ApprovalID, payload)
	})
}

// revokeChangedApproval is shared by drift detection and plan supersession.
// Only a granted approval has a material_plan_change transition.
func (s *Service) revokeChangedApproval(ctx context.Context, repos persistence.Repositories, actor app.Actor,
	plan domain.Plan, reason string, now domain.Timestamp) error {
	if plan.ApprovalID == nil {
		return nil
	}
	stored, err := repos.Plans().GetApproval(ctx, *plan.ApprovalID)
	if err != nil {
		return err
	}
	if stored.PlanID != plan.ID || stored.PlanFingerprint != plan.Fingerprint {
		return persistence.ErrConflict
	}
	if stored.Status != contract.ApprovalStatusGranted {
		return nil
	}
	approval, err := approvalFromStorage(stored)
	if err != nil {
		return err
	}
	if err := approval.ApplyTrigger("material_plan_change", now); err != nil {
		return err
	}
	if err := repos.Plans().SetApprovalStatus(ctx, approval, stored.Status, now); err != nil {
		return err
	}
	return s.recordPlanAudit(ctx, repos, actor, domain.AuditActionApprovalRevoked, plan, plan.ApprovalID,
		map[string]any{"reason_code": reason, "approval_status": string(approval.Status())})
}

// recordPlanExecutionRefusal appends a denied plan.execution_refused event.
func (s *Service) recordPlanExecutionRefusal(ctx context.Context, actor app.Actor, plan domain.Plan,
	reason string, detail map[string]any) {
	payload := map[string]any{"reason_code": reason}
	for key, value := range detail {
		payload[key] = value
	}
	err := s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		return s.recordPlanAuditOutcome(ctx, repos, actor, domain.AuditActionPlanExecutionRefused,
			contract.AuditOutcomeDenied, plan, plan.ApprovalID, payload)
	})
	if err != nil {
		s.logger.Warn("plan execution refusal audit failed",
			"reason", reason, "error", err.Error())
	}
}
