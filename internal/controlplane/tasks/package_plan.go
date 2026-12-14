package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Package upgrade planning and submission rules (Issue #26).
//
// #24 owns detection and the pure plan builder; #25 owns the approval binding; this file is the
// narrow seam that makes an approved package plan executable:
//
//   - the plan shape and every parameter value are checked before the fingerprint is computed;
//   - the target resources must still be package resources on the named node;
//   - submission requires a live node heartbeat and no other live package upgrade on that node;
//   - the result must carry back the plan fingerprint the Agent executed.
//
// Keeping these checks here means the generic REST plan route cannot create a package task that
// the Agent would have to guess how to execute.

// MaxPackageUpgradeHeartbeatAge bounds how stale a node heartbeat may be at package submission.
//
// The Agent's heartbeat cadence is minutes, so ten minutes tolerates one missed report while still
// refusing a node whose online state is no longer evidenced. It mirrors the controlled-operation
// execution floor rather than inventing a second freshness scale.
const MaxPackageUpgradeHeartbeatAge = 10 * time.Minute

// packagePlanInputParameters returns the merged parameter set of the single package step.
func packagePlanInputParameters(steps []app.PlanStepInput, defaults map[string]any) (map[string]any, bool) {
	if len(steps) != 1 {
		return nil, false
	}
	return domain.MergeParameters(defaults, steps[0].Parameters), true
}

// validatePackagePlanInput checks a package plan before the parameter hash is computed.
func validatePackagePlanInput(taskType string, targets []domain.ResourceScope, steps []app.PlanStepInput, defaults map[string]any) error {
	packageTask := taskType == corepackages.TaskTypePackageUpgrade
	packageStep := false
	for _, step := range steps {
		if step.Operation == corepackages.OperationPackageUpgrade {
			packageStep = true
			break
		}
	}
	if !packageTask && !packageStep {
		return nil
	}
	if !packageTask {
		return validationError("task_type", "a package.upgrade step requires the package.upgrade task type")
	}
	if len(steps) != 1 {
		return validationError("steps", "a package upgrade plan must contain exactly one package-batch step")
	}
	step := steps[0]
	if strings.TrimSpace(step.StepID) != corepackages.StepIDPackageBatch {
		return validationError("steps[0].step_id",
			"a package upgrade plan must use the "+corepackages.StepIDPackageBatch+" step id")
	}
	if step.Operation != corepackages.OperationPackageUpgrade {
		return validationError("steps[0].operation", "a package upgrade plan must use the package.upgrade operation")
	}
	if len(step.DependsOn) != 0 {
		return validationError("steps[0].depends_on", "the package-batch step must not depend on another step")
	}
	if step.FailurePolicy != "" &&
		step.FailurePolicy != contract.TaskStepFailurePolicyStopDependents &&
		step.FailurePolicy != contract.TaskStepFailurePolicyStopTask {
		return validationError("steps[0].failure_policy",
			"the package-batch step must stop the task or its dependents on failure")
	}
	parameters, ok := packagePlanInputParameters(steps, defaults)
	if !ok {
		return validationError("steps", "a package upgrade plan must contain one package-batch step")
	}
	if err := corepackages.ValidateStepParameters(parameters); err != nil {
		return validationError("steps[0].parameters", err.Error())
	}
	if err := corepackages.ValidateUpgradeTargets(targets, parameters); err != nil {
		return validationError("targets", err.Error())
	}
	return nil
}

// validatePackagePlanResources resolves every package target against the current inventory.
//
// A plan names stable Resource IDs, and the inventory is the only authority that says a target is
// a package on the approved node. Checking here refuses a crafted generic plan before approval
// instead of discovering it when an Agent claims the task.
func (s *Service) validatePackagePlanResources(ctx context.Context, taskType string, targets []domain.ResourceScope) error {
	if taskType != corepackages.TaskTypePackageUpgrade {
		return nil
	}
	nodeID, resourceIDs, err := packagePlanTargets(targets)
	if err != nil {
		return validationError("targets", err.Error())
	}
	if _, err := s.store.Nodes().GetNode(ctx, nodeID); err != nil {
		return mapStoreError(err)
	}
	for _, resourceID := range resourceIDs {
		resource, err := s.store.Telemetry().GetResource(ctx, resourceID)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return app.NewAuthError(app.AuthCodeNotFound,
					"a package plan target is not in the current inventory")
			}
			return mapStoreError(err)
		}
		if resource.Kind != contract.ResourceKindPackage {
			return validationError("targets",
				fmt.Sprintf("target %s is a %s resource, not a package", resourceID, resource.Kind))
		}
		if resource.NodeID == nil || *resource.NodeID != nodeID {
			return validationError("targets", "a package plan target belongs to a different node")
		}
	}
	return nil
}

// validatePackageUpgradeSubmission applies the execution-time node and inventory preflight.
func (s *Service) validatePackageUpgradeSubmission(ctx context.Context, plan persistence.StoredPlan, now domain.Timestamp) error {
	if plan.TaskType != corepackages.TaskTypePackageUpgrade {
		return nil
	}
	nodeID, resourceIDs, err := packagePlanTargets(plan.Targets)
	if err != nil {
		return validationError("targets", err.Error())
	}
	node, err := s.store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		return mapStoreError(err)
	}
	switch node.Status() {
	case contract.NodeStatusActive, contract.NodeStatusDegraded:
	default:
		return app.NewAuthError(app.AuthCodePreconditionFailed,
			"the package upgrade node is not active; execution is refused")
	}
	if node.LastHeartbeatAt == nil {
		return app.NewAuthError(app.AuthCodePreconditionFailed,
			"the package upgrade node has never reported a heartbeat; online state is unknown")
	}
	if now.Sub(*node.LastHeartbeatAt) > MaxPackageUpgradeHeartbeatAge {
		return app.NewAuthError(app.AuthCodePreconditionFailed,
			"the package upgrade node has not reported a recent heartbeat")
	}
	for _, resourceID := range resourceIDs {
		resource, err := s.store.Telemetry().GetResource(ctx, resourceID)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return app.NewAuthError(app.AuthCodePreconditionFailed,
					"a package upgrade target is no longer in the current inventory")
			}
			return mapStoreError(err)
		}
		if resource.Kind != contract.ResourceKindPackage || resource.NodeID == nil || *resource.NodeID != nodeID {
			return app.NewAuthError(app.AuthCodePreconditionFailed,
				"a package upgrade target no longer matches the approved node and kind")
		}
	}
	return nil
}

// packagePlanTargets extracts the single node and the package target IDs from a plan.
func packagePlanTargets(targets []domain.ResourceScope) (domain.NodeID, []domain.ResourceID, error) {
	var nodeID domain.NodeID
	resources := make([]domain.ResourceID, 0, len(targets))
	for _, target := range targets {
		switch target.Type {
		case contract.ScopeTypeNode:
			if nodeID != "" && nodeID != target.ID {
				return "", nil, errors.New("the plan names more than one node")
			}
			nodeID = target.ID
		case contract.ScopeTypeResource:
			resources = append(resources, target.ID)
		default:
			return "", nil, fmt.Errorf("unsupported target scope %q", target.Type)
		}
	}
	if nodeID == "" {
		return "", nil, errors.New("the plan has no node target")
	}
	if len(resources) == 0 {
		return "", nil, errors.New("the plan has no package target")
	}
	return nodeID, resources, nil
}

// packagePlanAuditDetail returns bounded plan-level evidence for the audit chain.
func packagePlanAuditDetail(input app.PlanInput) map[string]any {
	if input.TaskType != corepackages.TaskTypePackageUpgrade || len(input.Steps) != 1 {
		return nil
	}
	parameters := domain.MergeParameters(input.Parameters, input.Steps[0].Parameters)
	detail := map[string]any{}
	for _, name := range []string{
		corepackages.ParameterPackageCount,
		corepackages.ParameterSecurityCount,
		corepackages.ParameterKernelCount,
		corepackages.ParameterDriverCount,
	} {
		if value, ok := summaryInt(parameters[name]); ok {
			detail[name] = value
		}
	}
	if value, ok := parameters[corepackages.ParameterRebootRequired].(bool); ok {
		detail[corepackages.ParameterRebootRequired] = value
	}
	if value, ok := parameters[corepackages.ParameterManager].(string); ok {
		detail[corepackages.ParameterManager] = value
	}
	if len(detail) == 0 {
		return nil
	}
	return detail
}

// validatePackageUpgradeResult checks the Agent's package result and its fingerprint binding.
//
// A result without the package operation is a pre-execution failure/unknown report (the Task
// Engine's own refusal path) and is left to the generic result rules. A result that claims the
// operation must name the exact plan fingerprint the task carried; otherwise the Agent is
// describing execution under a different approval.
func validatePackageUpgradeResult(task domain.Task, result domain.TaskResult) error {
	rawOperation, claimed := result.ExitSummary["operation"]
	if !claimed {
		for _, key := range []string{
			"package_count", "applied_packages", "not_applied_packages",
			"plan_fingerprint", "health",
		} {
			if _, present := result.ExitSummary[key]; present {
				return validationError("result.exit_summary",
					"a package result without the package operation must not carry package fields")
			}
		}
		return nil
	}
	operation, ok := rawOperation.(string)
	if !ok || operation != corepackages.OperationPackageUpgrade {
		return validationError("result.exit_summary.operation", "the package result operation is invalid")
	}
	fingerprint, ok := result.ExitSummary["plan_fingerprint"].(string)
	if !ok || strings.TrimSpace(fingerprint) == "" {
		return validationError("result.exit_summary.plan_fingerprint",
			"a package result must carry the executed plan fingerprint")
	}
	if task.PlanFingerprint == "" || fingerprint != task.PlanFingerprint {
		return app.NewAuthError(app.AuthCodePlanFingerprintMismatch,
			"the package result was produced for a different plan fingerprint")
	}
	packageCount := 0
	if value, present := result.ExitSummary["package_count"]; present {
		parsed, ok := summaryInt(value)
		if !ok || parsed < 1 || parsed > domain.MaxPackagePlanTargets {
			return validationError("result.exit_summary.package_count", "the package count is out of range")
		}
		packageCount = parsed
	}
	appliedCount, notAppliedCount := 0, 0
	for key, target := range map[string]*int{
		"applied_count":     &appliedCount,
		"not_applied_count": &notAppliedCount,
	} {
		value, present := result.ExitSummary[key]
		if !present {
			continue
		}
		parsed, ok := summaryInt(value)
		if !ok || parsed < 0 || parsed > domain.MaxPackagePlanTargets {
			return validationError("result.exit_summary."+key, "the count is out of range")
		}
		*target = parsed
	}
	if appliedCount+notAppliedCount > packageCount && packageCount > 0 {
		return validationError("result.exit_summary",
			"the applied and not-applied counts exceed the package count")
	}
	if value, present := result.ExitSummary["manager"]; present {
		manager, ok := value.(string)
		if !ok || (manager != "apt" && manager != "dnf") {
			return validationError("result.exit_summary.manager", "the manager is not apt or dnf")
		}
	}
	if value, present := result.ExitSummary["reboot_required"]; present {
		if _, ok := value.(bool); !ok {
			return validationError("result.exit_summary.reboot_required", "the reboot flag must be boolean")
		}
	}
	if value, present := result.ExitSummary["duration_ms"]; present {
		parsed, ok := summaryInt(value)
		if !ok || parsed < 0 {
			return validationError("result.exit_summary.duration_ms", "the duration is invalid")
		}
	}
	if value, present := result.ExitSummary["reason_code"]; present {
		if err := validateResultCode(value); err != nil {
			return validationError("result.exit_summary.reason_code", err.Error())
		}
	}
	if value, present := result.ExitSummary["health"]; present {
		health, ok := value.(map[string]any)
		if !ok {
			return validationError("result.exit_summary.health", "the health summary must be an object")
		}
		state, ok := health["state"].(string)
		if !ok || !isPackageHealthState(state) {
			return validationError("result.exit_summary.health.state", "the health state is invalid")
		}
	}
	for _, key := range []string{"applied_packages", "not_applied_packages"} {
		if err := validatePackageResultRows(result.ExitSummary[key], key); err != nil {
			return err
		}
	}
	return nil
}

// validatePackageResultRows checks one bounded package result list.
func validatePackageResultRows(raw any, field string) error {
	if raw == nil {
		return nil
	}
	rows, ok := raw.([]any)
	if !ok {
		// In-process test callers may supply []map[string]any directly.
		if typed, ok := raw.([]map[string]any); ok {
			if len(typed) > domain.MaxPackagePlanTargets {
				return validationError("result.exit_summary."+field, "the package list is too large")
			}
			for _, row := range typed {
				if err := validatePackageResultRow(row); err != nil {
					return validationError("result.exit_summary."+field, err.Error())
				}
			}
			return nil
		}
		return validationError("result.exit_summary."+field, "the package list must be an array")
	}
	if len(rows) > domain.MaxPackagePlanTargets {
		return validationError("result.exit_summary."+field, "the package list is too large")
	}
	for _, rawRow := range rows {
		row, ok := rawRow.(map[string]any)
		if !ok {
			return validationError("result.exit_summary."+field, "a package row must be an object")
		}
		if err := validatePackageResultRow(row); err != nil {
			return validationError("result.exit_summary."+field, err.Error())
		}
	}
	return nil
}

// validatePackageResultRow checks one package row's keys and bounded values.
func validatePackageResultRow(row map[string]any) error {
	allowed := map[string]struct{}{
		"name": {}, "architecture": {}, "from_version": {}, "to_version": {},
		"status": {}, "reason_code": {}, "installed_version": {},
	}
	for key, value := range row {
		if _, ok := allowed[key]; !ok {
			return fmt.Errorf("undeclared package row field %q", key)
		}
		if _, ok := value.(string); !ok {
			return fmt.Errorf("package row field %q must be a string", key)
		}
		if len(value.(string)) > 256 {
			return fmt.Errorf("package row field %q is too long", key)
		}
	}
	name, _ := row["name"].(string)
	if strings.TrimSpace(name) == "" {
		return errors.New("a package row must name a package")
	}
	status, _ := row["status"].(string)
	if status != "applied" && status != "not_applied" {
		return errors.New("a package row status must be applied or not_applied")
	}
	return nil
}

// validateResultCode checks a stable machine reason code.
func validateResultCode(value any) error {
	code, ok := value.(string)
	if !ok || code == "" || len(code) > 64 {
		return errors.New("the reason code must be a non-empty string of at most 64 characters")
	}
	for _, char := range code {
		switch {
		case char >= 'a' && char <= 'z', char >= '0' && char <= '9', char == '_', char == '-':
		default:
			return errors.New("the reason code is not a stable machine value")
		}
	}
	return nil
}

// packageAuditSummary extracts bounded package outcome evidence for the task audit event.
func packageAuditSummary(result *domain.TaskResult) map[string]any {
	if result == nil || len(result.ExitSummary) == 0 {
		return nil
	}
	if operation, _ := result.ExitSummary["operation"].(string); operation != corepackages.OperationPackageUpgrade {
		return nil
	}
	detail := map[string]any{}
	for _, key := range []string{"package_count", "applied_count", "not_applied_count"} {
		if value, ok := summaryInt(result.ExitSummary[key]); ok {
			detail[key] = value
		}
	}
	if manager, ok := result.ExitSummary["manager"].(string); ok && (manager == "apt" || manager == "dnf") {
		detail["manager"] = manager
	}
	if reboot, ok := result.ExitSummary["reboot_required"].(bool); ok {
		detail["reboot_required"] = reboot
	}
	if reason, ok := result.ExitSummary["reason_code"].(string); ok && len(reason) <= 64 {
		detail["reason_code"] = reason
	}
	if health, ok := result.ExitSummary["health"].(map[string]any); ok {
		if state, ok := health["state"].(string); ok && isPackageHealthState(state) {
			detail["health_state"] = state
		}
	}
	if len(detail) == 0 {
		return nil
	}
	return detail
}

// summaryInt reads an integral value from a JSON-decoded result map.
func summaryInt(value any) (int, bool) {
	switch typed := value.(type) {
	case int:
		return typed, true
	case int32:
		return int(typed), true
	case int64:
		if typed < math.MinInt32 || typed > math.MaxInt32 {
			return 0, false
		}
		return int(typed), true
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) || typed != math.Trunc(typed) ||
			typed < math.MinInt32 || typed > math.MaxInt32 {
			return 0, false
		}
		return int(typed), true
	case json.Number:
		parsed, err := typed.Int64()
		if err != nil || parsed < math.MinInt32 || parsed > math.MaxInt32 {
			return 0, false
		}
		return int(parsed), true
	default:
		return 0, false
	}
}

// isPackageHealthState reports whether a state is one this feature emits.
func isPackageHealthState(state string) bool {
	switch state {
	case "ok", "degraded", "unavailable", "unknown":
		return true
	default:
		return false
	}
}
