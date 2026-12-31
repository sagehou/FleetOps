package tasks_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Package upgrade submission preflight (Issue #26).
//
// The Control Plane half of "do not upgrade a node that is not ready" is a submission gate: the
// node must be live, the package targets must still be package resources on that node, and only
// one package upgrade may be live per node. These tests drive the real Task Engine and the real
// schema; nothing is faked.

const (
	packagePlanID      = "a1a1a1a1-1111-4111-8111-111111111111"
	packagePlanTwoID   = "b2b2b2b2-2222-4222-8222-222222222222"
	packagePlanThreeID = "c3c3c3c3-3333-4333-8333-333333333333"
	packageName        = "curl"
	packageArch        = "amd64"
)

// packageResourceID is the stable identity of the fixture package on the fixture node.
func packageResourceID() domain.ResourceID {
	return corepackages.PackageResourceID(domain.NodeID(testNodeID), packageName, packageArch)
}

// insertPackagePlan writes an approved package-upgrade plan row with a real step binding.
//
// The step parameters are produced by the production StepParameters function, so the plan is one
// the Agent could actually accept rather than a hand-written row.
func (h *harness) insertPackagePlan(t *testing.T, planID string) {
	t.Helper()
	ctx := context.Background()
	update := domain.PackageUpdate{
		Name: packageName, Architecture: packageArch, CurrentVersion: "1.0",
		CandidateVersion: "1.1", Repository: "Ubuntu:24.04/noble-updates",
		Security: false, SecuritySource: "none", Kind: domain.PackageUpdateKindApplication,
	}
	state := domain.PackageUpdateState{
		NodeID:  domain.NodeID(testNodeID),
		Manager: "apt",
		Distribution: domain.PackageDistribution{
			ID: "ubuntu", Version: "24.04", Like: []string{"debian"},
		},
		Supported:   true,
		State:       domain.PackageAvailabilityAvailable,
		Detail:      "collected",
		CollectedAt: testNow.Add(-time.Hour),
		ReceivedAt:  testNow.Add(-time.Hour + time.Minute),
		Updates:     []domain.PackageUpdate{update},
		Disk:        domain.PackageDisk{Known: true, Path: "/", FreeBytes: 10 << 30, TotalBytes: 40 << 30},
	}
	parameters, err := corepackages.StepParameters(state, []domain.PackageUpdate{update})
	if err != nil {
		t.Fatalf("build step parameters: %v", err)
	}
	hash, err := domain.HashParameters(parameters)
	if err != nil {
		t.Fatalf("hash parameters: %v", err)
	}
	step := map[string]any{
		"step_id":         corepackages.StepIDPackageBatch,
		"operation":       corepackages.OperationPackageUpgrade,
		"depends_on":      []string{},
		"failure_policy":  contract.TaskStepFailurePolicyStopDependents,
		"parameters_hash": hash,
	}
	stepsJSON := mustMarshal(t, []map[string]any{step})
	targets := mustMarshal(t, []map[string]any{
		{"scope_type": string(contract.ScopeTypeNode), "scope_id": testNodeID},
		{"scope_type": string(contract.ScopeTypeResource), "scope_id": packageResourceID()},
	})
	instant := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	expires := testNow.Add(2 * time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z")
	fingerprint, targetKey, provenance := planFixture(t, corepackages.TaskTypePackageUpgrade, targets, stepsJSON)
	if _, err := h.store.Database().Writer().ExecContext(ctx, `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, requires_approval,
		 dry_run_only, created_by_kind, created_by_id, created_at, expires_at, target_key,
		 impact_provenance)
		VALUES (?, ?, 'high', 'approved', ?, ?, ?, '{}', 0, 0, 'user', ?, ?, ?, ?, ?)`,
		planID, corepackages.TaskTypePackageUpgrade, fingerprint, targets, stepsJSON,
		testUserID, instant, expires, targetKey, provenance); err != nil {
		t.Fatalf("insert package plan %s: %v", planID, err)
	}
}

// seedPackageResource records the package resource the plan targets in the inventory.
func (h *harness) seedPackageResource(t *testing.T) {
	t.Helper()
	now := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	if _, err := h.store.Database().Writer().ExecContext(context.Background(), `
INSERT INTO resources (
    id, kind, node_id, display_name, visibility, provenance_source,
    provenance_observed_at, updated_at
) VALUES (?, 'package', ?, ?, 'active', 'agent_discovery', ?, ?)`,
		packageResourceID(), testNodeID, packageName, now, now); err != nil {
		t.Fatalf("insert package resource: %v", err)
	}
}

// recordHeartbeat marks the fixture node as an active, live node at the harness clock.
//
// The seeded node starts in `pending` with no heartbeat, which is the real enrollment shape: a
// node becomes active only after its first report. Setting both here is what the Agent's own
// heartbeat path would do, so the submission gate sees the state it would see in production.
func (h *harness) recordHeartbeat(t *testing.T, at time.Time) {
	t.Helper()
	if _, err := h.store.Database().Writer().ExecContext(context.Background(),
		`UPDATE nodes SET status = 'active', last_heartbeat_at = ? WHERE id = ?`,
		at.UTC().Format("2006-01-02T15:04:05.000000000Z"), testNodeID); err != nil {
		t.Fatalf("record heartbeat: %v", err)
	}
}

// TestPackageUpgradeSubmissionRequiresALiveNode proves the fuse at the Control Plane: a node with
// no recent heartbeat is refused before a task exists, so an offline host is never handed an
// upgrade it cannot report on.
func TestPackageUpgradeSubmissionRequiresALiveNode(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	// The shared fixture seeds a recent heartbeat so other package plans have a live node.
	// Clear it here so this test still observes the no-heartbeat precondition.
	if _, err := h.store.Database().Writer().ExecContext(context.Background(),
		`UPDATE nodes SET last_heartbeat_at = NULL WHERE id = ?`, testNodeID); err != nil {
		t.Fatalf("clear heartbeat: %v", err)
	}
	h.seedPackageResource(t)
	h.insertPackagePlan(t, packagePlanID)

	// No heartbeat at all.
	_, err := h.engine.SubmitTask(context.Background(), operator(), packagePlanID, h.planFingerprint(t, packagePlanID), "")
	if !isPreconditionFailure(err) {
		t.Fatalf("submit without a heartbeat = %v, want a precondition failure", err)
	}
	if task, findErr := h.store.Tasks().FindTaskByPlan(context.Background(), packagePlanID); findErr == nil {
		t.Fatalf("a refused submission still created task %s", task.ID)
	}

	// A heartbeat older than the documented window.
	h.recordHeartbeat(t, testNow.Add(-tasks.MaxPackageUpgradeHeartbeatAge-time.Minute))
	_, err = h.engine.SubmitTask(context.Background(), operator(), packagePlanID, h.planFingerprint(t, packagePlanID), "")
	if !isPreconditionFailure(err) {
		t.Fatalf("submit with a stale heartbeat = %v, want a precondition failure", err)
	}

	// A recent heartbeat is accepted.
	h.recordHeartbeat(t, testNow.Add(-time.Minute))
	result, err := h.engine.SubmitTask(context.Background(), operator(), packagePlanID, h.planFingerprint(t, packagePlanID), "")
	if err != nil {
		t.Fatalf("submit with a live node: %v", err)
	}
	if result.Value.Type != corepackages.TaskTypePackageUpgrade {
		t.Errorf("task type = %q", result.Value.Type)
	}
}

// TestPackageUpgradeSubmissionRefusesAVanishedTarget proves the inventory is re-checked at
// submission: a package resource that disappeared is refused rather than executed against a
// stale plan.
func TestPackageUpgradeSubmissionRefusesAVanishedTarget(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.recordHeartbeat(t, testNow.Add(-time.Minute))
	// The package resource is deliberately not seeded.
	h.insertPackagePlan(t, packagePlanID)

	_, err := h.engine.SubmitTask(context.Background(), operator(), packagePlanID, h.planFingerprint(t, packagePlanID), "")
	if !isPreconditionFailure(err) {
		t.Fatalf("submit with a vanished target = %v, want a precondition failure", err)
	}
	if _, findErr := h.store.Tasks().FindTaskByPlan(context.Background(), packagePlanID); findErr == nil {
		t.Fatal("a refused submission created a task")
	}
	h.seedPackageResource(t)
	_, err = h.engine.SubmitTask(context.Background(), operator(), packagePlanID, h.planFingerprint(t, packagePlanID), "")
	if !isAuthCode(err, app.AuthCodePlanNotExecutable) {
		t.Fatalf("restored package revived an invalidated plan: %v", err)
	}
}

// TestPackageUpgradeSubmissionRefusesASecondLiveUpgrade proves the per-node lock is visible at the
// service boundary: the second approved plan on the same node is refused with a precondition, and
// no second task is stored.
func TestPackageUpgradeSubmissionRefusesASecondLiveUpgrade(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.seedPackageResource(t)
	h.recordHeartbeat(t, testNow.Add(-time.Minute))
	h.insertPackagePlan(t, packagePlanID)
	h.insertPackagePlan(t, packagePlanTwoID)

	first, err := h.engine.SubmitTask(context.Background(), operator(), packagePlanID, h.planFingerprint(t, packagePlanID), "")
	if err != nil {
		t.Fatalf("submit the first upgrade: %v", err)
	}

	_, err = h.engine.SubmitTask(context.Background(), operator(), packagePlanTwoID, h.planFingerprint(t, packagePlanTwoID), "")
	if !isPreconditionFailure(err) {
		t.Fatalf("submit a second live upgrade = %v, want a precondition failure", err)
	}
	if _, findErr := h.store.Tasks().FindTaskByPlan(context.Background(), packagePlanTwoID); findErr == nil {
		t.Fatal("the refused second submission created a task")
	}
	// The first task is untouched: a refused second submission is not a cancellation.
	stored, err := h.store.Tasks().GetTask(context.Background(), first.Value.ID)
	if err != nil {
		t.Fatalf("read the first task: %v", err)
	}
	if stored.Status() != contract.TaskStatusApproved {
		t.Errorf("first task status = %q, want approved", stored.Status())
	}
}

// TestPackageUpgradeSubmissionIsRefusedForANonPackageTarget proves a crafted plan that names a
// non-package resource is refused, so the Agent never receives a target it cannot execute.
func TestPackageUpgradeSubmissionIsRefusedForANonPackageTarget(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.recordHeartbeat(t, testNow.Add(-time.Minute))
	h.insertPackagePlan(t, packagePlanID)
	// A container resource, not a package, under the same stable identity.
	now := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	if _, err := h.store.Database().Writer().ExecContext(context.Background(), `
INSERT INTO resources (
    id, kind, node_id, display_name, visibility, provenance_source,
    provenance_observed_at, updated_at
) VALUES (?, 'container', ?, 'curl', 'active', 'agent_discovery', ?, ?)`,
		packageResourceID(), testNodeID, now, now); err != nil {
		t.Fatalf("insert container resource: %v", err)
	}

	_, err := h.engine.SubmitTask(context.Background(), operator(), packagePlanID, h.planFingerprint(t, packagePlanID), "")
	if !isPreconditionFailure(err) {
		t.Fatalf("submit with a non-package target = %v, want a precondition failure", err)
	}
}

// mustMarshal encodes a fixture value, failing the test on error.
func mustMarshal(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	return string(encoded)
}

// isPreconditionFailure reports whether an error is the stable precondition refusal a submission
// gate returns.
func isPreconditionFailure(err error) bool {
	if err == nil {
		return false
	}
	var authErr *app.AuthError
	if errors.As(err, &authErr) {
		return authErr.Code == app.AuthCodePreconditionFailed
	}
	return false
}

// TestPackageUpgradeFuseStopsAfterAFailedNodeUpgrade is the cross-node fuse the Issue asks for:
// once one node's upgrade failed with an uncertain outcome, its node stays locked, and the message
// names the condition instead of a generic conflict.
func TestPackageUpgradeFuseStopsAfterAFailedNodeUpgrade(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.seedPackageResource(t)
	h.recordHeartbeat(t, testNow.Add(-time.Minute))
	h.insertPackagePlan(t, packagePlanID)
	h.insertPackagePlan(t, packagePlanTwoID)

	first, err := h.engine.SubmitTask(context.Background(), operator(), packagePlanID, h.planFingerprint(t, packagePlanID), "")
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	// The upgrade outcome is uncertain: the node must stay locked until reconciliation.
	if _, err := h.store.Database().Writer().ExecContext(context.Background(),
		`UPDATE tasks SET status = 'unknown', unknown_reason = 'package_upgrade_timeout' WHERE id = ?`,
		first.Value.ID); err != nil {
		t.Fatalf("mark the task unknown: %v", err)
	}

	_, err = h.engine.SubmitTask(context.Background(), operator(), packagePlanTwoID, h.planFingerprint(t, packagePlanTwoID), "")
	if !isPreconditionFailure(err) {
		t.Fatalf("submit after an unknown outcome = %v, want a precondition failure", err)
	}
	var authErr *app.AuthError
	if errors.As(err, &authErr) && !strings.Contains(authErr.Detail, "another package upgrade") {
		t.Errorf("refusal detail = %q, want it to name the active upgrade", authErr.Detail)
	}
	if _, findErr := h.store.Tasks().FindTaskByPlan(context.Background(), packagePlanTwoID); !errors.Is(findErr, persistence.ErrNotFound) {
		t.Fatalf("find second task = %v, want ErrNotFound", findErr)
	}
}
