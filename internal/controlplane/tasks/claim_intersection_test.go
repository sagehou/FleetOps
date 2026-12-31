package tasks_test

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func systemdClaim() app.ClaimInput {
	return app.ClaimInput{
		AgentID:               testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	}
}

// setAgentHostWritePermissions replaces the fixture Agent's explicit persisted host writes.
func setAgentHostWritePermissions(t *testing.T, h *harness, permissions ...domain.Permission) {
	t.Helper()
	if err := h.store.RBAC().SetAgentPermissionGrants(t.Context(), testAgentID,
		permissions, testUserID, testNow); err != nil {
		t.Fatalf("set stored Agent permissions: %v", err)
	}
}

// setStoredAgentCapabilities replaces the capability grants stored for an Agent identity.
func setStoredAgentCapabilities(t *testing.T, h *harness, kinds ...domain.AgentCapabilityKind) {
	t.Helper()
	capabilities := make([]domain.AgentCapability, 0, len(kinds))
	for _, kind := range kinds {
		capabilities = append(capabilities, domain.AgentCapability{Kind: kind})
	}
	if err := h.store.Agents().SetAgentCapabilities(context.Background(), testAgentID, capabilities, testUserID, h.clock.Now()); err != nil {
		t.Fatalf("set stored Agent capabilities: %v", err)
	}
}

// seedApprovedTask inserts an approved, unleased task row for claim tests.
func seedApprovedTask(t *testing.T, h *harness, id, operation string, createdAt domain.Timestamp) {
	t.Helper()
	ctx := context.Background()
	ensureTestOperationPermission(t, h, operation)
	principal := domain.Principal{Kind: contract.PrincipalKindUser, ID: testUserID}
	task, err := domain.NewTask(id, operation, contract.RiskLevelHigh, principal, createdAt)
	if err != nil {
		t.Fatalf("build task %s: %v", id, err)
	}
	task.PlanFingerprint = testFingerprint
	task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}}
	deadline := testNow.Add(2 * time.Hour)
	task.ExpiresAt = &deadline
	step, err := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial, operation)
	if err != nil {
		t.Fatalf("build step for task %s: %v", id, err)
	}
	step.FailurePolicy = contract.TaskStepFailurePolicyStopDependents
	step.ParametersHash = "sha256:params"
	task.Steps = []domain.TaskStep{*step}
	if err := task.ApplyTrigger("approval_not_required", createdAt); err != nil {
		t.Fatalf("approve task %s: %v", id, err)
	}
	if err := h.store.Tasks().CreateTask(ctx, *task); err != nil {
		t.Fatalf("create task %s: %v", id, err)
	}
}

func storedTask(t *testing.T, h *harness, id domain.TaskID) domain.Task {
	t.Helper()
	task, err := h.store.Tasks().GetTask(context.Background(), id)
	if err != nil {
		t.Fatalf("read task %s: %v", id, err)
	}
	return task
}

func requireStoredTaskUnchanged(t *testing.T, h *harness, before domain.Task) {
	t.Helper()
	after := storedTask(t, h, before.ID)
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("task %s changed:\nbefore = %+v\nafter  = %+v", before.ID, before, after)
	}
}

func requireTaskAttempts(t *testing.T, h *harness, id domain.TaskID, want int) []persistence.TaskAttempt {
	t.Helper()
	attempts, err := h.store.Tasks().ListTaskAttempts(context.Background(), id)
	if err != nil {
		t.Fatalf("list attempts for task %s: %v", id, err)
	}
	if len(attempts) != want {
		t.Fatalf("attempts for task %s = %+v, want %d", id, attempts, want)
	}
	return attempts
}

func allAuditEvents(t *testing.T, h *harness) []domain.AuditEvent {
	t.Helper()
	result, err := h.store.Audit().ListAuditEvents(context.Background(), persistence.AuditEventFilter{}, persistence.Page{Limit: 100})
	if err != nil {
		t.Fatalf("list audit events: %v", err)
	}
	return result.Items
}

// TestClaimRejectsMissingCapabilityDeclaration proves the server refuses a claim whose
// supported_capabilities field is nil instead of treating it as an unrestricted declaration.
func TestClaimRejectsMissingCapabilityDeclaration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	before := storedTask(t, h, task.ID)
	auditBefore := len(allAuditEvents(t, h))

	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{AgentID: testAgentID})
	if !isAuthCode(err, app.AuthCodeValidationFailed) {
		t.Fatalf("claim without capability declaration = %v, want validation_failed", err)
	}
	if claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() || len(claim.Refusals) != 0 {
		t.Fatalf("refused claim leaked result: %+v", claim)
	}
	requireStoredTaskUnchanged(t, h, before)
	requireTaskAttempts(t, h, task.ID, 0)
	if got := len(allAuditEvents(t, h)); got != auditBefore {
		t.Fatalf("audit events = %d, want %d", got, auditBefore)
	}
}

// TestClaimRejectsInvalidCapabilityDeclarations covers unknown, aliased and over-limit values.
// The raw length is checked before duplicate removal, so 129 repeated valid entries still fail.
func TestClaimRejectsInvalidCapabilityDeclarations(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	before := storedTask(t, h, task.ID)
	auditBefore := len(allAuditEvents(t, h))

	tooMany := make([]domain.AgentCapabilityKind, 129)
	for index := range tooMany {
		tooMany[index] = contract.AgentCapabilityKindSystemdLifecycle
	}
	cases := []struct {
		name string
		caps []domain.AgentCapabilityKind
	}{
		{"unknown enum", []domain.AgentCapabilityKind{"unknown_capability"}},
		{"empty string", []domain.AgentCapabilityKind{""}},
		{"case alias", []domain.AgentCapabilityKind{"Systemd_Lifecycle"}},
		{"over 128 entries", tooMany},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
				AgentID:               testAgentID,
				SupportedCapabilities: tc.caps,
			})
			if !isAuthCode(err, app.AuthCodeValidationFailed) {
				t.Fatalf("claim with %s = %v, want validation_failed", tc.name, err)
			}
			if claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() || len(claim.Refusals) != 0 {
				t.Fatalf("refused claim leaked result: %+v", claim)
			}
			requireStoredTaskUnchanged(t, h, before)
			requireTaskAttempts(t, h, task.ID, 0)
		})
	}
	if got := len(allAuditEvents(t, h)); got != auditBefore {
		t.Fatalf("audit events = %d, want %d", got, auditBefore)
	}
}

// TestClaimAcceptsDuplicateCapabilityDeclarations proves valid duplicates are accepted after
// raw-length validation, including the exact 128-entry boundary.
func TestClaimAcceptsDuplicateCapabilityDeclarations(t *testing.T) {
	t.Parallel()
	atLimit := make([]domain.AgentCapabilityKind, 128)
	for index := range atLimit {
		atLimit[index] = contract.AgentCapabilityKindSystemdLifecycle
	}
	cases := []struct {
		name string
		caps []domain.AgentCapabilityKind
	}{
		{"duplicate entries", []domain.AgentCapabilityKind{
			contract.AgentCapabilityKindSystemdLifecycle,
			contract.AgentCapabilityKindSystemdLifecycle,
		}},
		{"128 raw entries", atLimit},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			h := newHarness(t)
			h.insertPlan(t, testPlanID, "approved", "")
			task := h.submit(t, testPlanID)
			claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
				AgentID:               testAgentID,
				SupportedCapabilities: tc.caps,
			})
			if err != nil || claim.Task == nil || claim.Task.ID != task.ID || claim.Attempt != 1 || claim.LeaseExpiry.IsZero() {
				t.Fatalf("claim with %s = %+v err %v, want task %s on attempt 1", tc.name, claim, err, task.ID)
			}
		})
	}
}

// TestClaimAcceptsEmptyCapabilityDeclaration proves an explicit empty list is valid and returns
// an empty claim without touching a queued task.
func TestClaimAcceptsEmptyCapabilityDeclaration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	before := storedTask(t, h, task.ID)
	auditBefore := len(allAuditEvents(t, h))

	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
		AgentID:               testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{},
	})
	if err != nil {
		t.Fatalf("empty capability declaration = %v, want an empty claim", err)
	}
	if claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() {
		t.Fatalf("empty capability declaration returned %+v, want no task", claim)
	}
	requireStoredTaskUnchanged(t, h, before)
	requireTaskAttempts(t, h, task.ID, 0)
	if got := len(allAuditEvents(t, h)); got != auditBefore {
		t.Fatalf("audit events = %d, want %d", got, auditBefore)
	}
}

// TestClaimEmptyCapabilityDeclarationRequiresAuthorization proves an empty declaration cannot
// downgrade an unauthorized caller into an empty 200 response.
func TestClaimEmptyCapabilityDeclarationRequiresAuthorization(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	before := storedTask(t, h, task.ID)
	narrowed := agentActor(testAgentID)
	narrowed.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testOtherNodeID}}

	for _, tc := range []struct {
		name  string
		actor app.Actor
	}{
		{"narrowed Agent scope", narrowed},
		{"human principal", operator()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claim, err := h.engine.ClaimTask(ctx, tc.actor, app.ClaimInput{
				AgentID:               testAgentID,
				SupportedCapabilities: []domain.AgentCapabilityKind{},
			})
			if !isPermissionDenied(err) {
				t.Fatalf("empty declaration for %s = %v, want permission_denied", tc.name, err)
			}
			if claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() || len(claim.Refusals) != 0 {
				t.Fatalf("denied empty declaration leaked %+v", claim)
			}
		})
	}
	requireStoredTaskUnchanged(t, h, before)
	requireTaskAttempts(t, h, task.ID, 0)
}

// TestClaimIntersectsServerAndDeclaredCapabilities covers the capability intersection on new
// claims: the server grant is the ceiling and the request declaration can only narrow it.
func TestClaimIntersectsServerAndDeclaredCapabilities(t *testing.T) {
	t.Parallel()
	const (
		dockerTaskID  = "19700000-0000-4000-8000-000000000001"
		systemdTaskID = "19700000-0000-4000-8000-000000000002"
	)

	t.Run("declared capabilities narrow the server grant", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		h := newHarness(t)
		setStoredAgentCapabilities(t, h,
			contract.AgentCapabilityKindSystemdLifecycle, contract.AgentCapabilityKindDockerLifecycle)
		setAgentHostWritePermissions(t, h,
			domain.PermissionSystemdUnitWrite, domain.PermissionDockerContainerWrite)
		seedApprovedTask(t, h, dockerTaskID, domain.OperationDockerRestart, testNow.Add(-2*time.Minute))
		seedApprovedTask(t, h, systemdTaskID, domain.OperationSystemdRestart, testNow.Add(-time.Minute))
		dockerBefore := storedTask(t, h, dockerTaskID)

		claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
			AgentID:               testAgentID,
			SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
		})
		if err != nil || claim.Task == nil || claim.Task.ID != systemdTaskID || claim.Attempt != 1 || claim.LeaseExpiry.IsZero() {
			t.Fatalf("claim = %+v err %v, want systemd task %s", claim, err, systemdTaskID)
		}
		requireStoredTaskUnchanged(t, h, dockerBefore)
		requireTaskAttempts(t, h, dockerTaskID, 0)
	})

	t.Run("client declaration cannot widen the server grant", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		h := newHarness(t)
		setStoredAgentCapabilities(t, h, contract.AgentCapabilityKindSystemdLifecycle)
		seedApprovedTask(t, h, dockerTaskID, domain.OperationDockerRestart, testNow.Add(-2*time.Minute))
		seedApprovedTask(t, h, systemdTaskID, domain.OperationSystemdRestart, testNow.Add(-time.Minute))
		dockerBefore := storedTask(t, h, dockerTaskID)

		claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
			AgentID: testAgentID,
			SupportedCapabilities: []domain.AgentCapabilityKind{
				contract.AgentCapabilityKindDockerLifecycle,
				contract.AgentCapabilityKindSystemdLifecycle,
			},
		})
		if err != nil || claim.Task == nil || claim.Task.ID != systemdTaskID || claim.Attempt != 1 {
			t.Fatalf("claim = %+v err %v, want systemd task %s", claim, err, systemdTaskID)
		}
		requireStoredTaskUnchanged(t, h, dockerBefore)
		requireTaskAttempts(t, h, dockerTaskID, 0)
	})

	t.Run("disjoint grants return an empty claim", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		h := newHarness(t)
		setStoredAgentCapabilities(t, h, contract.AgentCapabilityKindSystemdLifecycle)
		seedApprovedTask(t, h, dockerTaskID, domain.OperationDockerRestart, testNow.Add(-time.Minute))
		dockerBefore := storedTask(t, h, dockerTaskID)

		claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
			AgentID:               testAgentID,
			SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindDockerLifecycle},
		})
		if err != nil || claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() {
			t.Fatalf("disjoint claim = %+v err %v, want an empty claim", claim, err)
		}
		requireStoredTaskUnchanged(t, h, dockerBefore)
		requireTaskAttempts(t, h, dockerTaskID, 0)
	})

	t.Run("removed server capability leaves new work unclaimed", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		h := newHarness(t)
		setStoredAgentCapabilities(t, h)
		seedApprovedTask(t, h, systemdTaskID, domain.OperationSystemdRestart, testNow.Add(-time.Minute))
		systemdBefore := storedTask(t, h, systemdTaskID)

		claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
			AgentID:               testAgentID,
			SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
		})
		if err != nil || claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() {
			t.Fatalf("removed capability claim = %+v err %v, want an empty claim", claim, err)
		}
		requireStoredTaskUnchanged(t, h, systemdBefore)
		requireTaskAttempts(t, h, systemdTaskID, 0)
	})
}

// TestClaimReachesWorkBehindUnsupportedLocalCapabilities covers the 33-item priority case: when
// the server grants both capabilities but the request declares only systemd, 33 older Docker
// tasks must not consume the candidate window and hide the later systemd task.
func TestClaimReachesWorkBehindUnsupportedLocalCapabilities(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	setStoredAgentCapabilities(t, h,
		contract.AgentCapabilityKindSystemdLifecycle, contract.AgentCapabilityKindDockerLifecycle)
	setAgentHostWritePermissions(t, h,
		domain.PermissionSystemdUnitWrite, domain.PermissionDockerContainerWrite)
	createdAt := h.seedClaimBacklog(t, testNodeID, domain.OperationDockerRestart)
	h.insertPlan(t, testPlanID, "approved", "")
	local := h.submit(t, testPlanID)

	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
		AgentID:               testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	})
	if err != nil || claim.Task == nil || claim.Task.ID != local.ID || claim.Attempt != 1 ||
		claim.Task.Status() != contract.TaskStatusClaimed || claim.LeaseExpiry.IsZero() {
		t.Fatalf("claim = %+v err %v, want local task %s on attempt 1 with a lease", claim, err, local.ID)
	}
	for id, created := range createdAt {
		old := storedTask(t, h, id)
		if old.Status() != contract.TaskStatusApproved || old.ClaimedByAgentID != nil || old.LeaseExpiresAt != nil ||
			!old.CreatedAt.Equal(created) || !old.UpdatedAt.Equal(created) {
			t.Fatalf("claim changed unsupported task %s", id)
		}
		requireTaskAttempts(t, h, id, 0)
	}
}

// TestClaimHeldLeaseLocalCapabilityLossReturnsEmpty covers an existing lease whose task the
// request no longer declares support for. Even when another queued task matches the current
// declaration, the server returns an empty claim, keeps the old lease and does not audit a change.
func TestClaimHeldLeaseLocalCapabilityLossReturnsEmpty(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	setStoredAgentCapabilities(t, h,
		contract.AgentCapabilityKindSystemdLifecycle, contract.AgentCapabilityKindDockerLifecycle)
	setAgentHostWritePermissions(t, h,
		domain.PermissionSystemdUnitWrite, domain.PermissionDockerContainerWrite)
	h.insertPlan(t, testPlanID, "approved", "")
	held := h.submit(t, testPlanID)
	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
		AgentID:               testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	})
	if err != nil || claim.Task == nil || claim.Task.ID != held.ID || claim.Attempt != 1 || claim.LeaseExpiry.IsZero() {
		t.Fatalf("initial claim = %+v err %v, want task %s on attempt 1", claim, err, held.ID)
	}

	otherID := "19700000-0000-4000-8000-000000000101"
	seedApprovedTask(t, h, otherID, domain.OperationDockerRestart, h.clock.Now())
	heldBefore := storedTask(t, h, held.ID)
	otherBefore := storedTask(t, h, otherID)
	heldAuditBefore := len(h.auditEvents(t, held.ID))
	auditBefore := len(allAuditEvents(t, h))

	empty, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
		AgentID:               testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindDockerLifecycle},
	})
	if err != nil {
		t.Fatalf("claim after local capability loss = %v, want an empty claim", err)
	}
	if empty.Task != nil || empty.Attempt != 0 || !empty.LeaseExpiry.IsZero() {
		t.Fatalf("claim after local capability loss = %+v, want no task", empty)
	}
	if empty.Refusals[string(domain.ClaimRejectedCapability)] != 1 {
		t.Fatalf("refusals = %v, want one %s", empty.Refusals, domain.ClaimRejectedCapability)
	}
	requireStoredTaskUnchanged(t, h, heldBefore)
	requireStoredTaskUnchanged(t, h, otherBefore)
	requireTaskAttempts(t, h, held.ID, 1)
	requireTaskAttempts(t, h, otherID, 0)
	if got := len(h.auditEvents(t, held.ID)); got != heldAuditBefore {
		t.Fatalf("held task audit events = %d, want %d", got, heldAuditBefore)
	}
	if got := len(allAuditEvents(t, h)); got != auditBefore {
		t.Fatalf("audit events = %d, want %d", got, auditBefore)
	}
}

// TestClaimHeldLeaseLocalCapabilityRestoreKeepsAttemptAcrossReopen covers local capability loss
// and restoration across a store reopen: the same task, attempt and lease are returned with no
// new audit event.
func TestClaimHeldLeaseLocalCapabilityRestoreKeepsAttemptAcrossReopen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	setStoredAgentCapabilities(t, h,
		contract.AgentCapabilityKindSystemdLifecycle, contract.AgentCapabilityKindDockerLifecycle)
	setAgentHostWritePermissions(t, h,
		domain.PermissionSystemdUnitWrite, domain.PermissionDockerContainerWrite)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
		AgentID:               testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	})
	if err != nil || claim.Task == nil || claim.Task.ID != task.ID || claim.Attempt != 1 || claim.LeaseExpiry.IsZero() {
		t.Fatalf("initial claim = %+v err %v, want task %s on attempt 1", claim, err, task.ID)
	}
	lease := claim.LeaseExpiry
	heldBefore := storedTask(t, h, task.ID)
	auditBefore := len(h.auditEvents(t, task.ID))
	totalBefore := len(allAuditEvents(t, h))

	lost, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
		AgentID:               testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindDockerLifecycle},
	})
	if err != nil || lost.Task != nil || lost.Attempt != 0 || !lost.LeaseExpiry.IsZero() {
		t.Fatalf("claim after local capability loss = %+v err %v, want an empty claim", lost, err)
	}
	requireStoredTaskUnchanged(t, h, heldBefore)
	requireTaskAttempts(t, h, task.ID, 1)

	h = reopenClaimReplayHarness(t, h)
	stillLost, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
		AgentID:               testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindDockerLifecycle},
	})
	if err != nil || stillLost.Task != nil || stillLost.Attempt != 0 || !stillLost.LeaseExpiry.IsZero() {
		t.Fatalf("claim after reopen with local capability loss = %+v err %v, want an empty claim", stillLost, err)
	}
	requireStoredTaskUnchanged(t, h, heldBefore)

	restored, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
		AgentID:               testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	})
	if err != nil || restored.Task == nil || restored.Task.ID != task.ID || restored.Attempt != 1 ||
		!restored.LeaseExpiry.Equal(lease) || restored.Task.Status() != contract.TaskStatusClaimed {
		t.Fatalf("restored claim = %+v err %v, want task %s attempt 1 lease %s", restored, err, task.ID, lease)
	}
	requireStoredTaskUnchanged(t, h, heldBefore)
	attempts := requireTaskAttempts(t, h, task.ID, 1)
	if attempts[0].Attempt != 1 || !attempts[0].LeaseExpiresAt.Equal(lease) {
		t.Fatalf("attempts after restore = %+v, want attempt 1 lease %s", attempts, lease)
	}
	if got := len(h.auditEvents(t, task.ID)); got != auditBefore {
		t.Fatalf("task audit events = %d, want %d", got, auditBefore)
	}
	if got := len(allAuditEvents(t, h)); got != totalBefore {
		t.Fatalf("audit events = %d, want %d", got, totalBefore)
	}
}

// TestClaimHeldLeaseServerCapabilityRemovalIsDenied proves a server-side capability removal
// rejects the held-lease poll with permission_denied without leaking the old task, and that
// restoring the grant returns the same attempt and lease.
func TestClaimHeldLeaseServerCapabilityRemovalIsDenied(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
		AgentID:               testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	})
	if err != nil || claim.Task == nil || claim.Task.ID != task.ID || claim.Attempt != 1 || claim.LeaseExpiry.IsZero() {
		t.Fatalf("initial claim = %+v err %v, want task %s on attempt 1", claim, err, task.ID)
	}
	lease := claim.LeaseExpiry
	heldBefore := storedTask(t, h, task.ID)
	auditBefore := len(h.auditEvents(t, task.ID))

	setStoredAgentCapabilities(t, h, contract.AgentCapabilityKindDockerLifecycle)
	denied, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
		AgentID:               testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	})
	if !isPermissionDenied(err) {
		t.Fatalf("claim after server capability removal = %v, want permission_denied", err)
	}
	if denied.Task != nil || denied.Attempt != 0 || !denied.LeaseExpiry.IsZero() || len(denied.Refusals) != 0 {
		t.Fatalf("denied claim leaked held task data: %+v", denied)
	}
	if strings.Contains(err.Error(), task.ID) {
		t.Fatalf("denial exposed the held task id: %v", err)
	}
	requireStoredTaskUnchanged(t, h, heldBefore)
	requireTaskAttempts(t, h, task.ID, 1)
	if got := len(h.auditEvents(t, task.ID)); got != auditBefore {
		t.Fatalf("task audit events after denial = %d, want %d", got, auditBefore)
	}

	setStoredAgentCapabilities(t, h, contract.AgentCapabilityKindSystemdLifecycle)
	restored, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
		AgentID:               testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	})
	if err != nil || restored.Task == nil || restored.Task.ID != task.ID || restored.Attempt != 1 || !restored.LeaseExpiry.Equal(lease) {
		t.Fatalf("restored claim = %+v err %v, want task %s attempt 1 lease %s", restored, err, task.ID, lease)
	}
	requireStoredTaskUnchanged(t, h, heldBefore)
	requireTaskAttempts(t, h, task.ID, 1)
	if got := len(h.auditEvents(t, task.ID)); got != auditBefore {
		t.Fatalf("task audit events after restore = %d, want %d", got, auditBefore)
	}
}

// TestClaimDoesNotSendTaskTypeWithoutCapability proves an unmapped task type is never handed
// out, even when the request declares capabilities the Agent holds, and does not block valid work.
func TestClaimDoesNotSendTaskTypeWithoutCapability(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	unmappedID := "19700000-0000-4000-8000-000000000201"
	seedApprovedTask(t, h, unmappedID, "shell.exec", testNow.Add(-time.Minute))
	unmappedBefore := storedTask(t, h, unmappedID)
	auditBefore := len(allAuditEvents(t, h))

	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
		AgentID:               testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	})
	if err != nil {
		t.Fatalf("claim with only an unmapped task type = %v, want an empty claim", err)
	}
	if claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() {
		t.Fatalf("claim with only an unmapped task type = %+v, want no task", claim)
	}
	requireStoredTaskUnchanged(t, h, unmappedBefore)
	requireTaskAttempts(t, h, unmappedID, 0)
	if got := len(h.auditEvents(t, unmappedID)); got != 0 {
		t.Fatalf("unmapped task audit events = %d, want 0", got)
	}
	if got := len(allAuditEvents(t, h)); got != auditBefore {
		t.Fatalf("audit events = %d, want %d", got, auditBefore)
	}

	h.insertPlan(t, testPlanID, "approved", "")
	valid := h.submit(t, testPlanID)
	claimed, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
		AgentID:               testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	})
	if err != nil || claimed.Task == nil || claimed.Task.ID != valid.ID || claimed.Attempt != 1 {
		t.Fatalf("claim behind unmapped task = %+v err %v, want valid task %s", claimed, err, valid.ID)
	}
	requireStoredTaskUnchanged(t, h, unmappedBefore)
	requireTaskAttempts(t, h, unmappedID, 0)
	if got := len(h.auditEvents(t, unmappedID)); got != 0 {
		t.Fatalf("unmapped task audit events = %d, want 0", got)
	}
}
