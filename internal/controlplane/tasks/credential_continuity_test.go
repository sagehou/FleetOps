package tasks_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneagents "github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/controlplane/credentials"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestAcceptedTaskSurvivesCredentialExpiry is the real Task Engine half of "access-token expiry
// blocks new requests but does not cancel accepted work". It submits and claims a real task with
// an actor resolved from a real static credential, advances past the credential expiry, and then
// queries and reports the task through the same Task Engine. A fresh authentication must fail.
func TestAcceptedTaskSurvivesCredentialExpiry(t *testing.T) {
	h := newHarnessWith(t, func(cfg *tasks.Config) {
		// The token is intentionally shorter-lived than the task lease and TTL so the test
		// observes expiry, not an unrelated lease or TTL sweep.
		cfg.LeaseDuration = 10 * time.Minute
		cfg.TaskTTL = 12 * time.Hour
	})
	ctx := context.Background()
	if err := h.store.Auth().SetRole(ctx, testUserID, domain.RoleOperator, testUserID, testNow); err != nil {
		t.Fatalf("set owner role: %v", err)
	}
	if err := h.store.Auth().SetScopes(ctx, testUserID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		t.Fatalf("set owner scopes: %v", err)
	}
	agentService, err := controlplaneagents.New(controlplaneagents.Config{
		Store:       h.store,
		Clock:       h.clock,
		TaskRevoker: h.engine,
	})
	if err != nil {
		t.Fatalf("build agent service: %v", err)
	}
	credentialService, err := credentials.New(credentials.Config{
		Store:  h.store,
		Agents: agentService,
		Clock:  h.clock,
		Issuer: "fleetops",
	})
	if err != nil {
		t.Fatalf("build credential service: %v", err)
	}
	if err := h.store.RBAC().SetAgentPermissionGrants(ctx, testAgentID,
		[]domain.Permission{domain.PermissionTasksRead, domain.PermissionTasksOperate}, testUserID, testNow); err != nil {
		t.Fatalf("grant task permissions: %v", err)
	}
	expires := h.clock.Now().Add(5 * time.Minute)
	issued, err := credentialService.CreateCredential(ctx, operator(), app.CredentialCreateInput{
		AgentID: testAgentID, Kind: domain.CredentialKindStaticToken, Name: "task-holder", ExpiresAt: &expires,
	})
	if err != nil {
		t.Fatalf("create static credential: %v", err)
	}
	actor, err := credentialService.AuthenticateBearer(ctx, issued.Secret)
	if err != nil {
		t.Fatalf("authenticate token: %v", err)
	}

	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	claim, err := h.engine.ClaimTask(ctx, actor, app.ClaimInput{AgentID: testAgentID, SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle}})
	if err != nil {
		t.Fatalf("claim task: %v", err)
	}
	if claim.Task == nil || claim.Task.ID != task.ID {
		t.Fatalf("claim = %+v, want task %s", claim, task.ID)
	}

	// The token expires; the accepted task and its lease outlive it.
	h.clock.Advance(6 * time.Minute)
	queried, err := h.engine.GetTask(ctx, actor, task.ID)
	if err != nil {
		t.Fatalf("query accepted task after token expiry: %v", err)
	}
	if queried.ID != task.ID || queried.ClaimedByAgentID == nil || *queried.ClaimedByAgentID != testAgentID {
		t.Fatalf("queried task = %+v", queried)
	}
	done, err := h.engine.ReportTaskResult(ctx, actor, app.TaskResultReport{
		TaskID: task.ID, AgentID: testAgentID, Attempt: claim.Attempt,
		Result: domain.TaskResult{Outcome: domain.TaskOutcomeSucceeded},
	})
	if err != nil {
		t.Fatalf("report accepted task after token expiry: %v", err)
	}
	if done.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("task status = %q, want succeeded", done.Status())
	}

	if _, err := credentialService.AuthenticateBearer(ctx, issued.Secret); err == nil {
		t.Fatal("a new request with the expired token was accepted")
	}
}
