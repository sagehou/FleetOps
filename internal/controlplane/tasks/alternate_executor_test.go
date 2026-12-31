package tasks_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneagents "github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

const (
	alternateOwnerID     = "12121212-1212-4212-8212-121212121212"
	alternateAgentID     = "23232323-2323-4232-8232-232323232323"
	alternateThirdNodeID = "34343434-3434-4434-8434-343434343434"
)

type mixedTaskSpec struct {
	id      domain.TaskID
	creator domain.Principal
	targets []domain.ResourceScope
}

func mixedNodeTargets(secondNodeID string) []domain.ResourceScope {
	return []domain.ResourceScope{
		{Type: contract.ScopeTypeNode, ID: testNodeID},
		{Type: contract.ScopeTypeNode, ID: secondNodeID},
	}
}

func prepareAlternateOwner(t *testing.T, h *harness) domain.Principal {
	t.Helper()
	ctx := t.Context()
	if err := h.store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: alternateOwnerID, Username: "alternate-owner", DisplayName: "Alternate Owner",
		Status: persistence.UserStatusActive, CreatedAt: testNow, UpdatedAt: testNow,
	}); err != nil {
		t.Fatalf("create alternate owner: %v", err)
	}
	if err := h.store.Auth().SetRole(ctx, alternateOwnerID, domain.RoleOperator, alternateOwnerID, testNow); err != nil {
		t.Fatalf("set alternate owner role: %v", err)
	}
	if err := h.store.Auth().SetScopes(ctx, alternateOwnerID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		t.Fatalf("set alternate owner scopes: %v", err)
	}
	roles, err := h.store.RBAC().ListUserCustomRoles(ctx, testUserID)
	if err != nil {
		t.Fatalf("list shared roles: %v", err)
	}
	roleIDs := make([]domain.CustomRoleID, 0, len(roles))
	for _, role := range roles {
		roleIDs = append(roleIDs, role.ID)
	}
	if err := h.store.RBAC().SetUserCustomRoles(ctx, alternateOwnerID, roleIDs, testUserID, testNow); err != nil {
		t.Fatalf("bind shared roles: %v", err)
	}
	actor, err := authsvc.CurrentUserGrants(ctx, h.store, alternateOwnerID)
	if err != nil {
		t.Fatalf("resolve alternate owner grants: %v", err)
	}
	return actor.Principal
}

func seedMixedTasks(t *testing.T, h *harness, specs []mixedTaskSpec) {
	t.Helper()
	err := h.store.WriteTx(t.Context(), func(ctx context.Context, repos persistence.Repositories) error {
		for _, spec := range specs {
			task, err := domain.HydrateTask(spec.id, contract.TaskStatusApproved, domain.OperationSystemdRestart,
				contract.RiskLevelHigh, spec.creator)
			if err != nil {
				return err
			}
			step, err := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial,
				domain.OperationSystemdRestart)
			if err != nil {
				return err
			}
			step.FailurePolicy = contract.TaskStepFailurePolicyStopDependents
			step.ParametersHash = "sha256:params"
			task.Steps = []domain.TaskStep{*step}
			task.PlanFingerprint = testFingerprint
			task.Targets = append([]domain.ResourceScope(nil), spec.targets...)
			task.CreatedAt, task.UpdatedAt = testNow, testNow
			expires := testNow.Add(time.Hour)
			task.ExpiresAt = &expires
			if err := repos.Tasks().CreateTask(ctx, *task); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed mixed tasks: %v", err)
	}
}

func seedAlternateThirdNode(t *testing.T, h *harness) {
	t.Helper()
	node, err := domain.NewNode(alternateThirdNodeID, "node-third", testNow)
	if err != nil {
		t.Fatalf("build third node: %v", err)
	}
	if err := node.ApplyTrigger("enrollment_completed", testNow); err != nil {
		t.Fatalf("activate third node: %v", err)
	}
	if err := h.store.Nodes().CreateNode(t.Context(), *node); err != nil {
		t.Fatalf("create third node: %v", err)
	}
}

func seedAlternateAgent(t *testing.T, h *harness, mode string) app.Actor {
	t.Helper()
	ctx := t.Context()
	seedAlternateThirdNode(t, h)
	agent, err := domain.NewAgentIdentity(alternateAgentID, alternateThirdNodeID, "alternate-fingerprint",
		contract.AgentKeyAlgorithmMLDsaX65, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.ApplyTrigger("enrollment_consumed", testNow); err != nil {
		t.Fatal(err)
	}
	if mode != "missing_capability" {
		agent.Capabilities = []domain.AgentCapability{{Kind: contract.AgentCapabilityKindSystemdLifecycle}}
	}
	if err := h.store.Agents().CreateAgentIdentity(ctx, *agent, alternateOwnerID); err != nil {
		t.Fatal(err)
	}
	permission := domain.PermissionSystemdUnitWrite
	if mode == "wrong_write" {
		permission = domain.PermissionPackageUpgrade
	}
	if err := h.store.RBAC().SetAgentPermissionGrants(ctx, agent.ID, []domain.Permission{permission}, alternateOwnerID, testNow); err != nil {
		t.Fatal(err)
	}
	scope := mixedNodeTargets(alternateThirdNodeID)
	if mode == "partial_scope" {
		scope = scope[1:]
	}
	if err := h.store.RBAC().SetAgentScopeGrants(ctx, agent.ID, scope, alternateOwnerID, testNow); err != nil {
		t.Fatal(err)
	}
	stored, err := h.store.Agents().GetAgentIdentity(ctx, agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	actor, err := controlplaneagents.CurrentAgentGrants(ctx, h.store, stored)
	if err != nil {
		t.Fatal(err)
	}
	actor.Transport = domain.TransportAgent
	return actor
}

func TestRevocationPreservesAlternateExecutor(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"agent", "owner", "partial_scope", "wrong_write", "missing_capability"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			h := newHarness(t)
			creator := prepareAlternateOwner(t, h)
			alternate := seedAlternateAgent(t, h, mode)
			// The original Agent can execute all the mixed targets before revocation.
			if err := h.store.RBAC().SetAgentScopeGrants(ctx, testAgentID, []domain.ResourceScope{domain.InstanceScope()}, testUserID, testNow); err != nil {
				t.Fatal(err)
			}
			preserve := mode == "agent" || mode == "owner"
			count := 1
			if preserve {
				count = persistence.MaxPageLimit
			}
			want := make(map[string]domain.TaskStatus)
			var specs []mixedTaskSpec
			for i := range count + 2 {
				id := fmt.Sprintf("cafe0000-0000-4000-8000-%012d", i)
				spec := mixedTaskSpec{id: id, creator: creator, targets: mixedNodeTargets(alternateThirdNodeID)}
				want[id] = contract.TaskStatusCancelled
				switch {
				case i == count:
					spec.targets = append(spec.targets, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: testOtherNodeID})
				case i == count+1 && mode == "owner":
					spec.creator = operator().Principal
				case i == count+1:
					spec.targets = mixedNodeTargets(testOtherNodeID)
				case preserve:
					want[id] = contract.TaskStatusApproved
				}
				specs = append(specs, spec)
			}
			seedMixedTasks(t, h, specs)
			if mode == "owner" {
				if err := accountDisable(t, h)(); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := newAgentService(t, h).RevokeAgent(ctx, operator(), testAgentID, "operator", ""); err != nil {
					t.Fatal(err)
				}
			}
			checkRevocationBatch(t, h, want, true)
			if preserve {
				input := systemdClaim()
				input.AgentID = alternateAgentID
				claim, err := h.engine.ClaimTask(ctx, alternate, input)
				if err != nil || claim.Task == nil || want[claim.Task.ID] != contract.TaskStatusApproved {
					t.Fatalf("alternate Agent failed to claim retained work: %v", err)
				}
			}
		})
	}
}
