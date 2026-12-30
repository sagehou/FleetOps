package tasks_test

import (
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Commit a competing write after candidate selection but before the claim
// transaction opens. No timing or scheduling assumption determines the winner.
func TestClaimRechecksGrantsInWriter(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"server capability", "agent scope", "owner scope"} {
		t.Run(change, func(t *testing.T) {
			ctx := t.Context()
			barrier := &disableBeforeWrite{}
			h := newHarnessWith(t, func(cfg *tasks.Config) {
				barrier.TransactionRunner = cfg.Tx
				cfg.Tx = barrier
			})
			h.insertPlan(t, testPlanID, "approved", "")
			task := h.submit(t, testPlanID)
			barrier.disable = func() error {
				other := []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testOtherNodeID}}
				switch change {
				case "server capability":
					return h.store.Agents().SetAgentCapabilities(ctx, testAgentID, nil, testUserID, testNow)
				case "agent scope":
					return h.store.RBAC().SetAgentScopeGrants(ctx, testAgentID, other, testUserID, testNow)
				default:
					return h.store.Auth().SetScopes(ctx, testUserID, other)
				}
			}
			claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{
				AgentID:               testAgentID,
				SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
			})
			if barrier.disable != nil || !isPermissionDenied(err) || claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() {
				t.Fatalf("expected denial inside writer without work, got %+v, %v", claim, err)
			}
			current, err := h.store.Tasks().GetTask(ctx, task.ID)
			if err != nil || current.Status() != contract.TaskStatusApproved || current.ClaimedByAgentID != nil || current.LeaseExpiresAt != nil {
				t.Fatalf("unexpected task after denial: %+v, %v", current, err)
			}
			attempts, err := h.store.Tasks().ListTaskAttempts(ctx, task.ID)
			if err != nil || len(attempts) != 0 {
				t.Fatalf("attempts after denial: %v, %v", attempts, err)
			}
		})
	}
}
