package tasks

import (
	"context"
	"errors"
	"slices"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Keep the server grant separate from this poll's executable subset. Only
// the latter participates in candidate ranking and task eligibility.
type claimSnapshot struct {
	domain.ClaimContext
	grants app.Actor
}

func loadClaimSnapshot(ctx context.Context, repos persistence.Repositories, actor app.Actor, declared []domain.AgentCapabilityKind, now domain.Timestamp) (claimSnapshot, error) {
	agent, err := repos.Agents().GetAgentIdentity(ctx, actor.Principal.ID)
	if errors.Is(err, persistence.ErrNotFound) {
		return claimSnapshot{}, app.NewAuthError(app.AuthCodeUnauthenticated, "agent identity unavailable")
	}
	if err != nil {
		return claimSnapshot{}, err
	}
	grants, err := agents.CurrentAgentGrants(ctx, repos, agent)
	if errors.Is(err, agents.ErrInvalidToken) {
		return claimSnapshot{}, app.NewAuthError(app.AuthCodeUnauthenticated, "agent identity unavailable")
	}
	if err != nil {
		return claimSnapshot{}, err
	}
	node, err := repos.Nodes().GetNode(ctx, agent.NodeID)
	if err != nil {
		return claimSnapshot{}, err
	}
	current := claimSnapshot{
		ClaimContext: domain.ClaimContext{
			AgentID:       agent.ID,
			NodeID:        agent.NodeID,
			NodeGroupID:   node.NodeGroupID,
			Scopes:        grants.Scopes,
			CoversAnyNode: grants.HasInstanceScope(),
			Now:           now,
		},
		grants: grants,
	}
	if actor.OwningUserID == nil || *actor.OwningUserID != agent.OwningUserID || !current.CoversNode() ||
		!domain.ScopeCoversNode(actor.Scopes, agent.NodeID, node.NodeGroupID) {
		return claimSnapshot{}, app.NewAuthError(app.AuthCodePermissionDenied, "agent grant does not cover its node")
	}
	for _, permission := range actor.Permissions {
		if !slices.Contains(grants.Permissions, permission) {
			return claimSnapshot{}, app.NewAuthError(app.AuthCodePermissionDenied, "agent permissions changed during claim")
		}
	}
	for _, kind := range declared {
		if slices.Contains(grants.Capabilities, kind) {
			current.Capabilities = append(current.Capabilities, kind)
		}
	}
	return current, nil
}

func (c claimSnapshot) sameGrants(other claimSnapshot) bool {
	sameGroup := c.NodeGroupID == other.NodeGroupID ||
		(c.NodeGroupID != nil && other.NodeGroupID != nil && *c.NodeGroupID == *other.NodeGroupID)
	return c.NodeID == other.NodeID && sameGroup && c.grants.SameAgentGrants(other.grants)
}

func (c claimSnapshot) checkHeld(ctx context.Context, repos persistence.Repositories, task domain.Task) error {
	required, known := domain.CapabilityForTaskType(task.Type)
	if !known || !c.CoversTaskTarget(task) || !slices.Contains(c.grants.Capabilities, required) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "agent grant no longer covers held work")
	}
	return checkTaskPrincipals(ctx, repos, task, c.grants)
}

func (c claimSnapshot) replay(ctx context.Context, repos persistence.Repositories, task domain.Task) (app.TaskClaim, error) {
	if err := c.checkHeld(ctx, repos, task); err != nil {
		return app.TaskClaim{}, err
	}
	required, _ := domain.CapabilityForTaskType(task.Type)
	if !slices.Contains(c.Capabilities, required) {
		return app.TaskClaim{
			ServerTime: c.Now,
			Refusals:   map[string]int{string(domain.ClaimRejectedCapability): 1},
			EndPoll:    true,
		}, nil
	}
	return claimResult(ctx, repos, task, c.Now)
}
