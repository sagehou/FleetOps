package tasks

import (
	"context"
	"errors"
	"slices"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// ChangeGrantsTx runs inside the authorization writer. Compare both sides of
// the change at the same instant. A task waiting for an offline Agent or an
// already expired lease must not become a revocation due to an unrelated edit.
// The caller invokes the notification only after its outer transaction commits.
func (s *Service) ChangeGrantsTx(ctx context.Context, repos persistence.Repositories, change func() error) (func(), error) {
	now := s.Now()
	before, err := liveAuthority(ctx, repos, now)
	if err != nil {
		return nil, err
	}
	if err := change(); err != nil {
		return nil, err
	}
	if len(before) == 0 {
		return nil, nil
	}
	after := newGrantView(ctx, repos)
	var changed []domain.Task
	for _, prior := range before {
		task, err := repos.Tasks().GetTask(ctx, prior.id)
		if err != nil {
			return nil, err
		}
		current, err := after.authority(task)
		if err != nil {
			return nil, err
		}
		if (prior.creator && !current.creator) || (prior.executor && !current.executor) {
			if err := s.revokePending(ctx, repos, &task, now, "permission_revoked"); err != nil {
				return nil, err
			}
			changed = append(changed, task)
		}
	}
	if len(changed) == 0 {
		return nil, nil
	}
	return func() { s.notifyRevocations(ctx, changed) }, nil
}

// Keep only IDs and eligibility bits across the mutation. Task payloads and
// audit details never cross the transaction boundary in this snapshot.
type taskAuthority struct {
	id       domain.TaskID
	creator  bool
	executor bool
}

func liveAuthority(ctx context.Context, repos persistence.Repositories, now domain.Timestamp) ([]taskAuthority, error) {
	filter := persistence.TaskFilter{Statuses: []domain.TaskStatus{
		contract.TaskStatusQueued, contract.TaskStatusAwaitingApproval, contract.TaskStatusApproved,
		contract.TaskStatusClaimed, contract.TaskStatusRunning,
	}}
	view := newGrantView(ctx, repos)
	var result []taskAuthority
	page := persistence.Page{Limit: persistence.MaxPageLimit}
	for {
		batch, err := repos.Tasks().ListTasks(ctx, filter, page)
		if err != nil {
			return nil, err
		}
		for _, row := range batch.Items {
			if row.LeaseExpiresAt != nil {
				if !now.Before(*row.LeaseExpiresAt) {
					continue
				}
			} else if row.ExpiresAt != nil && !now.Before(*row.ExpiresAt) {
				continue
			}
			task, err := repos.Tasks().GetTask(ctx, row.ID)
			if err != nil {
				return nil, err
			}
			prior, err := view.authority(task)
			if err != nil {
				return nil, err
			}
			if prior.creator || prior.executor {
				result = append(result, prior)
			}
		}
		if !batch.HasMore {
			return result, nil
		}
		if batch.NextCursor == "" || batch.NextCursor == page.Cursor {
			return nil, errors.New("task authorization scan made no progress")
		}
		page.Cursor = batch.NextCursor
	}
}

type grantView struct {
	ctx      context.Context
	repos    persistence.Repositories
	users    map[domain.UserID]app.Actor
	agents   map[domain.AgentIdentityID]claimSnapshot
	allKnown bool
}

func newGrantView(ctx context.Context, repos persistence.Repositories) *grantView {
	return &grantView{
		ctx:    ctx,
		repos:  repos,
		users:  make(map[domain.UserID]app.Actor),
		agents: make(map[domain.AgentIdentityID]claimSnapshot),
	}
}

func (v *grantView) agent(id domain.AgentIdentityID) (claimSnapshot, error) {
	if cached, ok := v.agents[id]; ok {
		return cached, nil
	}
	identity, err := v.repos.Agents().GetAgentIdentity(v.ctx, id)
	if err != nil {
		return claimSnapshot{}, err
	}
	grants, err := agents.CurrentAgentGrants(v.ctx, v.repos, identity)
	if errors.Is(err, agents.ErrInvalidToken) {
		v.agents[id] = claimSnapshot{}
		return claimSnapshot{}, nil
	}
	if err != nil {
		return claimSnapshot{}, err
	}
	node, err := v.repos.Nodes().GetNode(v.ctx, identity.NodeID)
	if err != nil {
		return claimSnapshot{}, err
	}
	candidate := claimSnapshot{
		ClaimContext: domain.ClaimContext{
			AgentID:       id,
			NodeID:        identity.NodeID,
			NodeGroupID:   node.NodeGroupID,
			Scopes:        grants.Scopes,
			CoversAnyNode: grants.HasInstanceScope(),
		},
		grants: grants,
	}
	v.agents[id] = candidate
	return candidate, nil
}

func (v *grantView) loadAgents() error {
	if v.allKnown {
		return nil
	}
	filter := persistence.AgentFilter{Statuses: []domain.AgentIdentityStatus{contract.AgentIdentityStatusActive}}
	page := persistence.Page{Limit: persistence.MaxPageLimit}
	for {
		batch, err := v.repos.Agents().ListAgentIdentities(v.ctx, filter, page)
		if err != nil {
			return err
		}
		for _, agent := range batch.Items {
			// List rows omit per-identity capabilities.
			if _, err := v.agent(agent.ID); err != nil {
				return err
			}
		}
		if !batch.HasMore {
			v.allKnown = true
			return nil
		}
		if batch.NextCursor == "" || batch.NextCursor == page.Cursor {
			return errors.New("agent authorization scan made no progress")
		}
		page.Cursor = batch.NextCursor
	}
}

func (v *grantView) creator(principal domain.Principal) (app.Actor, error) {
	if principal.Kind == contract.PrincipalKindAgent {
		agent, err := v.agent(principal.ID)
		return agent.grants, err
	}
	if principal.Kind != contract.PrincipalKindUser {
		return app.Actor{}, nil
	}
	if cached, ok := v.users[principal.ID]; ok {
		return cached, nil
	}
	user, err := currentPrincipal(v.ctx, v.repos, principal)
	if problem, ok := app.AsAuthError(err); ok && problem.Code == app.AuthCodePermissionDenied {
		return app.Actor{}, nil
	}
	if err != nil {
		return app.Actor{}, err
	}
	v.users[principal.ID] = user
	return user, nil
}

func (v *grantView) authority(task domain.Task) (taskAuthority, error) {
	creator, err := v.creator(task.CreatedBy)
	if err != nil {
		return taskAuthority{}, err
	}
	result := taskAuthority{id: task.ID}
	result.creator = creator.Can(domain.PermissionTasksOperate) && holdsStepPermissions(creator, task) &&
		coversTargets(v.ctx, v.repos, creator, task.Targets)
	if task.ClaimedByAgentID != nil {
		holder, err := v.agent(*task.ClaimedByAgentID)
		if err != nil {
			return taskAuthority{}, err
		}
		result.executor = v.canExecute(holder, task)
		return result, nil
	}
	if err := v.loadAgents(); err != nil {
		return taskAuthority{}, err
	}
	for _, candidate := range v.agents {
		if v.canExecute(candidate, task) {
			result.executor = true
			break
		}
	}
	return result, nil
}

func (v *grantView) canExecute(candidate claimSnapshot, task domain.Task) bool {
	return candidate.CoversTaskTarget(task) && holdsStepPermissions(candidate.grants, task) &&
		coversTargets(v.ctx, v.repos, candidate.grants, task.Targets)
}

func holdsStepPermissions(actor app.Actor, task domain.Task) bool {
	if len(task.Steps) == 0 {
		return false
	}
	for _, step := range task.Steps {
		permission, capability, known := domain.HostWriteRequirement(step.Operation)
		if !known || task.Type != step.Operation || !actor.Can(permission) {
			return false
		}
		if actor.Principal.Kind == contract.PrincipalKindAgent && !slices.Contains(actor.Capabilities, capability) {
			return false
		}
	}
	return true
}
