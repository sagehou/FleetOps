package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// EffectivePolicyForNode resolves node > node-group > global precedence for one node.
//
// It is the read surface the policy API exposes. The Agent configuration endpoint uses the
// same resolution path, so the value an operator sees and the value an Agent applies cannot
// diverge.
func (s *Service) EffectivePolicyForNode(ctx context.Context, actor app.Actor, nodeID domain.NodeID) (domain.EffectiveCollectionPolicy, error) {
	if nodeID == "" {
		return domain.EffectiveCollectionPolicy{}, fmt.Errorf("%w: node id is required", ErrInvalidPolicy)
	}
	node, err := s.nodes.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.EffectiveCollectionPolicy{}, ErrNotFound
		}
		return domain.EffectiveCollectionPolicy{}, err
	}
	if err := authorizeNodeRead(actor, node); err != nil {
		return domain.EffectiveCollectionPolicy{}, err
	}
	return s.resolveEffective(ctx, node)
}

// resolveEffective merges the three policy tiers for one node.
//
// Precedence is the contract's, unchanged: a node policy wins over a node-group policy, and a
// node-group policy wins over the global one. The policy itself is complete, so the narrowest
// defined scope supplies every effective value and `resolved_from` names that scope. This is
// what lets an Agent accept one resolved object instead of merging partial documents itself.
func (s *Service) resolveEffective(ctx context.Context, node domain.Node) (domain.EffectiveCollectionPolicy, error) {
	global, err := s.policyForScope(ctx, contract.CollectionPolicyScopeGlobal, nil)
	if err != nil {
		return domain.EffectiveCollectionPolicy{}, err
	}
	group, err := s.resolveGroupPolicy(ctx, node.NodeGroupID)
	if err != nil {
		return domain.EffectiveCollectionPolicy{}, err
	}
	nodePolicy, err := s.policyForScope(ctx, contract.CollectionPolicyScopeNode, &node.ID)
	if err != nil {
		return domain.EffectiveCollectionPolicy{}, err
	}
	if global == nil && group == nil && nodePolicy == nil {
		return domain.EffectiveCollectionPolicy{}, ErrNoPolicy
	}
	effective, err := domain.ResolveEffectivePolicy(global, group, nodePolicy, contract.SamplingTierNormal)
	if err != nil {
		return domain.EffectiveCollectionPolicy{}, fmt.Errorf("%w: %w", ErrConflict, err)
	}
	return effective, nil
}

// policyForScope returns a policy, treating a missing one as "not defined at this tier".
func (s *Service) policyForScope(ctx context.Context, scope domain.CollectionPolicyScope, scopeID *string) (*domain.CollectionPolicy, error) {
	policy, err := s.repository.GetPolicyForScope(ctx, scope, scopeID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return nil, nil
		}
		return nil, mapPolicyError(err)
	}
	return &policy, nil
}

// resolveGroupPolicy returns the nearest applicable node-group policy.
//
// The explicit conflict rule for nested groups:
//
//   - a node's direct group is considered first, then each ancestor;
//   - the nearest active group that has a policy wins, and farther ancestors are ignored;
//   - an archived group contributes nothing, so archiving a group falls back to its parent
//     rather than freezing a policy forever;
//   - a cycle in the ancestry is a conflict, never a silent choice.
//
// There is no inheritance *between* group policies: a group's policy is complete, so the
// nearest definition replaces a farther one instead of being field-merged with it. That rule
// is what makes an operator's expectation deterministic when two groups in one ancestry both
// define a policy.
func (s *Service) resolveGroupPolicy(ctx context.Context, groupID *domain.NodeGroupID) (*domain.CollectionPolicy, error) {
	visited := make(map[string]struct{}, 4)
	current := groupID
	for current != nil {
		id := *current
		if _, seen := visited[id]; seen {
			return nil, fmt.Errorf("%w: node group ancestry contains a cycle at %s", ErrConflict, id)
		}
		visited[id] = struct{}{}

		group, err := s.groups.GetNodeGroup(ctx, id)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return nil, fmt.Errorf("%w: node group %s does not exist", ErrConflict, id)
			}
			return nil, err
		}
		if group.Status() == contract.NodeGroupStatusActive {
			policy, err := s.policyForScope(ctx, contract.CollectionPolicyScopeNodeGroup, &id)
			if err != nil {
				return nil, err
			}
			if policy != nil {
				return policy, nil
			}
		}
		current = group.ParentGroupID
	}
	return nil, nil
}

// GetAgentConfig returns the effective configuration for the calling Agent.
//
// The Agent principal is authenticated by the transport adapter (#9); this method re-checks
// that the identity exists, is active and is bound to a node. Resolution is server-side and
// the ETag is derived from the resolved content plus the configuration revision, so a
// conditional request can be answered without rebuilding a different policy.
func (s *Service) GetAgentConfig(ctx context.Context, actor app.Actor, ifNoneMatch string) (app.AgentConfig, bool, error) {
	if actor.Principal.ID == "" || !actor.Principal.IsAgent() {
		return app.AgentConfig{}, false, ErrForbidden
	}
	identity, err := s.agents.GetAgentIdentity(ctx, actor.Principal.ID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			// Do not reveal whether an identity exists.
			return app.AgentConfig{}, false, ErrForbidden
		}
		return app.AgentConfig{}, false, err
	}
	if !identity.IsActive() {
		return app.AgentConfig{}, false, ErrForbidden
	}
	allowed, capErr := actor.HasCapability(contract.AgentCapabilityKindConfigSnapshot)
	if capErr != nil {
		return app.AgentConfig{}, false, fmt.Errorf("%w: %w", ErrForbidden, capErr)
	}
	if !allowed {
		return app.AgentConfig{}, false, ErrForbidden
	}
	node, err := s.nodes.GetNode(ctx, identity.NodeID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return app.AgentConfig{}, false, ErrForbidden
		}
		return app.AgentConfig{}, false, err
	}
	effective, err := s.resolveEffective(ctx, node)
	if err != nil {
		return app.AgentConfig{}, false, err
	}
	revision, err := s.repository.ConfigRevision(ctx)
	if err != nil {
		return app.AgentConfig{}, false, mapPolicyError(err)
	}
	config := app.AgentConfig{
		Revision:            revision,
		GeneratedAt:         s.now(),
		HeartbeatInterval:   s.heartbeatInterval,
		TaskPollInterval:    copySeconds(s.taskPollInterval),
		Policy:              effective,
		EnabledCapabilities: sortedCapabilities(identity.Capabilities),
		Limits:              s.limits,
	}
	config.ETag = configETag(config)
	if etagMatches(config.ETag, ifNoneMatch) {
		return config, true, nil
	}
	return config, false, nil
}

// CurrentConfigRevision reports the token a heartbeat acknowledgement carries.
//
// The value is global because every policy edit invalidates it. A node-specific counter would
// be more precise, but it would also need a write on every node movement; the global token is
// conservative and cannot miss a change.
func (s *Service) CurrentConfigRevision(ctx context.Context, nodeID domain.NodeID) (int64, error) {
	if nodeID == "" {
		return 0, fmt.Errorf("%w: node id is required", ErrInvalidPolicy)
	}
	revision, err := s.repository.ConfigRevision(ctx)
	if err != nil {
		return 0, mapPolicyError(err)
	}
	return revision, nil
}

// configETag derives a stable validator from the revision and the resolved content.
//
// The revision is part of the digest even when the content is unchanged: a policy edit that
// happens to produce the same values is still a new configuration revision, and an Agent must
// be able to observe it. ETag is a token, not an authorization decision.
func configETag(config app.AgentConfig) string {
	categories := make([]string, 0, len(config.Policy.Categories))
	for _, category := range config.Policy.Categories {
		categories = append(categories, string(category))
	}
	capabilities := make([]string, 0, len(config.EnabledCapabilities))
	for _, capability := range config.EnabledCapabilities {
		capabilities = append(capabilities, string(capability))
	}
	payload := struct {
		Revision         int64                  `json:"revision"`
		PolicyID         string                 `json:"policy_id"`
		PolicyRevision   int64                  `json:"policy_revision"`
		PolicyRevisionID string                 `json:"policy_revision_id"`
		ResolvedFrom     string                 `json:"resolved_from"`
		Categories       []string               `json:"categories"`
		Sampling         domain.SamplingPolicy  `json:"sampling"`
		Upload           domain.UploadPolicy    `json:"upload"`
		Anomaly          domain.AnomalyPolicy   `json:"anomaly"`
		HeartbeatSeconds int64                  `json:"heartbeat_seconds"`
		TaskPollSeconds  int64                  `json:"task_poll_seconds"`
		Capabilities     []string               `json:"capabilities"`
		Limits           app.AgentRuntimeLimits `json:"limits"`
	}{
		Revision:         config.Revision,
		PolicyID:         config.Policy.PolicyID,
		PolicyRevision:   config.Policy.Revision,
		PolicyRevisionID: config.Policy.RevisionID,
		ResolvedFrom:     string(config.Policy.ResolvedFrom),
		Categories:       categories,
		Sampling:         config.Policy.Sampling,
		Upload:           config.Policy.Upload,
		Anomaly:          config.Policy.Anomaly,
		HeartbeatSeconds: int64(config.HeartbeatInterval),
		Capabilities:     capabilities,
		Limits:           config.Limits,
	}
	if config.TaskPollInterval != nil {
		payload.TaskPollSeconds = int64(*config.TaskPollInterval)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		// The payload is composed only of JSON-marshalable values; an error here means the
		// process is in an impossible state, and an empty validator is safer than a panic.
		return `""`
	}
	sum := sha256.Sum256(encoded)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

// etagMatches reports whether If-None-Match accepts the current validator.
func etagMatches(current, candidates string) bool {
	candidates = strings.TrimSpace(candidates)
	if candidates == "" {
		return false
	}
	if candidates == "*" {
		return true
	}
	for _, candidate := range strings.Split(candidates, ",") {
		if normalizeETag(candidate) == normalizeETag(current) {
			return true
		}
	}
	return false
}

// normalizeETag removes the weak prefix and surrounding quotes for comparison.
func normalizeETag(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "W/")
	return strings.Trim(value, `"`)
}

// copySeconds copies an optional seconds value so a caller cannot mutate service state.
func copySeconds(value *domain.Seconds) *domain.Seconds {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// recordAudit appends one policy change to the non-transactional audit sink.
//
// This is the compatibility path for a service built without a transaction runner. The
// control plane always wires AuditTx and Tx, so an accepted change and its audit record are
// committed together.
func (s *Service) recordAudit(ctx context.Context, actor app.Actor, action string, policy domain.CollectionPolicy, summary string) {
	if s.audit == nil {
		return
	}
	event, err := s.buildAuditEvent(actor, action, policy, summary)
	if err != nil {
		s.logger.Warn("policy audit event is invalid",
			slog.String("action", action), slog.String("policy_id", policy.ID), slog.String("error", err.Error()))
		return
	}
	if _, err := s.audit.Record(ctx, event); err != nil {
		s.logger.Warn("policy audit record failed",
			slog.String("action", action),
			slog.String("policy_id", policy.ID),
			slog.String("error", err.Error()))
	}
}

// recordAuditTx appends the audit record inside the policy mutation's write transaction.
func (s *Service) recordAuditTx(ctx context.Context, repos persistence.Repositories, actor app.Actor, action string, policy domain.CollectionPolicy, summary string) error {
	event, err := s.buildAuditEvent(actor, action, policy, summary)
	if err != nil {
		return err
	}
	_, err = s.auditTx.RecordTx(ctx, repos, event)
	return err
}

func (s *Service) buildAuditEvent(actor app.Actor, action string, policy domain.CollectionPolicy, summary string) (domain.AuditEvent, error) {
	eventID, err := idgen.UUID()
	if err != nil {
		return domain.AuditEvent{}, fmt.Errorf("generate policy audit id: %w", err)
	}
	target, err := resourceScopeForPolicy(policy)
	if err != nil {
		return domain.AuditEvent{}, fmt.Errorf("policy audit target: %w", err)
	}
	now := s.now()
	detail := map[string]any{
		"policy_id":      policy.ID,
		"revision":       policy.Revision,
		"revision_id":    policy.RevisionID,
		"scope":          string(policy.Scope),
		"change_summary": summary,
	}
	if policy.ScopeID != nil {
		detail["scope_id"] = *policy.ScopeID
	}
	return domain.AuditEvent{
		ID:         eventID,
		OccurredAt: now,
		RecordedAt: now,
		Action:     action,
		Outcome:    contract.AuditOutcomeSuccess,
		Actor: domain.AuditActor{
			Principal:     actor.Principal,
			PrincipalKind: actor.Principal.Kind,
			OwningUserID:  actor.OwningUserID,
		},
		Target:      []domain.ResourceScope{target},
		RequestID:   actor.RequestID,
		Transport:   actor.Transport,
		Sensitivity: contract.SensitivityInternal,
		Detail:      detail,
	}, nil
}

// resourceScopeForPolicy maps a policy scope onto the audit target vocabulary.
func resourceScopeForPolicy(policy domain.CollectionPolicy) (domain.ResourceScope, error) {
	switch policy.Scope {
	case contract.CollectionPolicyScopeGlobal:
		return domain.InstanceScope(), nil
	case contract.CollectionPolicyScopeNodeGroup:
		if policy.ScopeID == nil {
			return domain.ResourceScope{}, errors.New("node-group policy has no scope id")
		}
		return domain.NewResourceScope(contract.ScopeTypeNodeGroup, *policy.ScopeID)
	case contract.CollectionPolicyScopeNode:
		if policy.ScopeID == nil {
			return domain.ResourceScope{}, errors.New("node policy has no scope id")
		}
		return domain.NewResourceScope(contract.ScopeTypeNode, *policy.ScopeID)
	default:
		return domain.ResourceScope{}, fmt.Errorf("undeclared policy scope %q", policy.Scope)
	}
}
