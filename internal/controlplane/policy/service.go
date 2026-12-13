// Package policy implements the Control Plane side of collection policy and Agent
// configuration delivery.
//
// It is an application service: REST, CLI and MCP adapters call the same methods, so
// authorization, validation, revisioning, idempotency and effective-policy resolution cannot
// be reimplemented per transport. The package talks to internal/persistence and never to the
// SQLite driver.
//
// Three rules come from Issue #11 and are structural here:
//
//  1. A policy revision is immutable. Editing a policy appends a revision and advances the
//     head with compare-and-set; there is no method that rewrites history.
//  2. The Control Plane resolves node > node-group > global precedence. An Agent receives one
//     effective policy and never merges scopes itself, which is what keeps a reconnecting
//     Agent from inventing a different result than the server.
//  3. Every accepted policy change bumps one monotonic configuration revision. An Agent
//     compares that token with the revision it durably applied, so an older revision can
//     never overwrite a newer effective configuration.
package policy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Stable errors an adapter maps to a protocol response.
var (
	// ErrForbidden reports a caller without the instance-level scope policy administration
	// requires. It deliberately does not explain which check failed.
	ErrForbidden = errors.New("collection policy operation is not authorized")
	// ErrInvalidPolicy reports content or a target that violates the contract.
	ErrInvalidPolicy = errors.New("invalid collection policy")
	// ErrNotFound reports a policy or node that does not exist.
	ErrNotFound = errors.New("collection policy not found")
	// ErrConflict reports a scope collision or a concurrent revision.
	ErrConflict = errors.New("collection policy conflicts with existing state")
	// ErrIdempotencyConflict reports an Idempotency-Key reused with a different body.
	ErrIdempotencyConflict = errors.New("idempotency key was reused with a different request")
	// ErrNoPolicy reports that no policy applies to a node yet.
	ErrNoPolicy = errors.New("no collection policy applies to this node")
)

// Config configures the policy service.
type Config struct {
	// Repository is required.
	Repository persistence.PolicyRepository
	// Nodes, Groups and Agents are required: a policy scope must resolve to a real target,
	// and an Agent configuration must be attributable to an active Agent identity.
	Nodes  persistence.NodeRepository
	Groups persistence.NodeGroupRepository
	Agents persistence.AgentRepository
	// Audit is optional until Issue #33 lands its hash-chain implementation. When it is
	// present every accepted change is recorded; the immutable revision row (author plus
	// change summary) remains the durable audit trail either way.
	Audit app.AuditService
	// AuditTx is the transaction-scoped writer. When both AuditTx and Tx are set, the policy
	// mutation and its audit record commit or roll back together.
	AuditTx AuditTxRecorder
	// Tx runs a mutation and its audit record in one write transaction.
	Tx TransactionRunner
	// Clock supplies timestamps. A nil clock uses the system clock in UTC.
	Clock domain.Clock
	// HeartbeatInterval is the heartbeat cadence returned in an Agent snapshot. Zero uses the
	// documented 300 seconds.
	HeartbeatInterval domain.Seconds
	// TaskPollInterval is the optional task long-poll cadence.
	TaskPollInterval *domain.Seconds
	// Limits are the Agent runtime caps returned in every snapshot.
	Limits app.AgentRuntimeLimits
	// Logger receives operational warnings. A nil logger discards them.
	Logger *slog.Logger
}

// Default runtime limits. They match the Agent's documented fallbacks.
const (
	defaultHeartbeatInterval = 300
	defaultRetentionHours    = 168
	defaultOfflineBuffer     = 64 << 20
	defaultMaxLogLines       = 1000
)

// Service implements the policy and Agent configuration application surfaces.
type Service struct {
	repository        persistence.PolicyRepository
	nodes             persistence.NodeRepository
	groups            persistence.NodeGroupRepository
	agents            persistence.AgentRepository
	audit             app.AuditService
	auditTx           AuditTxRecorder
	tx                TransactionRunner
	clock             domain.Clock
	heartbeatInterval domain.Seconds
	taskPollInterval  *domain.Seconds
	limits            app.AgentRuntimeLimits
	logger            *slog.Logger
}

var (
	_ app.PolicyService      = (*Service)(nil)
	_ app.AgentConfigService = (*Service)(nil)
)

// AuditTxRecorder appends one audit event inside the caller's write transaction.
type AuditTxRecorder interface {
	RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error)
}

// TransactionRunner runs one policy mutation in a write transaction.
type TransactionRunner interface {
	WriteTx(ctx context.Context, fn func(ctx context.Context, repos persistence.Repositories) error) error
}

// New validates the configuration and returns a policy service.
func New(config Config) (*Service, error) {
	switch {
	case config.Repository == nil:
		return nil, errors.New("policy repository is required")
	case config.Nodes == nil:
		return nil, errors.New("node repository is required")
	case config.Groups == nil:
		return nil, errors.New("node group repository is required")
	case config.Agents == nil:
		return nil, errors.New("agent repository is required")
	case config.AuditTx != nil && config.Tx == nil:
		return nil, errors.New("policy transaction runner is required with an audit tx recorder")
	}
	clock := config.Clock
	if clock == nil {
		clock = domain.SystemClock{}
	}
	heartbeat := config.HeartbeatInterval
	if heartbeat == 0 {
		heartbeat = defaultHeartbeatInterval
	}
	if heartbeat < 15 || heartbeat > 3600 {
		return nil, fmt.Errorf("heartbeat interval %d is outside [15, 3600] seconds", heartbeat)
	}
	limits := config.Limits
	if limits.OfflineBufferRetentionHours == 0 {
		limits.OfflineBufferRetentionHours = defaultRetentionHours
	}
	if limits.OfflineBufferMaxBytes == 0 {
		limits.OfflineBufferMaxBytes = defaultOfflineBuffer
	}
	if limits.MaxLogLinesPerRequest == 0 {
		limits.MaxLogLinesPerRequest = defaultMaxLogLines
	}
	if limits.OfflineBufferRetentionHours < 1 || limits.OfflineBufferRetentionHours > 720 {
		return nil, fmt.Errorf("offline buffer retention %d hours is outside [1, 720]", limits.OfflineBufferRetentionHours)
	}
	if limits.OfflineBufferMaxBytes < 1<<20 || limits.OfflineBufferMaxBytes > 10<<30 {
		return nil, fmt.Errorf("offline buffer max bytes %d is outside [1 MiB, 10 GiB]", limits.OfflineBufferMaxBytes)
	}
	if limits.MaxLogLinesPerRequest < 100 || limits.MaxLogLinesPerRequest > 100000 {
		return nil, fmt.Errorf("max log lines %d is outside [100, 100000]", limits.MaxLogLinesPerRequest)
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	}
	return &Service{
		repository:        config.Repository,
		nodes:             config.Nodes,
		groups:            config.Groups,
		agents:            config.Agents,
		audit:             config.Audit,
		auditTx:           config.AuditTx,
		tx:                config.Tx,
		clock:             clock,
		heartbeatInterval: heartbeat,
		taskPollInterval:  config.TaskPollInterval,
		limits:            limits,
		logger:            logger,
	}, nil
}

// ListCollectionPolicies returns one page of current policies.
func (s *Service) ListCollectionPolicies(ctx context.Context, actor app.Actor, scope app.FilterScope, page app.PageRequest) (app.ListResult[domain.CollectionPolicy], error) {
	if err := authorizeAdmin(actor); err != nil {
		return app.ListResult[domain.CollectionPolicy]{}, err
	}
	descending, err := sortDescending(page.Order)
	if err != nil {
		return app.ListResult[domain.CollectionPolicy]{}, err
	}
	result, err := s.repository.ListCollectionPolicies(ctx, persistence.PolicyFilter{
		Scope:   scope.Scope,
		ScopeID: scope.ScopeID,
	}, persistence.Page{
		Cursor:     page.Cursor,
		Limit:      page.Limit,
		Descending: descending,
	})
	if err != nil {
		return app.ListResult[domain.CollectionPolicy]{}, mapPolicyError(err)
	}
	limit := page.Limit
	if limit <= 0 {
		limit = persistence.DefaultPageLimit
	}
	return app.ListResult[domain.CollectionPolicy]{
		Items: result.Items,
		Page: app.Page{
			NextCursor: result.NextCursor,
			HasMore:    result.HasMore,
			Limit:      limit,
		},
	}, nil
}

// GetCollectionPolicy returns one current policy.
func (s *Service) GetCollectionPolicy(ctx context.Context, actor app.Actor, id string) (domain.CollectionPolicy, error) {
	if err := authorizeAdmin(actor); err != nil {
		return domain.CollectionPolicy{}, err
	}
	if id == "" {
		return domain.CollectionPolicy{}, fmt.Errorf("%w: policy id is required", ErrInvalidPolicy)
	}
	policy, err := s.repository.GetCollectionPolicy(ctx, id)
	if err != nil {
		return domain.CollectionPolicy{}, mapPolicyError(err)
	}
	return policy, nil
}

// CreateCollectionPolicy creates a policy at revision 1.
//
// The Idempotency-Key is required by the frozen contract. A replay with the same body returns
// the stored policy and Replayed=true; the same key with a different body is a conflict.
func (s *Service) CreateCollectionPolicy(ctx context.Context, actor app.Actor, input app.CollectionPolicyInput) (app.IdempotentResult[domain.CollectionPolicy], error) {
	if err := authorizeAdmin(actor); err != nil {
		return app.IdempotentResult[domain.CollectionPolicy]{}, err
	}
	if err := validateIdempotencyKey(input.IdempotencyKey); err != nil {
		return app.IdempotentResult[domain.CollectionPolicy]{}, err
	}
	content, err := validateInput(input)
	if err != nil {
		return app.IdempotentResult[domain.CollectionPolicy]{}, err
	}
	if err := s.validateTarget(ctx, content); err != nil {
		return app.IdempotentResult[domain.CollectionPolicy]{}, err
	}
	requestHash, err := policyRequestHash(actor, content)
	if err != nil {
		return app.IdempotentResult[domain.CollectionPolicy]{}, err
	}

	policyID, err := idgen.UUID()
	if err != nil {
		return app.IdempotentResult[domain.CollectionPolicy]{}, fmt.Errorf("generate policy id: %w", err)
	}
	revisionID, err := idgen.UUID()
	if err != nil {
		return app.IdempotentResult[domain.CollectionPolicy]{}, fmt.Errorf("generate policy revision id: %w", err)
	}
	now := s.now()
	policy := s.newPolicy(actor, content, policyID, revisionID, 1, now, now)

	request := persistence.PolicyCreateRequest{
		Policy:        policy,
		ChangeSummary: changeSummaryForCreate(),
		Idempotency: &persistence.PolicyIdempotency{
			UserID:      actor.Principal.ID,
			Key:         input.IdempotencyKey,
			RequestHash: requestHash,
		},
	}
	var result persistence.PolicyCreateResult
	if s.auditTx != nil && s.tx != nil {
		err = s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
			var createErr error
			result, createErr = repos.Policies().CreateCollectionPolicy(ctx, request)
			if createErr != nil || result.Replayed {
				return createErr
			}
			return s.recordAuditTx(ctx, repos, actor, "collection_policy.created", result.Policy, changeSummaryForCreate())
		})
	} else {
		result, err = s.repository.CreateCollectionPolicy(ctx, request)
		if err == nil && !result.Replayed {
			s.recordAudit(ctx, actor, "collection_policy.created", result.Policy, changeSummaryForCreate())
		}
	}
	if err != nil {
		return app.IdempotentResult[domain.CollectionPolicy]{}, mapPolicyError(err)
	}
	return app.IdempotentResult[domain.CollectionPolicy]{
		Value:    result.Policy,
		Replayed: result.Replayed,
	}, nil
}

// ReviseCollectionPolicy appends a new immutable revision.
//
// The expected head is the revision the caller read. A concurrent writer therefore produces a
// conflict instead of one revision silently overwriting another. The scope is immutable: a
// policy cannot be moved to another node or group by editing it.
func (s *Service) ReviseCollectionPolicy(ctx context.Context, actor app.Actor, id string, input app.CollectionPolicyInput) (domain.CollectionPolicy, error) {
	if err := authorizeAdmin(actor); err != nil {
		return domain.CollectionPolicy{}, err
	}
	if id == "" {
		return domain.CollectionPolicy{}, fmt.Errorf("%w: policy id is required", ErrInvalidPolicy)
	}
	content, err := validateInput(input)
	if err != nil {
		return domain.CollectionPolicy{}, err
	}
	current, err := s.repository.GetCollectionPolicy(ctx, id)
	if err != nil {
		return domain.CollectionPolicy{}, mapPolicyError(err)
	}
	if current.Scope != content.Scope || !sameOptionalString(current.ScopeID, content.ScopeID) {
		return domain.CollectionPolicy{}, fmt.Errorf("%w: a policy's scope cannot be changed; create a policy for the new scope",
			ErrInvalidPolicy)
	}
	if err := s.validateTarget(ctx, content); err != nil {
		return domain.CollectionPolicy{}, err
	}
	summary, err := changeSummaryForRevise(current, content)
	if err != nil {
		return domain.CollectionPolicy{}, fmt.Errorf("%w: %w", ErrInvalidPolicy, err)
	}
	revisionID, err := idgen.UUID()
	if err != nil {
		return domain.CollectionPolicy{}, fmt.Errorf("generate policy revision id: %w", err)
	}
	now := s.now()
	policy := s.newPolicy(actor, content, current.ID, revisionID, current.Revision+1, current.CreatedAt, now)

	request := persistence.PolicyReviseRequest{
		Policy:           policy,
		ExpectedRevision: current.Revision,
		ChangeSummary:    summary,
	}
	var revised domain.CollectionPolicy
	if s.auditTx != nil && s.tx != nil {
		err = s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
			var reviseErr error
			revised, reviseErr = repos.Policies().ReviseCollectionPolicy(ctx, request)
			if reviseErr != nil {
				return reviseErr
			}
			return s.recordAuditTx(ctx, repos, actor, "collection_policy.revised", revised, summary)
		})
	} else {
		revised, err = s.repository.ReviseCollectionPolicy(ctx, request)
		if err == nil {
			s.recordAudit(ctx, actor, "collection_policy.revised", revised, summary)
		}
	}
	if err != nil {
		return domain.CollectionPolicy{}, mapPolicyError(err)
	}
	return revised, nil
}

// newPolicy attaches server-assigned identity and provenance to validated content.
func (s *Service) newPolicy(actor app.Actor, content collectionContent, policyID, revisionID string,
	revision int64, createdAt, updatedAt domain.Timestamp) domain.CollectionPolicy {
	return domain.CollectionPolicy{
		ID:         policyID,
		Name:       content.Name,
		Scope:      content.Scope,
		ScopeID:    content.ScopeID,
		Revision:   revision,
		RevisionID: revisionID,
		Categories: append([]domain.MetricCategory(nil), content.Categories...),
		Sampling:   content.Sampling,
		Upload:     content.Upload,
		Anomaly:    content.Anomaly,
		CreatedAt:  createdAt,
		UpdatedAt:  updatedAt,
		CreatedBy: domain.Principal{
			Kind:        contract.PrincipalKindUser,
			ID:          actor.Principal.ID,
			DisplayName: actor.Principal.DisplayName,
		},
	}
}

// validateTarget proves that a non-global scope points at a real, applicable target.
func (s *Service) validateTarget(ctx context.Context, content collectionContent) error {
	switch content.Scope {
	case contract.CollectionPolicyScopeGlobal:
		return nil
	case contract.CollectionPolicyScopeNodeGroup:
		group, err := s.groups.GetNodeGroup(ctx, *content.ScopeID)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return fmt.Errorf("%w: node group %s does not exist", ErrInvalidPolicy, *content.ScopeID)
			}
			return err
		}
		if group.Status() != contract.NodeGroupStatusActive {
			return fmt.Errorf("%w: node group %s is archived and cannot receive a policy",
				ErrInvalidPolicy, group.ID)
		}
		return nil
	case contract.CollectionPolicyScopeNode:
		node, err := s.nodes.GetNode(ctx, *content.ScopeID)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return fmt.Errorf("%w: node %s does not exist", ErrInvalidPolicy, *content.ScopeID)
			}
			return err
		}
		if node.IsRetired() {
			return fmt.Errorf("%w: node %s is retired and cannot receive a policy", ErrInvalidPolicy, node.ID)
		}
		return nil
	default:
		return fmt.Errorf("%w: undeclared scope %q", ErrInvalidPolicy, content.Scope)
	}
}

// authorizeAdmin requires a human caller with the instance-wide scope.
//
// Role checks belong to #8 and resource-scope resolution to #31. Until they land, policy
// administration is instance-level and deny-by-default, which is the narrowest rule that
// cannot accidentally widen a node-scoped caller into a fleet-wide editor.
func authorizeAdmin(actor app.Actor) error {
	if actor.Principal.ID == "" || !actor.Principal.IsHuman() {
		return ErrForbidden
	}
	for _, scope := range actor.Scopes {
		if scope.Type == contract.ScopeTypeInstance {
			return nil
		}
	}
	return ErrForbidden
}

// authorizeNodeRead permits an instance caller or a caller scoped to the node (or its direct
// group). Nested group-scope expansion is #31's responsibility; this check never widens a
// caller beyond a scope they hold.
func authorizeNodeRead(actor app.Actor, node domain.Node) error {
	if actor.Principal.ID == "" || !actor.Principal.IsHuman() {
		return ErrForbidden
	}
	for _, scope := range actor.Scopes {
		switch scope.Type {
		case contract.ScopeTypeInstance:
			return nil
		case contract.ScopeTypeNode:
			if scope.ID == node.ID {
				return nil
			}
		case contract.ScopeTypeNodeGroup:
			if node.NodeGroupID != nil && scope.ID == *node.NodeGroupID {
				return nil
			}
		case contract.ScopeTypeResource:
			// A resource scope never widens to a node policy read.
		}
	}
	return ErrForbidden
}

// now returns the current instant in UTC.
func (s *Service) now() domain.Timestamp {
	return s.clock.Now().UTC()
}

// sortDescending maps the declared order value onto the storage direction.
func sortDescending(order string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(order)) {
	case "", "asc", "ascending":
		return false, nil
	case "desc", "descending":
		return true, nil
	default:
		return false, fmt.Errorf("%w: undeclared order %q", ErrInvalidPolicy, order)
	}
}

// sortedCapabilities returns capability kinds in a deterministic order for the snapshot ETag.
func sortedCapabilities(capabilities []domain.AgentCapability) []domain.AgentCapabilityKind {
	kinds := make([]domain.AgentCapabilityKind, 0, len(capabilities))
	seen := make(map[domain.AgentCapabilityKind]struct{}, len(capabilities))
	for _, capability := range capabilities {
		if _, duplicate := seen[capability.Kind]; duplicate {
			continue
		}
		seen[capability.Kind] = struct{}{}
		kinds = append(kinds, capability.Kind)
	}
	sort.Slice(kinds, func(i, j int) bool { return kinds[i] < kinds[j] })
	return kinds
}
