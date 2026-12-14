// Package composeconfig is the Control Plane authorization and audit surface for the Compose
// configuration workflow (Issue #55).
//
// The Agent owns the node-local files and the snapshot history. This package never reads a host
// file and never applies configuration: it authorizes a human principal over a node, builds the
// dry-run restore plan from the safe snapshot projection, and records the plan, the approval and
// every refusal in the audit chain. The Agent executes an approved plan through the typed #52
// adapter and reports its result through the task pipeline.
//
// The frozen contract publishes no Compose-snapshot route (#3 owns the surface). This package
// follows the #18/#22 precedent: authorization, planning, denial audit and the shape of the
// returned values are complete and tested here; an adapter that publishes the route is a thin
// mapping over these methods.
package composeconfig

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	agentcompose "github.com/sagehou/FleetOps/internal/agent/composeconfig"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Audit actions. They are stable machine values, never localized.
const (
	AuditActionComposeRestorePlanned  = "compose.restore.planned"
	AuditActionComposeRestoreApproved = "compose.restore.approved"
	AuditActionComposeRestoreRefused  = "compose.restore.refused"
)

// DefaultStepUpWindow is how recently a second factor must have been verified for an approval.
const DefaultStepUpWindow = 5 * time.Minute

// AuditRecorder appends one audit event. app.AuditService satisfies it.
type AuditRecorder interface {
	Record(ctx context.Context, event domain.AuditEvent) (domain.AuditEvent, error)
}

// Config configures the service.
type Config struct {
	// Store is the snapshot and restore-plan projection. Required.
	Store persistence.ComposeConfigRepository
	// Audit chains every plan, approval and refusal. Required.
	Audit AuditRecorder
	// Denials records authz.denied for a refused read or write. Optional so a read-only test can
	// omit the authentication service, but production wires it.
	Denials app.DenialRecorder
	// NodeGroup resolves a node's direct group for a group-scoped grant. Optional; a nil resolver
	// makes a group-only grant fail closed rather than widening to every group.
	NodeGroup func(ctx context.Context, nodeID domain.NodeID) *domain.NodeGroupID
	// Clock supplies timestamps. A nil clock uses UTC system time.
	Clock domain.Clock
	// NewID overrides identifier generation in tests.
	NewID func() (string, error)
	// Logger receives operational lines without configuration content.
	Logger *slog.Logger
	// StepUpWindow bounds the age of the second factor for an approval. Zero uses the default.
	StepUpWindow time.Duration
}

// Service implements the Compose snapshot read and restore authorization surface.
type Service struct {
	config       Config
	clock        domain.Clock
	newID        func() (string, error)
	logger       *slog.Logger
	stepUpWindow time.Duration
}

// New validates the configuration.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, fmt.Errorf("composeconfig: a snapshot repository is required")
	}
	if config.Audit == nil {
		return nil, fmt.Errorf("composeconfig: an audit recorder is required")
	}
	if config.Clock == nil {
		config.Clock = domain.SystemClock{}
	}
	if config.NewID == nil {
		config.NewID = idgen.UUID
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}
	if config.StepUpWindow <= 0 {
		config.StepUpWindow = DefaultStepUpWindow
	}
	return &Service{
		config:       config,
		clock:        config.Clock,
		newID:        config.NewID,
		logger:       config.Logger,
		stepUpWindow: config.StepUpWindow,
	}, nil
}

// ListSnapshots returns one authorized page of snapshot history.
func (s *Service) ListSnapshots(ctx context.Context, actor app.Actor,
	filter SnapshotFilter, page app.PageRequest) (app.ListResult[agentcompose.SnapshotMeta], error) {
	if err := s.requireRead(ctx, actor); err != nil {
		return app.ListResult[agentcompose.SnapshotMeta]{}, err
	}
	if filter.NodeID != "" {
		if err := s.authorizeNode(ctx, actor, filter.NodeID); err != nil {
			return app.ListResult[agentcompose.SnapshotMeta]{}, err
		}
	}
	if filter.Project != "" {
		if err := agentcompose.ValidateProjectName(filter.Project); err != nil {
			return app.ListResult[agentcompose.SnapshotMeta]{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
		}
	}
	limit := page.Limit
	if limit <= 0 {
		limit = persistence.DefaultPageLimit
	}
	if limit > 200 {
		limit = 200
	}
	scope := actor.NodeScope()
	storeFilter := persistence.ComposeConfigFilter{
		NodeID:              filter.NodeID,
		Project:             strings.TrimSpace(filter.Project),
		Limit:               limit + 1,
		Scoped:              true,
		Unrestricted:        scope.Unrestricted,
		AllowedNodeIDs:      scope.NodeIDs,
		AllowedNodeGroupIDs: scope.GroupIDs,
	}
	items, err := s.config.Store.ListComposeSnapshots(ctx, storeFilter)
	if err != nil {
		return app.ListResult[agentcompose.SnapshotMeta]{}, fmt.Errorf("list Compose snapshots: %w", err)
	}
	hasMore := false
	if len(items) > limit {
		items = items[:limit]
		hasMore = true
	}
	return app.ListResult[agentcompose.SnapshotMeta]{
		Items: items,
		Page:  app.Page{Limit: limit, HasMore: hasMore},
	}, nil
}

// SnapshotFilter is the declared read filter for this surface.
//
// It is local rather than a new field on app.ComposeSnapshotFilter because the frozen contract
// publishes no Compose route yet. The adapter that publishes the route can map its request onto
// this value without changing the business rules.
type SnapshotFilter struct {
	NodeID  domain.NodeID
	Project string
}

// GetSnapshot returns one safe snapshot in the caller's scope.
func (s *Service) GetSnapshot(ctx context.Context, actor app.Actor, nodeID domain.NodeID,
	project, digest string) (agentcompose.Snapshot, error) {
	if err := s.requireRead(ctx, actor); err != nil {
		return agentcompose.Snapshot{}, err
	}
	if err := s.authorizeNode(ctx, actor, nodeID); err != nil {
		return agentcompose.Snapshot{}, err
	}
	if err := agentcompose.ValidateProjectName(project); err != nil {
		return agentcompose.Snapshot{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	if strings.TrimSpace(digest) == "" || len(digest) > 128 {
		return agentcompose.Snapshot{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a snapshot digest is required")
	}
	snapshot, err := s.config.Store.GetComposeSnapshot(ctx, nodeID, strings.TrimSpace(project), digest)
	if err != nil {
		if errorsIsNotFound(err) {
			return agentcompose.Snapshot{}, app.NewAuthError(app.AuthCodeNotFound, "the snapshot was not found")
		}
		return agentcompose.Snapshot{}, fmt.Errorf("read Compose snapshot: %w", err)
	}
	if err := agentcompose.Verify(snapshot); err != nil {
		return agentcompose.Snapshot{}, app.NewAuthError(app.AuthCodePreconditionFailed,
			"the stored snapshot failed its integrity check")
	}
	return snapshot, nil
}

// DiffSnapshots returns the reproducible, redacted change between two snapshots.
func (s *Service) DiffSnapshots(ctx context.Context, actor app.Actor, nodeID domain.NodeID,
	project, fromDigest, toDigest string) (agentcompose.Diff, error) {
	if err := s.requireRead(ctx, actor); err != nil {
		return agentcompose.Diff{}, err
	}
	if err := s.authorizeNode(ctx, actor, nodeID); err != nil {
		return agentcompose.Diff{}, err
	}
	if err := agentcompose.ValidateProjectName(project); err != nil {
		return agentcompose.Diff{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	from, err := s.config.Store.GetComposeSnapshot(ctx, nodeID, project, fromDigest)
	if err != nil {
		if errorsIsNotFound(err) {
			return agentcompose.Diff{}, app.NewAuthError(app.AuthCodeNotFound, "the source snapshot was not found")
		}
		return agentcompose.Diff{}, fmt.Errorf("read source Compose snapshot: %w", err)
	}
	to, err := s.config.Store.GetComposeSnapshot(ctx, nodeID, project, toDigest)
	if err != nil {
		if errorsIsNotFound(err) {
			return agentcompose.Diff{}, app.NewAuthError(app.AuthCodeNotFound, "the target snapshot was not found")
		}
		return agentcompose.Diff{}, fmt.Errorf("read target Compose snapshot: %w", err)
	}
	diff, _, err := agentcompose.CompareSnapshots(&from, &to)
	if err != nil {
		return agentcompose.Diff{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	return diff, nil
}

// PlanRestore builds the dry-run plan for one snapshot and records it.
//
// It does not create a task or apply anything. The plan is the input to the existing #25 plan and
// approval pipeline; the Agent executes the approved plan through its typed #52 adapter.
func (s *Service) PlanRestore(ctx context.Context, actor app.Actor, nodeID domain.NodeID,
	project, digest string) (agentcompose.RestorePlan, error) {
	if err := s.requireCreate(ctx, actor); err != nil {
		return agentcompose.RestorePlan{}, err
	}
	if err := s.authorizeNode(ctx, actor, nodeID); err != nil {
		return agentcompose.RestorePlan{}, err
	}
	if err := agentcompose.ValidateProjectName(project); err != nil {
		return agentcompose.RestorePlan{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	snapshot, err := s.config.Store.GetComposeSnapshot(ctx, nodeID, project, digest)
	if err != nil {
		if errorsIsNotFound(err) {
			return agentcompose.RestorePlan{}, app.NewAuthError(app.AuthCodeNotFound, "the snapshot was not found")
		}
		return agentcompose.RestorePlan{}, fmt.Errorf("read Compose snapshot: %w", err)
	}
	plan, err := agentcompose.RestorePlanFromSnapshot(snapshot, snapshot.Containers, s.clock.Now())
	if err != nil {
		s.recordRefusal(ctx, actor, nodeID, project, digest, err)
		return agentcompose.RestorePlan{}, app.NewAuthError(app.AuthCodePreconditionFailed,
			"the snapshot cannot be restored")
	}
	if err := s.config.Store.SaveComposeRestorePlan(ctx, plan); err != nil {
		return agentcompose.RestorePlan{}, fmt.Errorf("store Compose restore plan: %w", err)
	}
	if err := s.recordEvent(ctx, actor, AuditActionComposeRestorePlanned, domain.AuditOutcomeSuccess,
		nodeID, map[string]any{
			"plan_id":         plan.PlanID,
			"fingerprint":     plan.Fingerprint,
			"snapshot_digest": plan.SnapshotDigest,
			"project":         plan.Project,
		}); err != nil {
		return agentcompose.RestorePlan{}, err
	}
	return plan, nil
}

// ApproveRestore records the approval decision for a stored plan.
//
// The approval is bound to the plan fingerprint. The task Engine creates at most one execution
// task for that plan; this method does not create the task, so the existing #21/#25 pipeline
// remains the only execution path.
func (s *Service) ApproveRestore(ctx context.Context, actor app.Actor, planID string) (agentcompose.RestorePlan, error) {
	if err := s.requireApprove(ctx, actor); err != nil {
		return agentcompose.RestorePlan{}, err
	}
	plan, err := s.config.Store.GetComposeRestorePlan(ctx, strings.TrimSpace(planID))
	if err != nil {
		if errorsIsNotFound(err) {
			return agentcompose.RestorePlan{}, app.NewAuthError(app.AuthCodeNotFound, "the restore plan was not found")
		}
		return agentcompose.RestorePlan{}, fmt.Errorf("read Compose restore plan: %w", err)
	}
	if err := s.authorizeNode(ctx, actor, plan.NodeID); err != nil {
		return agentcompose.RestorePlan{}, err
	}
	snapshot, err := s.config.Store.GetComposeSnapshot(ctx, plan.NodeID, plan.Project, plan.SnapshotDigest)
	if err != nil {
		return agentcompose.RestorePlan{}, app.NewAuthError(app.AuthCodePreconditionFailed,
			"the plan's snapshot is no longer available")
	}
	rebuilt, err := agentcompose.RestorePlanFromSnapshot(snapshot, snapshot.Containers, s.clock.Now())
	if err != nil || rebuilt.Fingerprint != plan.Fingerprint {
		return agentcompose.RestorePlan{}, app.NewAuthError(app.AuthCodePlanFingerprintMismatch,
			"the plan fingerprint no longer matches its snapshot")
	}
	if err := s.recordEvent(ctx, actor, AuditActionComposeRestoreApproved, domain.AuditOutcomeSuccess,
		plan.NodeID, map[string]any{
			"plan_id":     plan.PlanID,
			"fingerprint": plan.Fingerprint,
			"project":     plan.Project,
		}); err != nil {
		return agentcompose.RestorePlan{}, err
	}
	return plan, nil
}

// requireRead checks the read permission and a non-empty node scope.
func (s *Service) requireRead(ctx context.Context, actor app.Actor) error {
	if actor.Principal.ID == "" || actor.Principal.IsAgent() {
		return s.deny(ctx, actor, "compose config is read by a human principal")
	}
	if !actor.Can(domain.PermissionResourcesRead) {
		return s.deny(ctx, actor, "the account cannot read Compose configuration")
	}
	if actor.NodeScope().Empty() && !actor.HasInstanceScope() {
		return s.deny(ctx, actor, "the account has no node scope")
	}
	return nil
}

// requireCreate checks the dry-run plan permission.
func (s *Service) requireCreate(ctx context.Context, actor app.Actor) error {
	if actor.Principal.ID == "" || actor.Principal.IsAgent() {
		return s.deny(ctx, actor, "Compose restore plans are created by a human principal")
	}
	if !actor.Can(domain.PermissionPlansCreate) || !actor.Can(domain.PermissionResourcesRead) {
		return s.deny(ctx, actor, "the account cannot create a Compose restore plan")
	}
	if actor.NodeScope().Empty() && !actor.HasInstanceScope() {
		return s.deny(ctx, actor, "the account has no node scope")
	}
	return nil
}

// requireApprove checks the approval permission and a fresh second factor.
func (s *Service) requireApprove(ctx context.Context, actor app.Actor) error {
	if actor.Principal.ID == "" || actor.Principal.IsAgent() {
		return s.deny(ctx, actor, "Compose restore approvals are made by a human principal")
	}
	if !actor.Can(domain.PermissionPlansApprove) {
		return s.deny(ctx, actor, "the account cannot approve a Compose restore plan")
	}
	if actor.NodeScope().Empty() && !actor.HasInstanceScope() {
		return s.deny(ctx, actor, "the account has no node scope")
	}
	now := s.clock.Now()
	if actor.StepUpMethod == "" || actor.StepUpAt.IsZero() ||
		actor.StepUpAt.After(now) || now.Sub(actor.StepUpAt) > s.stepUpWindow {
		if s.config.Denials != nil {
			_ = s.config.Denials.RecordDenial(ctx, actor, nil, "step_up_required")
		}
		return app.NewAuthError(app.AuthCodeStepUpRequired,
			"a fresh second factor is required to approve a restore")
	}
	return nil
}

// authorizeNode checks the caller's grant over one node.
func (s *Service) authorizeNode(ctx context.Context, actor app.Actor, nodeID domain.NodeID) error {
	if nodeID == "" {
		return app.NewAuthError(app.AuthCodeValidationFailed, "a node id is required")
	}
	if actor.HasInstanceScope() {
		return nil
	}
	for _, scope := range actor.Scopes {
		if scope.Type == contract.ScopeTypeNode && scope.ID == string(nodeID) {
			return nil
		}
	}
	if s.config.NodeGroup != nil {
		if group := s.config.NodeGroup(ctx, nodeID); group != nil {
			for _, scope := range actor.Scopes {
				if scope.Type == contract.ScopeTypeNodeGroup && scope.ID == string(*group) {
					return nil
				}
			}
		}
	}
	return s.deny(ctx, actor, "the node is outside the caller's scope")
}

// deny records authz.denied and returns a redacted 403.
func (s *Service) deny(ctx context.Context, actor app.Actor, reason string) error {
	if s.config.Denials != nil {
		if err := s.config.Denials.RecordDenial(ctx, actor, nil, reason); err != nil {
			s.logger.Warn("Compose configuration denial audit failed",
				slog.String("reason", reason), slog.String("error", err.Error()))
		}
	}
	return app.NewAuthError(app.AuthCodePermissionDenied, reason)
}

// recordRefusal audits a snapshot the planner refused.
func (s *Service) recordRefusal(ctx context.Context, actor app.Actor, nodeID domain.NodeID,
	project, digest string, cause error) {
	if err := s.recordEvent(ctx, actor, AuditActionComposeRestoreRefused, domain.AuditOutcomeFailure,
		nodeID, map[string]any{
			"project":         project,
			"snapshot_digest": digest,
			"reason":          "snapshot_not_restorable",
			"cause":           cause.Error(),
		}); err != nil {
		s.logger.Warn("Compose restore refusal audit failed",
			slog.String("project", project), slog.String("error", err.Error()))
	}
}

// recordEvent builds and appends one audit event.
func (s *Service) recordEvent(ctx context.Context, actor app.Actor, action string,
	outcome domain.AuditOutcome, nodeID domain.NodeID, detail map[string]any) error {
	eventID, err := s.newID()
	if err != nil {
		return fmt.Errorf("generate audit event id: %w", err)
	}
	now := s.clock.Now()
	transport := actor.Transport
	if transport == "" {
		transport = domain.TransportInternal
	}
	event := domain.AuditEvent{
		ID:         eventID,
		OccurredAt: now,
		RecordedAt: now,
		Action:     action,
		Outcome:    outcome,
		Actor: domain.AuditActor{
			Principal:     actor.Principal,
			PrincipalKind: actor.Principal.Kind,
			OwningUserID:  actor.OwningUserID,
		},
		Target:      []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: string(nodeID)}},
		Transport:   transport,
		Sensitivity: contract.SensitivityInternal,
		Redaction: domain.RedactionRecord{
			Profile:            contract.RedactionProfileStandard,
			RulesApplied:       []contract.RedactionRule{},
			RedactedFields:     []string{},
			RedactedFieldCount: 0,
		},
		Detail: detail,
	}
	if _, err := s.config.Audit.Record(ctx, event); err != nil {
		return fmt.Errorf("append audit event %s: %w", action, err)
	}
	return nil
}

// errorsIsNotFound reports a repository not-found result without importing a SQL error.
func errorsIsNotFound(err error) bool {
	return errors.Is(err, persistence.ErrNotFound)
}
