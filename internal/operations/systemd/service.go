// Package systemd implements the protected systemd administration workflow (Issue #54).
//
// It is the Control Plane half: an operator adopts a discovered unit, proposes an exact drop-in
// body, and the service creates the normal immutable Plan through app.PlanService. It never
// writes a host file, never approves a plan and never executes a command. The Agent applies the
// approved content through the fixed adapter or the restricted privileged helper, and the Task
// Engine's result path records what actually happened.
//
// Two properties are deliberate:
//
//   - A merely discovered unit is not manageable. `SetManagement` records the human decision;
//     `PlanDropin` refuses until the state is `managed`. An ignored unit is refused as well, so
//     "remove this from management" is not a synonym for "leave it unprotected".
//   - The exact content is stored as an immutable revision and bound to the plan by hash. The
//     task carries it in its opaque checkpoint, and both the Agent and the helper recompute the
//     approved digest before writing. The audit chain receives hashes and file names only.
package systemd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"unicode/utf8"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Limits of the drop-in workflow.
const (
	// MaxDiffBytes bounds the rendered approval diff.
	MaxDiffBytes = 16 << 10
	// MaxDiffLines bounds the number of diff lines an approval screen receives.
	MaxDiffLines = 400
	// MaxReadbackBytes bounds a redacted read-back body.
	MaxReadbackBytes = domain.MaxDropinContentBytes
)

// AuditTx is the transaction-bound audit surface. The concrete #33 service implements it.
type AuditTx interface {
	RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error)
}

// Config wires the service.
type Config struct {
	// Store is the persistence surface. Required.
	Store persistence.Store
	// Plans creates the immutable plan. Required.
	Plans app.PlanService
	// AuditTx records the management and planning events in the same transaction as the write.
	// Required: an unaudited decision is not a decision.
	AuditTx AuditTx
	// Clock supplies instants. Nil uses the system clock.
	Clock domain.Clock
	// Denials records a redacted authz.denied event for a permission or scope refusal. Nil is
	// allowed in tests; a failure to record is logged, never turned into a success.
	Denials app.DenialRecorder
	// Logger receives operational lines without content. Nil discards.
	Logger *slog.Logger
}

// Service implements the systemd administration application surface.
type Service struct {
	store   persistence.Store
	plans   app.PlanService
	audit   AuditTx
	clock   domain.Clock
	denials app.DenialRecorder
	logger  *slog.Logger
}

// New validates the configuration.
func New(config Config) (*Service, error) {
	switch {
	case config.Store == nil:
		return nil, errors.New("systemd administration: store is required")
	case config.Plans == nil:
		return nil, errors.New("systemd administration: the plan service is required")
	case config.AuditTx == nil:
		return nil, errors.New("systemd administration: the audit service is required")
	}
	if config.Clock == nil {
		config.Clock = domain.SystemClock{}
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}
	return &Service{store: config.Store, plans: config.Plans, audit: config.AuditTx,
		clock: config.Clock, denials: config.Denials, logger: config.Logger}, nil
}

// ManagementInput selects one observed unit and the operator's decision.
type ManagementInput struct {
	NodeID     domain.NodeID
	ResourceID domain.ResourceID
	// State is managed, ignored or discovered.
	State domain.DiscoveryState
}

// DropinPlanInput proposes one exact drop-in body for one managed unit.
type DropinPlanInput struct {
	NodeID     domain.NodeID
	ResourceID domain.ResourceID
	// Name is a validated file name under `<unit>.d/`.
	Name string
	// Content is the exact proposed UTF-8 body.
	Content string
	// ExpectedBefore is the digest the operator expects to replace, or "absent". Empty accepts
	// the current state at execution and records it.
	ExpectedBefore string
	IdempotencyKey string
}

// DropinPlan is the result of a successful planning call.
type DropinPlan struct {
	Plan          domain.Plan
	RevisionID    string
	ContentDigest string
	BeforeDigest  string
	// Diff is the bounded, non-redacted diff the approver must see. It is not written to audit.
	Diff string
}

// DropinReadback is one redacted view of the latest managed revision for a unit.
type DropinReadback struct {
	UnitName      string
	DropinName    string
	Content       string
	ContentDigest string
	Status        string
	PlanID        *domain.PlanID
	TaskID        *domain.TaskID
	UpdatedAt     domain.Timestamp
}

// Management returns the current decision, defaulting to discovered.
func (s *Service) Management(ctx context.Context, actor app.Actor, nodeID domain.NodeID, resourceID domain.ResourceID) (persistence.SystemdUnitManagement, error) {
	if err := s.authorizeNode(ctx, actor, nodeID, domain.PermissionResourcesRead); err != nil {
		return persistence.SystemdUnitManagement{}, err
	}
	management, err := s.store.SystemdAdmin().UnitManagement(ctx, nodeID, resourceID)
	if err != nil {
		return persistence.SystemdUnitManagement{}, mapStoreError(err)
	}
	return management, nil
}

// SetManagement records one operator decision for an observed unit.
func (s *Service) SetManagement(ctx context.Context, actor app.Actor, input ManagementInput) (persistence.SystemdUnitManagement, error) {
	if !actor.Can(domain.PermissionNodesWrite) {
		s.deny(ctx, actor, nil, "permission_not_granted")
		return persistence.SystemdUnitManagement{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot decide a systemd management state")
	}
	if actor.Principal.Kind != contract.PrincipalKindUser {
		s.deny(ctx, actor, nil, "principal_kind_not_allowed")
		return persistence.SystemdUnitManagement{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"only a user can decide a systemd management state")
	}
	state := input.State
	switch state {
	case domain.DiscoveryStateDiscovered, domain.DiscoveryStateManaged, domain.DiscoveryStateIgnored:
	default:
		return persistence.SystemdUnitManagement{}, validationError("state",
			"the management state must be discovered, managed or ignored")
	}
	node, resource, err := s.loadUnit(ctx, actor, input.NodeID, input.ResourceID)
	if err != nil {
		return persistence.SystemdUnitManagement{}, err
	}
	now := s.clock.Now().UTC()
	record := persistence.SystemdUnitManagement{
		NodeID: node.ID, ResourceID: resource.ID, UnitName: resource.DisplayName,
		State: state, UpdatedBy: actor.Principal, UpdatedAt: now,
	}
	var stored persistence.SystemdUnitManagement
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		persisted, writeErr := repos.SystemdAdmin().SetUnitManagement(ctx, record)
		if writeErr != nil {
			return writeErr
		}
		stored = persisted
		_, auditErr := s.audit.RecordTx(ctx, repos, s.auditEvent(actor, domain.AuditActionSystemdManagementChanged,
			[]domain.ResourceScope{
				{Type: contract.ScopeTypeNode, ID: node.ID},
				{Type: contract.ScopeTypeResource, ID: resource.ID},
			}, contract.AuditOutcomeSuccess, map[string]any{
				"unit":        resource.DisplayName,
				"state":       string(state),
				"reason_code": "operator_decision",
			}))
		return auditErr
	})
	if err != nil {
		return persistence.SystemdUnitManagement{}, mapStoreError(err)
	}
	s.logger.Info("systemd unit management changed",
		slog.String("node_id", node.ID),
		slog.String("unit", resource.DisplayName),
		slog.String("state", string(state)))
	return stored, nil
}

// PlanDropin creates the immutable plan for one exact drop-in body.
func (s *Service) PlanDropin(ctx context.Context, actor app.Actor, input DropinPlanInput) (DropinPlan, error) {
	if !actor.Can(domain.PermissionPlansCreate) {
		s.deny(ctx, actor, nil, "permission_not_granted")
		return DropinPlan{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot create operation plans")
	}
	if err := domain.ValidateDropinName(strings.TrimSpace(input.Name)); err != nil {
		return DropinPlan{}, validationError("dropin_name", err.Error())
	}
	if len(input.Content) == 0 || len(input.Content) > domain.MaxDropinContentBytes {
		return DropinPlan{}, validationError("content",
			fmt.Sprintf("the drop-in content must be between 1 and %d bytes", domain.MaxDropinContentBytes))
	}
	if !utf8.ValidString(input.Content) {
		return DropinPlan{}, validationError("content", "the drop-in content must be valid UTF-8")
	}
	if strings.ContainsRune(input.Content, 0) {
		return DropinPlan{}, validationError("content", "the drop-in content must not contain NUL")
	}
	expected := strings.TrimSpace(input.ExpectedBefore)
	if expected != "" && expected != "absent" {
		if err := domain.ValidateSHA256Digest(expected); err != nil {
			return DropinPlan{}, validationError("expected_before", err.Error())
		}
	}
	node, resource, err := s.loadUnit(ctx, actor, input.NodeID, input.ResourceID)
	if err != nil {
		return DropinPlan{}, err
	}
	if domain.IsProtectedSystemdUnit(resource.DisplayName) {
		return DropinPlan{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the unit is on the protected systemd denylist and cannot be configured")
	}
	management, err := s.store.SystemdAdmin().UnitManagement(ctx, node.ID, resource.ID)
	if err != nil {
		return DropinPlan{}, mapStoreError(err)
	}
	if management.State != domain.DiscoveryStateManaged {
		return DropinPlan{}, app.NewAuthError(app.AuthCodePlanNotExecutable,
			"the unit is not adopted as managed; adopt it before planning a drop-in")
	}
	digest := dropinDigest([]byte(input.Content))
	beforeDigest := expected
	var beforeContent *string
	revisions, err := s.store.SystemdAdmin().ListDropinRevisions(ctx, node.ID, resource.ID)
	if err != nil {
		return DropinPlan{}, mapStoreError(err)
	}
	for _, revision := range revisions {
		if revision.Status != "applied" || revision.DropinName != input.Name {
			continue
		}
		content := revision.Content
		beforeContent = &content
		if beforeDigest == "" {
			beforeDigest = revision.ContentDigest
		}
		break
	}
	if beforeDigest == "" {
		// The caller did not claim a prior version and FleetOps has never applied one. The Agent
		// still records the actual prior digest and the approval remains bound to the content it
		// does carry; "unknown" is an explicit absence of a conflict claim, not a wildcard write.
		beforeDigest = "unknown"
	}
	parameters := map[string]any{
		domain.OperationParameterResourceID:     resource.ID,
		domain.OperationParameterDropinName:     input.Name,
		domain.OperationParameterDropinRevision: digest,
		domain.OperationParameterDropinBefore:   beforeDigest,
	}
	result, err := s.plans.CreatePlan(ctx, actor, app.PlanInput{
		TaskType: domain.OperationSystemdDropinApply,
		Targets: []domain.ResourceScope{
			{Type: contract.ScopeTypeNode, ID: node.ID},
			{Type: contract.ScopeTypeResource, ID: resource.ID},
		},
		Steps: []app.PlanStepInput{{
			StepID:        "target-1",
			Operation:     domain.OperationSystemdDropinApply,
			FailurePolicy: contract.TaskStepFailurePolicyStopDependents,
			Parameters:    parameters,
		}},
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
	})
	if err != nil {
		return DropinPlan{}, err
	}
	plan := result.Value
	if existing, findErr := s.store.SystemdAdmin().DropinRevisionForPlan(ctx, plan.ID); findErr == nil {
		// An idempotent replay returns the original plan; it must also return the original body.
		if existing.ContentDigest != digest {
			return DropinPlan{}, app.NewAuthError(app.AuthCodeConflict,
				"the plan is already bound to a different drop-in body")
		}
		return DropinPlan{
			Plan:          plan,
			RevisionID:    existing.ID,
			ContentDigest: existing.ContentDigest,
			BeforeDigest:  existing.BeforeDigest,
			Diff:          renderDiff(existing.BeforeContent, input.Content),
		}, nil
	} else if !errors.Is(findErr, persistence.ErrNotFound) {
		return DropinPlan{}, mapStoreError(findErr)
	}
	revisionID, err := idgen.UUID()
	if err != nil {
		return DropinPlan{}, fmt.Errorf("generate a drop-in revision id: %w", err)
	}
	now := s.clock.Now().UTC()
	revision := persistence.SystemdDropinRevision{
		ID: revisionID, NodeID: node.ID, ResourceID: resource.ID,
		UnitName: resource.DisplayName, DropinName: input.Name,
		Content: input.Content, ContentDigest: digest,
		BeforeDigest: beforeDigest, BeforeContent: beforeContent,
		Status: "planned", CreatedBy: actor.Principal,
		CreatedAt: now, UpdatedAt: now,
	}
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if _, createErr := repos.SystemdAdmin().CreateDropinRevision(ctx, revision); createErr != nil {
			return createErr
		}
		if bindErr := repos.SystemdAdmin().BindDropinRevisionToPlan(ctx, revisionID, plan.ID, now); bindErr != nil {
			return bindErr
		}
		_, auditErr := s.audit.RecordTx(ctx, repos, s.auditEvent(actor, domain.AuditActionSystemdDropinPlanned,
			[]domain.ResourceScope{
				{Type: contract.ScopeTypeNode, ID: node.ID},
				{Type: contract.ScopeTypeResource, ID: resource.ID},
			}, contract.AuditOutcomeSuccess, map[string]any{
				"plan_id":         plan.ID,
				"unit":            resource.DisplayName,
				"dropin_name":     input.Name,
				"before_sha256":   beforeDigest,
				"after_sha256":    digest,
				"content_digest":  digest,
				"revision_id":     revisionID,
				"backup_required": beforeDigest != "" && beforeDigest != "absent",
			}))
		return auditErr
	})
	if err != nil {
		return DropinPlan{}, mapStoreError(err)
	}
	return DropinPlan{
		Plan:          plan,
		RevisionID:    revisionID,
		ContentDigest: digest,
		BeforeDigest:  beforeDigest,
		Diff:          renderDiff(beforeContent, input.Content),
	}, nil
}

// ReadDropin returns the latest managed revision with its body redacted.
//
// The body is the exact approved content, so it may contain an `Environment=` value. The
// read-back masks credential-bearing directives before it crosses the application boundary; the
// digest still identifies the exact stored body.
func (s *Service) ReadDropin(ctx context.Context, actor app.Actor, nodeID domain.NodeID, resourceID domain.ResourceID) (DropinReadback, error) {
	if err := s.authorizeNode(ctx, actor, nodeID, domain.PermissionResourcesRead); err != nil {
		return DropinReadback{}, err
	}
	revisions, err := s.store.SystemdAdmin().ListDropinRevisions(ctx, nodeID, resourceID)
	if err != nil {
		return DropinReadback{}, mapStoreError(err)
	}
	for _, revision := range revisions {
		if revision.Status != "applied" && revision.Status != "planned" {
			continue
		}
		readback := DropinReadback{
			UnitName: revision.UnitName, DropinName: revision.DropinName,
			Content: redactDropin(revision.Content), ContentDigest: revision.ContentDigest,
			Status: revision.Status, PlanID: revision.PlanID, TaskID: revision.TaskID,
			UpdatedAt: revision.UpdatedAt,
		}
		if len(readback.Content) > MaxReadbackBytes {
			return DropinReadback{}, app.NewAuthError(app.AuthCodeValidationFailed,
				"the stored drop-in read-back exceeds its bounded size")
		}
		return readback, nil
	}
	return DropinReadback{}, app.NewAuthError(app.AuthCodeNotFound,
		"no managed drop-in revision exists for this unit")
}

// loadUnit resolves the node, checks the caller's scope and loads one systemd-unit resource.
func (s *Service) loadUnit(ctx context.Context, actor app.Actor, nodeID domain.NodeID, resourceID domain.ResourceID) (domain.Node, domain.Resource, error) {
	if strings.TrimSpace(nodeID) == "" {
		return domain.Node{}, domain.Resource{}, validationError("node_id", "a node id is required")
	}
	node, err := s.store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		return domain.Node{}, domain.Resource{}, mapStoreError(err)
	}
	if !domain.ScopeCoversNode(actor.Scopes, node.ID, node.NodeGroupID) {
		s.deny(ctx, actor, []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: node.ID}}, "scope_not_granted")
		return domain.Node{}, domain.Resource{}, app.NewAuthError(app.AuthCodeNotFound, "the node was not found")
	}
	switch node.Status() {
	case contract.NodeStatusActive, contract.NodeStatusDegraded, contract.NodeStatusUnreachable:
	default:
		return domain.Node{}, domain.Resource{}, app.NewAuthError(app.AuthCodePlanNotExecutable,
			"the node is not in a manageable state")
	}
	resource, err := s.store.Telemetry().GetResource(ctx, resourceID)
	if err != nil {
		return domain.Node{}, domain.Resource{}, mapStoreError(err)
	}
	if resource.NodeID == nil || *resource.NodeID != node.ID {
		return domain.Node{}, domain.Resource{}, app.NewAuthError(app.AuthCodeNotFound,
			"the resource is not observed on this node")
	}
	if resource.Kind != contract.ResourceKindSystemdUnit {
		return domain.Node{}, domain.Resource{}, validationError("resource_id",
			"the target is not a systemd unit")
	}
	if strings.TrimSpace(resource.DisplayName) == "" {
		return domain.Node{}, domain.Resource{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the observed unit has no name")
	}
	return node, resource, nil
}

// authorizeNode loads a node and checks one permission and the caller's scope.
func (s *Service) authorizeNode(ctx context.Context, actor app.Actor, nodeID domain.NodeID, permission domain.Permission) error {
	if !actor.Can(permission) {
		s.deny(ctx, actor, []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: nodeID}}, "permission_not_granted")
		return app.NewAuthError(app.AuthCodePermissionDenied, "the account cannot perform this systemd action")
	}
	node, err := s.store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		return mapStoreError(err)
	}
	if !domain.ScopeCoversNode(actor.Scopes, node.ID, node.NodeGroupID) {
		s.deny(ctx, actor, []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: node.ID}}, "scope_not_granted")
		return app.NewAuthError(app.AuthCodeNotFound, "the node was not found")
	}
	return nil
}

// deny records a redacted authorization refusal when a recorder is configured.
func (s *Service) deny(ctx context.Context, actor app.Actor, targets []domain.ResourceScope, reason string) {
	if s.denials == nil {
		return
	}
	if err := s.denials.RecordDenial(ctx, actor, targets, reason); err != nil {
		s.logger.Warn("systemd administration denial audit failed", "reason", reason, "error", err.Error())
	}
}

// auditEvent builds the one event shape this service records.
func (s *Service) auditEvent(actor app.Actor, action string, targets []domain.ResourceScope,
	outcome contract.AuditOutcome, detail map[string]any) domain.AuditEvent {
	now := s.clock.Now().UTC()
	event := domain.AuditEvent{
		OccurredAt: now, RecordedAt: now,
		Action: action, Outcome: outcome,
		Actor: domain.AuditActor{
			Principal: actor.Principal, PrincipalKind: actor.Principal.Kind,
			OwningUserID: actor.OwningUserID,
		},
		Target: targets, Transport: actor.Transport,
		Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile:      contract.RedactionProfileStandard,
			RulesApplied: []contract.RedactionRule{}, RedactedFields: []string{}, RedactedFieldCount: 0,
		},
		Detail: detail,
	}
	return event
}

// validationError renders a field-scoped validation failure.
func validationError(field, detail string) *app.AuthError {
	err := app.NewAuthError(app.AuthCodeValidationFailed, detail)
	err.Field = field
	return err
}

// mapStoreError maps a storage failure onto a stable problem code.
func mapStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeNotFound, "the requested record was not found")
	case errors.Is(err, persistence.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, "the record changed while the request was applied; retry")
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, "the stored record is not usable")
	case errors.Is(err, persistence.ErrBusy):
		return app.NewAuthError(app.AuthCodeDependencyUnavailable, "the database is busy; retry")
	default:
		return err
	}
}

// dropinDigest renders the canonical digest form.
func dropinDigest(content []byte) string {
	sum := sha256.Sum256(content)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// redactDropin masks credential-bearing directive values. It never removes the directive name,
// so an approver can still see which setting the file controls.
func redactDropin(content string) string {
	lines := strings.Split(content, "\n")
	for index, line := range lines {
		trimmed := strings.TrimSpace(line)
		for _, directive := range []string{
			"Environment=", "EnvironmentFile=", "PassEnvironment=",
			"LoadCredential=", "SetCredential=", "ImportCredential=",
		} {
			if strings.HasPrefix(trimmed, directive) {
				lines[index] = directive + "[redacted]"
				break
			}
		}
	}
	return strings.Join(lines, "\n")
}

// renderDiff renders a bounded line diff for the approval screen.
func renderDiff(before *string, after string) string {
	beforeText := ""
	if before != nil {
		beforeText = *before
	}
	oldLines := strings.Split(strings.TrimSuffix(beforeText, "\n"), "\n")
	if beforeText == "" {
		oldLines = nil
	}
	newLines := strings.Split(strings.TrimSuffix(after, "\n"), "\n")
	var out strings.Builder
	out.WriteString("--- current\n+++ proposed\n")
	lines := 0
	// A simple positional diff is enough here: the file is a small, line-oriented unit fragment,
	// and the approval binding is the digest rather than the rendering. Keep the output stable and
	// bounded so a large body cannot become a UI or audit problem.
	for index := 0; index < len(oldLines) || index < len(newLines); index++ {
		if lines >= MaxDiffLines || out.Len() >= MaxDiffBytes {
			out.WriteString("... diff truncated\n")
			break
		}
		switch {
		case index >= len(oldLines):
			out.WriteString("+" + newLines[index] + "\n")
		case index >= len(newLines):
			out.WriteString("-" + oldLines[index] + "\n")
		case oldLines[index] == newLines[index]:
			out.WriteString(" " + oldLines[index] + "\n")
		default:
			out.WriteString("-" + oldLines[index] + "\n")
			if out.Len() < MaxDiffBytes {
				out.WriteString("+" + newLines[index] + "\n")
			}
		}
		lines++
	}
	return out.String()
}
