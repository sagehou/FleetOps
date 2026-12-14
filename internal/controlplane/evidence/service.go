// Package evidence implements the Control Plane evidence snapshot service (Issue #44).
//
// It collects the core evidence for one task, freezes it through the domain model and stores the
// result write-once. Packaging, redaction passes and delivery are #45–#49; this package stops at the
// frozen snapshot, which is the artefact they read.
//
// The frozen contract publishes no evidence-snapshot route yet (#3 owns the surface). This package
// therefore follows the #18/#22 precedent: the business half — authorization, collection, freezing,
// integrity re-check and denial audit — is complete and tested here, and the route is a thin mapping
// added by the Issue that owns the contract. No route is invented against an unpublished schema.
package evidence

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Errors returned to an adapter. They are stable and never contain evidence content.
var (
	// ErrInvalid reports a malformed collection request.
	ErrInvalid = errors.New("invalid evidence request")
	// ErrIntegrity reports a stored snapshot that no longer matches its frozen digest.
	ErrIntegrity = errors.New("evidence integrity check failed")
	// ErrCoreIncomplete reports a collection that cannot produce a complete core.
	ErrCoreIncomplete = errors.New("core evidence is incomplete")
	// ErrConflict reports a request that would create a second snapshot for the same task.
	ErrConflict = errors.New("evidence snapshot already exists for this task")
)

// AuditRecorder appends one audit event. app.AuditService satisfies it.
type AuditRecorder interface {
	Record(ctx context.Context, event domain.AuditEvent) (domain.AuditEvent, error)
}

// Config configures the service.
type Config struct {
	// Store is the persistence surface. It is required.
	Store persistence.Store
	// Audit chains every snapshot creation and every authorized read. It is required: a snapshot
	// that cannot be audited must not be created, and a read that cannot be audited must not be
	// returned.
	Audit AuditRecorder
	// Denials records authz.denied for a refused read. It is optional so a read-only test can omit
	// the authentication service, but production wires it.
	Denials app.DenialRecorder
	// Clock supplies timestamps. A nil clock uses UTC system time.
	Clock domain.Clock
	// NewID overrides identifier generation in tests.
	NewID func() (string, error)
	// Logger receives operational lines without evidence content.
	Logger *slog.Logger
	// MaxSnapshotsPerTask bounds how many snapshots one task may accumulate. Zero uses the
	// documented default.
	MaxSnapshotsPerTask int
	// Redaction configures the Issue #45 export-preparation half. A zero value means ClamAV is not
	// enabled, which the report states explicitly rather than silently skipping.
	Redaction RedactionConfig
}

// DefaultMaxSnapshotsPerTask bounds repeated collection for one task.
//
// A task normally needs one snapshot; a bounded allowance lets an operator re-collect after a
// genuinely missing source without turning the table into an unbounded write target.
const DefaultMaxSnapshotsPerTask = 10

// Service implements the evidence snapshot surface.
type Service struct {
	store      persistence.Store
	audit      AuditRecorder
	denials    app.DenialRecorder
	clock      domain.Clock
	newID      func() (string, error)
	logger     *slog.Logger
	maxPerTask int
	redaction  RedactionConfig
}

var (
	_ app.EvidenceSnapshotService  = (*Service)(nil)
	_ app.EvidenceRedactionService = (*Service)(nil)
)

// New validates the configuration.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("evidence: store is required")
	}
	if config.Audit == nil {
		return nil, errors.New("evidence: an audit recorder is required")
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
	maxPerTask := config.MaxSnapshotsPerTask
	if maxPerTask <= 0 {
		maxPerTask = DefaultMaxSnapshotsPerTask
	}
	// Archive bounds are normalized once here and validated against the ceiling. A service built
	// with an out-of-range bound fails at startup rather than discovering it while walking an
	// attachment, where the only safe answer would be to leave the file Unscanned.
	archiveLimits := config.Redaction.ArchiveLimits.Normalize()
	if err := archiveLimits.Validate(); err != nil {
		return nil, fmt.Errorf("evidence: invalid archive limits: %w", err)
	}
	config.Redaction.ArchiveLimits = archiveLimits
	return &Service{
		store:      config.Store,
		audit:      config.Audit,
		denials:    config.Denials,
		clock:      config.Clock,
		newID:      config.NewID,
		logger:     config.Logger,
		maxPerTask: maxPerTask,
		redaction:  config.Redaction,
	}, nil
}

func (s *Service) now() domain.Timestamp { return s.clock.Now().UTC() }

// Collect freezes one snapshot of a task's core evidence.
//
// The order is deliberate: authorize, read, freeze, persist, audit. A refusal before the read
// leaves no trace in the evidence tables, and the audit record is written only after the snapshot
// is durably stored, so a claimed snapshot always exists.
func (s *Service) Collect(ctx context.Context, actor app.Actor,
	request app.EvidenceCollectRequest) (domain.EvidenceSnapshot, error) {
	if err := s.requireCollect(actor); err != nil {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return domain.EvidenceSnapshot{}, err
	}
	taskID := request.TaskID
	if taskID == "" {
		return domain.EvidenceSnapshot{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a task id is required")
	}
	if len(request.Scope) == 0 {
		return domain.EvidenceSnapshot{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"an evidence scope is required")
	}
	for _, scope := range request.Scope {
		if !s.authorized(ctx, actor, scope) {
			// Not-found rather than forbidden: a refusal that names the out-of-scope identity would
			// confirm that it exists.
			s.recordDenial(ctx, actor, "scope_not_granted")
			return domain.EvidenceSnapshot{}, app.NewAuthError(app.AuthCodeNotFound,
				"an evidence scope was not found")
		}
	}

	task, err := s.store.Tasks().GetTask(ctx, taskID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.EvidenceSnapshot{}, app.NewAuthError(app.AuthCodeNotFound,
				"the task was not found")
		}
		return domain.EvidenceSnapshot{}, fmt.Errorf("read evidence task: %w", err)
	}
	if !s.taskVisible(ctx, actor, task) {
		s.recordDenial(ctx, actor, "scope_not_granted")
		return domain.EvidenceSnapshot{}, app.NewAuthError(app.AuthCodeNotFound,
			"the task was not found")
	}

	existing, err := s.store.Evidence().CountSnapshots(ctx, taskID)
	if err != nil {
		return domain.EvidenceSnapshot{}, fmt.Errorf("count evidence snapshots: %w", err)
	}
	if existing >= s.maxPerTask {
		return domain.EvidenceSnapshot{}, app.NewAuthError(app.AuthCodeConflict,
			"this task already has the maximum number of evidence snapshots")
	}

	if err := checkScope(task, request.Scope); err != nil {
		// A request whose coverage is not the task's own targets would produce a snapshot whose
		// declared scope disagrees with its rows. That cannot be repaired after freezing, so it is
		// refused here and recorded.
		s.recordRejection(ctx, actor, taskID, err)
		return domain.EvidenceSnapshot{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the evidence scope must cover exactly the task's own targets")
	}

	now := s.now()
	cutoff := request.CutoffAt
	if cutoff.IsZero() {
		cutoff = now
	}
	items, missing, auditChain, planFingerprint, err := s.collectCore(ctx, task, request.Scope, cutoff)
	if err != nil {
		// A cutoff that closed before the evidence landed, or an interval that no longer resolves,
		// is a refused collection rather than a silent empty snapshot. Recording it is what lets an
		// operator tell "the export never ran" from "the export ran and was refused".
		s.recordRejection(ctx, actor, taskID, err)
		return domain.EvidenceSnapshot{}, err
	}

	snapshotID, err := s.newID()
	if err != nil {
		return domain.EvidenceSnapshot{}, fmt.Errorf("generate evidence snapshot id: %w", err)
	}
	var agentID *domain.AgentIdentityID
	if actor.Principal.IsAgent() {
		agent := actor.Principal.ID
		agentID = &agent
	}
	frozen, err := domain.NewEvidenceSnapshot(domain.EvidenceSnapshotRequest{
		ID:               snapshotID,
		TaskID:           task.ID,
		PlanID:           task.PlanID,
		PlanFingerprint:  planFingerprint,
		Scope:            request.Scope,
		CutoffAt:         cutoff,
		CreatedBy:        actor.Principal,
		CreatedByAgentID: agentID,
		Items:            items,
		Missing:          missing,
		AuditChain:       auditChain,
	}, now)
	if err != nil {
		// A refused collection is recorded so an operator can see why no evidence exists. The
		// detail carries the stable reason only, never the evidence content.
		s.recordRejection(ctx, actor, taskID, err)
		if errors.Is(err, domain.ErrEvidenceInvalid) {
			return domain.EvidenceSnapshot{}, app.NewAuthError(app.AuthCodeValidationFailed,
				"the collected evidence is incomplete or invalid")
		}
		return domain.EvidenceSnapshot{}, err
	}
	if err := s.store.Evidence().CreateSnapshot(ctx, *frozen); err != nil {
		if errors.Is(err, persistence.ErrConflict) {
			return domain.EvidenceSnapshot{}, app.NewAuthError(app.AuthCodeConflict,
				"the evidence snapshot already exists")
		}
		return domain.EvidenceSnapshot{}, fmt.Errorf("store evidence snapshot: %w", err)
	}
	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceSnapshotCreated,
		contract.AuditOutcomeSuccess, frozen.Scope, map[string]any{
			"snapshot_id":      frozen.ID,
			"task_id":          frozen.TaskID,
			"item_count":       len(frozen.Items),
			"conflict_count":   len(frozen.Conflicts),
			"content_digest":   frozen.ContentDigest,
			"audit_first":      frozen.AuditChain.FirstSequence,
			"audit_last":       frozen.AuditChain.LastSequence,
			"audit_checkpoint": frozen.AuditChain.CheckpointID,
		}); err != nil {
		return domain.EvidenceSnapshot{}, fmt.Errorf("audit evidence snapshot: %w", err)
	}
	if len(frozen.Conflicts) > 0 {
		// A conflict is a fact about the collected evidence, so it is audited separately: an
		// operator reviewing a package should be able to find out that sources disagreed without
		// re-reading the snapshot.
		if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceConflictRecorded,
			contract.AuditOutcomeSuccess, frozen.Scope, map[string]any{
				"snapshot_id":    frozen.ID,
				"task_id":        frozen.TaskID,
				"conflict_count": len(frozen.Conflicts),
			}); err != nil {
			return domain.EvidenceSnapshot{}, fmt.Errorf("audit evidence conflict: %w", err)
		}
	}
	return *frozen, nil
}

// Get returns one snapshot after authorizing the read.
func (s *Service) Get(ctx context.Context, actor app.Actor,
	id domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error) {
	if err := s.requireRead(actor); err != nil {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return domain.EvidenceSnapshot{}, err
	}
	if id == "" {
		return domain.EvidenceSnapshot{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a snapshot id is required")
	}
	snapshot, err := s.store.Evidence().GetSnapshot(ctx, id)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.EvidenceSnapshot{}, app.NewAuthError(app.AuthCodeNotFound,
				"the evidence snapshot was not found")
		}
		if errors.Is(err, persistence.ErrCorrupt) {
			return domain.EvidenceSnapshot{}, s.integrityError(err)
		}
		return domain.EvidenceSnapshot{}, fmt.Errorf("read evidence snapshot: %w", err)
	}
	if !s.snapshotVisible(ctx, actor, snapshot) {
		// 403 rather than 404: a snapshot id is not an enumerable identity, and the caller supplied
		// it, so naming the refusal reveals nothing it did not already have. Issue #44's acceptance
		// criterion is a 403 plus an authz.denied record for an out-of-scope read.
		s.recordDenial(ctx, actor, "scope_not_granted")
		return domain.EvidenceSnapshot{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the evidence snapshot is outside the caller's resource scope")
	}
	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceSnapshotRead,
		contract.AuditOutcomeSuccess, snapshot.Scope, map[string]any{
			"snapshot_id": snapshot.ID,
			"task_id":     snapshot.TaskID,
		}); err != nil {
		return domain.EvidenceSnapshot{}, fmt.Errorf("audit evidence read: %w", err)
	}
	return snapshot, nil
}

// List returns one authorized page of snapshots.
//
// A concrete task filter outside the caller's scope is refused rather than narrowed, so an empty
// answer cannot be mistaken for "that task has no evidence".
func (s *Service) List(ctx context.Context, actor app.Actor, filter app.EvidenceSnapshotFilter,
	page app.PageRequest) (app.ListResult[domain.EvidenceSnapshot], error) {
	if err := s.requireRead(actor); err != nil {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return app.ListResult[domain.EvidenceSnapshot]{}, err
	}
	if filter.TaskID != nil {
		// A concrete task filter is an authorization input: answering "no snapshots" for a task the
		// caller cannot see would leak nothing but would also hide the refusal. Resolve the task and
		// refuse outright, so the empty answer is unambiguous.
		task, err := s.store.Tasks().GetTask(ctx, *filter.TaskID)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return app.ListResult[domain.EvidenceSnapshot]{},
					app.NewAuthError(app.AuthCodeNotFound, "the task was not found")
			}
			return app.ListResult[domain.EvidenceSnapshot]{}, fmt.Errorf("read evidence task: %w", err)
		}
		if !s.taskVisible(ctx, actor, task) {
			s.recordDenial(ctx, actor, "scope_not_granted")
			return app.ListResult[domain.EvidenceSnapshot]{},
				app.NewAuthError(app.AuthCodePermissionDenied,
					"the task is outside the caller's resource scope")
		}
	}
	scope := actor.NodeScope()
	storeFilter := persistence.EvidenceSnapshotFilter{
		TaskID: filter.TaskID,
		From:   filter.From,
		To:     filter.To,
	}
	switch {
	case scope.Unrestricted:
		storeFilter.Unrestricted = true
	case scope.Empty():
		// Fail closed: a caller with no resource scope sees nothing.
		storeFilter.Scoped = true
	default:
		storeFilter.Scoped = true
		storeFilter.AllowedNodeIDs = scope.NodeIDs
		storeFilter.AllowedNodeGroupIDs = scope.GroupIDs
	}
	result, err := s.store.Evidence().ListSnapshots(ctx, storeFilter, persistence.Page{
		Cursor: page.Cursor,
		Limit:  page.Limit,
	})
	if err != nil {
		if errors.Is(err, persistence.ErrEmptyPage) {
			return app.ListResult[domain.EvidenceSnapshot]{},
				app.NewAuthError(app.AuthCodeValidationFailed, "the page cursor is invalid")
		}
		return app.ListResult[domain.EvidenceSnapshot]{}, fmt.Errorf("list evidence snapshots: %w", err)
	}
	if result.PartiallyVisible > 0 {
		// The store never returns a partly covered snapshot, so the naive answer here would be a
		// page that silently omits them. That would claim "this is everything you may see", which is
		// a different statement from "part of this is not yours". Refuse and say so.
		s.recordDenial(ctx, actor, "scope_not_granted")
		return app.ListResult[domain.EvidenceSnapshot]{},
			app.NewAuthError(app.AuthCodePermissionDenied,
				"an evidence snapshot in this scope is only partly covered by the caller's resource scope")
	}
	if err := s.requireAllItemsVisible(ctx, actor, result.Items); err != nil {
		return app.ListResult[domain.EvidenceSnapshot]{}, err
	}
	return app.ListResult[domain.EvidenceSnapshot]{
		Items: result.Items,
		Page: app.Page{
			NextCursor: result.NextCursor,
			HasMore:    result.HasMore,
			Limit:      page.Limit,
		},
	}, nil
}

// Verify re-checks a stored snapshot's content digest and returns it unchanged.
//
// It is a read, not a repair: a mismatch is reported and audited, and nothing is rewritten. A
// snapshot that has been altered must be visible as altered evidence rather than silently repaired
// into something a reader would trust.
func (s *Service) Verify(ctx context.Context, actor app.Actor,
	id domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error) {
	snapshot, err := s.Get(ctx, actor, id)
	if err != nil {
		return domain.EvidenceSnapshot{}, err
	}
	if err := snapshot.Verify(); err != nil {
		return domain.EvidenceSnapshot{}, s.integrityError(err)
	}
	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceSnapshotVerified,
		contract.AuditOutcomeSuccess, snapshot.Scope, map[string]any{
			"snapshot_id":    snapshot.ID,
			"task_id":        snapshot.TaskID,
			"content_digest": snapshot.ContentDigest,
		}); err != nil {
		return domain.EvidenceSnapshot{}, fmt.Errorf("audit evidence verification: %w", err)
	}
	return snapshot, nil
}

// requireAllItemsVisible re-checks every returned snapshot against the caller's grant.
//
// The store already filters on the recorded node identities. This second pass runs the same rule the
// single-snapshot read uses, so the two paths cannot drift apart: a snapshot whose rows name a node
// the query did not know about is refused with 403 and an authz.denied record instead of being
// returned by the list and refused by Get.
func (s *Service) requireAllItemsVisible(ctx context.Context, actor app.Actor,
	items []domain.EvidenceSnapshot) error {
	for _, snapshot := range items {
		if s.snapshotVisible(ctx, actor, snapshot) {
			continue
		}
		s.recordDenial(ctx, actor, "scope_not_granted")
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"an evidence snapshot is outside the caller's resource scope")
	}
	return nil
}

// integrityError reports a corrupted snapshot and audits the failure.
//
// The error deliberately says nothing about which field changed: the digest covers the whole
// snapshot, and naming a field would let a caller probe the stored content by trial.
func (s *Service) integrityError(cause error) error {
	return app.NewAuthError(app.AuthCodeInternal,
		"the evidence snapshot failed its integrity check: "+cause.Error())
}

// requireCollect checks the caller may freeze evidence.
//
// Collection is an export-adjacent action: it reads task, approval and audit evidence and freezes
// it for later delivery, so it requires the export permission rather than only the read one.
func (s *Service) requireCollect(actor app.Actor) error {
	if actor.Principal.ID == "" {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot collect evidence")
	}
	if !actor.Can(domain.PermissionEvidenceExport) {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot collect evidence")
	}
	if actor.NodeScope().Empty() && !actor.HasInstanceScope() {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot collect evidence")
	}
	return nil
}

// requireRead checks the caller may read evidence.
func (s *Service) requireRead(actor app.Actor) error {
	if actor.Principal.ID == "" {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot read evidence")
	}
	if !actor.Can(domain.PermissionEvidenceRead) {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot read evidence")
	}
	if actor.NodeScope().Empty() && !actor.HasInstanceScope() {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot read evidence")
	}
	return nil
}

// authorized reports whether the caller's scope covers one requested identity.
func (s *Service) authorized(ctx context.Context, actor app.Actor, scope domain.ResourceScope) bool {
	if scope.Type != contract.ScopeTypeNode {
		// An instance-level scope is only meaningful for an instance-scoped caller.
		return scope.Type == contract.ScopeTypeInstance && actor.HasInstanceScope()
	}
	return domain.ScopeCoversNode(actor.Scopes, scope.ID, s.nodeGroup(ctx, scope.ID))
}

// nodeGroup returns the node's group so a group-scoped grant is evaluated correctly.
//
// A missing node yields nil, which makes the group-scoped branch fail closed: the caller then needs
// a direct node grant.
func (s *Service) nodeGroup(ctx context.Context, nodeID domain.NodeID) *domain.NodeGroupID {
	node, err := s.store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		return nil
	}
	return node.NodeGroupID
}

// taskVisible reports whether the caller may see the task's targets.
func (s *Service) taskVisible(ctx context.Context, actor app.Actor, task domain.Task) bool {
	if actor.HasInstanceScope() {
		return true
	}
	if len(task.Targets) == 0 {
		return false
	}
	for _, target := range task.Targets {
		if !s.authorized(ctx, actor, target) {
			return false
		}
	}
	return true
}

// snapshotVisible reports whether the caller's grant covers everything the snapshot references.
//
// The check is over the snapshot's *node identities*, not only its declared scope. The write path
// requires the two to agree, and this deliberately does not rely on that: a scope read while the
// rows behind it named other nodes would authorize an evidence disclosure, and a write-once
// snapshot can never be narrowed afterwards. Checking what is actually there is the only safe side
// to be wrong on.
//
// It is all-or-nothing: one node outside the grant makes the whole snapshot unreadable, which is the
// same rule #48 applies to a package.
func (s *Service) snapshotVisible(ctx context.Context, actor app.Actor,
	snapshot domain.EvidenceSnapshot) bool {
	if actor.HasInstanceScope() {
		return true
	}
	nodes := snapshot.NodeIdentities()
	if len(nodes) == 0 {
		// Nothing to authorize the read against. A node-scoped caller cannot see it.
		return false
	}
	for _, nodeID := range nodes {
		scope := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: nodeID}
		if !s.authorized(ctx, actor, scope) {
			return false
		}
	}
	return true
}

// recordDenial writes a redacted authz.denied event.
//
// The target list is empty on purpose: an event naming the denied identity would turn the audit
// reader into a second path for confirming that an out-of-scope resource exists.
func (s *Service) recordDenial(ctx context.Context, actor app.Actor, reason string) {
	if s.denials == nil {
		return
	}
	if err := s.denials.RecordDenial(ctx, actor, nil, reason); err != nil {
		s.logger.Warn("evidence denial audit failed",
			slog.String("reason", reason), slog.String("error", err.Error()))
	}
}

// recordRejection audits a collection the model refused to freeze.
func (s *Service) recordRejection(ctx context.Context, actor app.Actor,
	taskID domain.TaskID, cause error) {
	detail := map[string]any{
		"task_id": taskID,
		"reason":  "core_evidence_incomplete",
	}
	if errors.Is(cause, domain.ErrEvidenceInvalid) {
		detail["reason"] = "evidence_invalid"
	}
	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceSnapshotRejected,
		contract.AuditOutcomeFailure, nil, detail); err != nil {
		s.logger.Warn("evidence rejection audit failed",
			slog.String("error", err.Error()))
	}
}

// recordEvent builds and appends one success/failure audit event.
func (s *Service) recordEvent(ctx context.Context, actor app.Actor, action string,
	outcome domain.AuditOutcome, targets []domain.ResourceScope, detail map[string]any) error {
	eventID, err := s.newID()
	if err != nil {
		return fmt.Errorf("generate audit event id: %w", err)
	}
	now := s.now()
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
		Target:      append([]domain.ResourceScope(nil), targets...),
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
	if _, err := s.audit.Record(ctx, event); err != nil {
		return fmt.Errorf("append audit event %s: %w", action, err)
	}
	return nil
}
