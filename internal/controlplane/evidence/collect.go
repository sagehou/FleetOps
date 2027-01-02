package evidence

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// errScopeMismatch reports a requested coverage that is not the task's own node targets.
var errScopeMismatch = errors.New("evidence scope does not match the task targets")

// collectCore reads the core evidence for one task and returns it ready to freeze.
//
// Every value is read from the module that owns it: the task from the Task Engine, the approval from
// the plan/approval storage, the interval from the audit chain, the node state from the node
// directory and the configuration fingerprint from the #22 drift projection. None of it is accepted
// from the caller, because a snapshot built from caller-supplied "evidence" would prove nothing.
//
// The collection instant of an item is the instant the original record was produced (the task's
// finish, the approval's decision, the audit interval's last event). The snapshot's own
// CollectedAt is the freeze instant. Keeping the two apart is what lets a cutoff that closed before
// the freeze still describe a coherent window.
func (s *Service) collectCore(ctx context.Context, task domain.Task, scope []domain.ResourceScope,
	cutoff domain.Timestamp) ([]domain.EvidenceItem, []domain.EvidenceMissingEvidence,
	domain.AuditChainPosition, string, error) {
	items := make([]domain.EvidenceItem, 0, 8)
	missing := make([]domain.EvidenceMissingEvidence, 0, 2)

	taskItem, err := s.taskItem(ctx, task, cutoff)
	if err != nil {
		return nil, nil, domain.AuditChainPosition{}, "", err
	}
	items = append(items, taskItem)

	// The approval is part of the core, so a task that needed one and has no stored decision is a
	// blocked snapshot rather than a gap.
	approvalItem, err := s.approvalItem(ctx, task, cutoff)
	if err != nil {
		return nil, nil, domain.AuditChainPosition{}, "", err
	}
	items = append(items, approvalItem)

	auditItem, position, err := s.auditItem(ctx, task, cutoff)
	if err != nil {
		return nil, nil, domain.AuditChainPosition{}, "", err
	}
	items = append(items, auditItem)

	// Node state and configuration fingerprint are collected per node in the *frozen* scope, never
	// per task target. The two are required to be the same set (see checkScope), but iterating the
	// scope is what makes that property hold by construction rather than by a check that a later
	// edit could forget: a snapshot is write-once, so an item collected outside its own scope could
	// never be removed afterwards, and every read of the snapshot would then disclose it.
	//
	// A node with no fingerprint is a declared gap rather than a failed collection: a freshly
	// enrolled node may legitimately have no baseline yet.
	for _, entry := range scope {
		if entry.Type != contract.ScopeTypeNode {
			continue
		}
		nodeItems, nodeMissing, err := s.nodeEvidence(ctx, entry.ID, cutoff)
		if err != nil {
			return nil, nil, domain.AuditChainPosition{}, "", err
		}
		items = append(items, nodeItems...)
		missing = append(missing, nodeMissing...)
	}

	observationItems, err := s.observationEvidence(ctx, task, cutoff)
	if err != nil {
		return nil, nil, domain.AuditChainPosition{}, "", err
	}
	items = append(items, observationItems...)

	return items, missing, position, task.PlanFingerprint, nil
}

// observationEvidence freezes completed read-only observations for this task as
// resource_snapshot items. Observations remain optional evidence: an older snapshot stays valid
// when no result has landed yet, and a later completed observation can support a new window
// without rewriting earlier snapshots.
func (s *Service) observationEvidence(ctx context.Context, task domain.Task,
	cutoff domain.Timestamp) ([]domain.EvidenceItem, error) {
	observations, err := s.store.Tasks().ListUnknownObservations(ctx, task.ID)
	if err != nil {
		return nil, fmt.Errorf("read task observations: %w", err)
	}
	items := make([]domain.EvidenceItem, 0, len(observations))
	for _, observation := range observations {
		if observation.Status != domain.ObservationStatusCompleted ||
			observation.ObservedAt == nil || observation.CompletedAt == nil {
			continue
		}
		if observation.CompletedAt.After(cutoff) {
			continue
		}
		itemID, err := s.newID()
		if err != nil {
			return nil, fmt.Errorf("generate observation evidence item id: %w", err)
		}
		taskID := task.ID
		digest := strings.TrimPrefix(observation.ResultDigest, "sha256:")
		items = append(items, domain.EvidenceItem{
			ID:            itemID,
			Kind:          domain.EvidenceKindResourceSnapshot,
			Subject:       domain.EvidenceSubject{TaskID: &taskID},
			Source:        domain.EvidenceSourceAgentCollected,
			SourceID:      observation.ID,
			Collector:     "agent:" + observation.AgentID,
			CollectedAt:   *observation.CompletedAt,
			ContentDigest: digest,
			Sensitivity:   contract.SensitivityInternal,
			Observation: &domain.ObservationEvidenceReference{
				ObservationID: observation.ID,
				NodeID:        observation.NodeID,
				Attempt:       observation.Attempt,
				Validator:     observation.Validator,
				Status:        observation.ResultStatus,
				ObservedAt:    *observation.ObservedAt,
				CompletedAt:   *observation.CompletedAt,
				ErrorCode:     observation.ErrorCode,
				Findings:      append([]domain.ObservationFinding(nil), observation.Findings...),
			},
		})
	}
	return items, nil
}

// checkScope requires the requested coverage to be exactly the task's own node targets.
//
// Narrowing it is the bug this exists to prevent: the snapshot would be frozen with a narrow scope
// while its evidence came from a wider set, so an authorization check on the scope would authorize
// one set of nodes while the rows disclosed another. Widening it is also refused, because evidence
// about a node the task never touched is not evidence of that task.
//
// Refusing is deliberate rather than recording a gap. A partial collection of a task is not a
// snapshot of that task with some gaps; it is a different, smaller claim, and a package built from
// it would look complete while covering only part of the work.
func checkScope(task domain.Task, scope []domain.ResourceScope) error {
	targets := make(map[domain.NodeID]struct{}, len(task.Targets))
	for _, target := range task.Targets {
		if target.Type == contract.ScopeTypeNode && target.ID != "" {
			targets[target.ID] = struct{}{}
		}
	}
	requested := make(map[domain.NodeID]struct{}, len(scope))
	for _, entry := range scope {
		if entry.Type == contract.ScopeTypeNode && entry.ID != "" {
			requested[entry.ID] = struct{}{}
		}
	}
	if len(targets) != len(requested) {
		return fmt.Errorf("%w: the requested scope must cover exactly the task's %d node target(s)",
			errScopeMismatch, len(targets))
	}
	for nodeID := range targets {
		if _, ok := requested[nodeID]; !ok {
			return fmt.Errorf("%w: node %q is a task target but outside the requested scope",
				errScopeMismatch, nodeID)
		}
	}
	for nodeID := range requested {
		if _, ok := targets[nodeID]; !ok {
			return fmt.Errorf("%w: node %q is in the requested scope but not a task target",
				errScopeMismatch, nodeID)
		}
	}
	return nil
}

// taskItem builds the task-record evidence.
func (s *Service) taskItem(ctx context.Context, task domain.Task,
	cutoff domain.Timestamp) (domain.EvidenceItem, error) {
	itemID, err := s.newID()
	if err != nil {
		return domain.EvidenceItem{}, fmt.Errorf("generate evidence item id: %w", err)
	}
	// The attempt ledger is the durable provenance of "which run this row describes". An unknown
	// outcome is scoped to one attempt, so reconciliation (#43) needs the attempt frozen in the
	// evidence instead of guessing it from the current row.
	attempt := 0
	latest, attemptErr := s.store.Tasks().LatestAttempt(ctx, task.ID)
	switch {
	case attemptErr == nil:
		attempt = latest.Attempt
	case !errors.Is(attemptErr, persistence.ErrNotFound):
		return domain.EvidenceItem{}, fmt.Errorf("read evidence task attempt: %w", attemptErr)
	}
	collectedAt := task.CreatedAt
	if task.FinishedAt != nil {
		collectedAt = *task.FinishedAt
	}
	if collectedAt.After(cutoff) {
		return domain.EvidenceItem{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the task finished after the evidence cutoff; extend the cutoff and re-collect")
	}
	taskID := task.ID
	return domain.EvidenceItem{
		ID:          itemID,
		Kind:        domain.EvidenceKindTaskRecord,
		Subject:     domain.EvidenceSubject{TaskID: &taskID},
		Source:      domain.EvidenceSourceControlPlane,
		SourceID:    task.ID,
		Collector:   "control_plane",
		CollectedAt: collectedAt,
		// The task row's own identity is its content: there is no opaque blob to digest, and #46
		// re-reads the row through the Task Engine when it packages.
		Sensitivity: contract.SensitivityInternal,
		Task: &domain.TaskEvidenceReference{
			TaskID:          task.ID,
			TaskType:        task.Type,
			Status:          task.Status(),
			Attempt:         attempt,
			PlanID:          task.PlanID,
			PlanFingerprint: task.PlanFingerprint,
			CreatedAt:       task.CreatedAt,
			FinishedAt:      task.FinishedAt,
		},
	}, nil
}

// approvalItem builds the approval-record evidence.
func (s *Service) approvalItem(ctx context.Context, task domain.Task,
	cutoff domain.Timestamp) (domain.EvidenceItem, error) {
	if task.ApprovalID == nil {
		// A task that never required an approval still needs a core approval record. Recording the
		// absence as a durable item keeps the core set complete and states why, instead of leaving a
		// reader to guess whether an approval was lost.
		return s.noApprovalItem(task, cutoff)
	}
	approval, err := s.store.Plans().GetApproval(ctx, *task.ApprovalID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.EvidenceItem{}, app.NewAuthError(app.AuthCodeNotFound,
				"the task's approval record was not found")
		}
		return domain.EvidenceItem{}, fmt.Errorf("read evidence approval: %w", err)
	}
	itemID, err := s.newID()
	if err != nil {
		return domain.EvidenceItem{}, fmt.Errorf("generate evidence item id: %w", err)
	}
	// The cutoff is judged against when the record landed in the Control Plane, not against the
	// instant it describes. A decision taken inside the window but persisted after it belongs to the
	// later window: an approval that a reader could still be waiting for is not evidence the earlier
	// snapshot may claim.
	collectedAt := approval.UpdatedAt
	if collectedAt.IsZero() {
		collectedAt = approval.RequestedAt
	}
	if collectedAt.After(cutoff) {
		return domain.EvidenceItem{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the approval record landed after the evidence cutoff; extend the cutoff and re-collect")
	}
	approvalID := approval.ID
	return domain.EvidenceItem{
		ID:          itemID,
		Kind:        domain.EvidenceKindApprovalRecord,
		Subject:     domain.EvidenceSubject{ApprovalID: &approvalID},
		Source:      domain.EvidenceSourceControlPlane,
		SourceID:    approval.ID,
		Collector:   "control_plane",
		CollectedAt: collectedAt,
		Sensitivity: contract.SensitivityInternal,
		Approval: &domain.ApprovalEvidenceReference{
			ApprovalID:      approval.ID,
			PlanID:          approval.PlanID,
			PlanFingerprint: approval.PlanFingerprint,
			Status:          approval.Status,
			DecidedAt:       approval.DecidedAt,
		},
	}, nil
}

// noApprovalItem records that a task never needed an approval.
//
// A task that was never plan-bound has no approval row, and inventing one would be worse than
// stating the fact: the snapshot says explicitly that this task required no approval, with the
// contract's `not_collected` reason and a human-readable detail. The item is aux-flagged as partial
// so ValidateCore cannot mistake it for a real approval decision, and the kind is not required at
// all for a task that was not plan-bound (RequiredEvidenceKinds derives that from the plan id).
func (s *Service) noApprovalItem(task domain.Task,
	cutoff domain.Timestamp) (domain.EvidenceItem, error) {
	itemID, err := s.newID()
	if err != nil {
		return domain.EvidenceItem{}, fmt.Errorf("generate evidence item id: %w", err)
	}
	if task.CreatedAt.After(cutoff) {
		return domain.EvidenceItem{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the task was created after the evidence cutoff; extend the cutoff and re-collect")
	}
	// The task identity is the subject: there is no approval to point at, and naming a fabricated
	// approval id would be indistinguishable from a lost record.
	taskID := task.ID
	return domain.EvidenceItem{
		ID:          itemID,
		Kind:        domain.EvidenceKindApprovalRecord,
		Subject:     domain.EvidenceSubject{TaskID: &taskID},
		Source:      domain.EvidenceSourceControlPlane,
		SourceID:    "no-approval:" + task.ID,
		Collector:   "control_plane",
		CollectedAt: task.CreatedAt,
		Sensitivity: contract.SensitivityInternal,
		Partial:     true,
		GapReason:   domain.EvidenceGapNotCollected,
		GapDetail:   "the task was created without an approval requirement",
	}, nil
}

// auditItem builds the audit-chain-position evidence and the snapshot-level position.
//
// The interval is the contiguous chain range the task's events occupy. Its size is derived from the
// two sequence bounds, so a reader recomputing it gets the same number without re-reading the chain.
func (s *Service) auditItem(ctx context.Context, task domain.Task,
	cutoff domain.Timestamp) (domain.EvidenceItem, domain.AuditChainPosition, error) {
	taskID := task.ID
	first, err := s.store.Audit().ListAuditEvents(ctx,
		persistence.AuditEventFilter{TaskID: &taskID},
		persistence.Page{Limit: 1})
	if err != nil {
		return domain.EvidenceItem{}, domain.AuditChainPosition{}, fmt.Errorf("read audit interval: %w", err)
	}
	if len(first.Items) == 0 {
		// A task with no audit record is a broken chain, not a gap: every state change commits with
		// its audit row, so a missing one means the evidence cannot be trusted.
		return domain.EvidenceItem{}, domain.AuditChainPosition{},
			app.NewAuthError(app.AuthCodePreconditionFailed,
				"the task has no audit record; the evidence chain cannot be established")
	}
	last, err := s.store.Audit().ListAuditEvents(ctx,
		persistence.AuditEventFilter{TaskID: &taskID},
		persistence.Page{Limit: 1, Descending: true})
	if err != nil {
		return domain.EvidenceItem{}, domain.AuditChainPosition{}, fmt.Errorf("read audit interval: %w", err)
	}
	if len(last.Items) == 0 {
		return domain.EvidenceItem{}, domain.AuditChainPosition{},
			app.NewAuthError(app.AuthCodePreconditionFailed, "the task audit interval is unreadable")
	}
	position := domain.AuditChainPosition{
		FirstSequence: first.Items[0].Sequence,
		LastSequence:  last.Items[0].Sequence,
	}
	position.EventCount = int(position.LastSequence - position.FirstSequence + 1)
	// Record the newest signed checkpoint that commits to part of the interval. A later checkpoint
	// that starts after the interval ended cannot cover it.
	if checkpoint, err := s.store.Audit().LatestCheckpoint(ctx); err == nil {
		if checkpoint.Sequence >= position.FirstSequence && checkpoint.Sequence <= position.LastSequence {
			position.CheckpointID = checkpoint.ID
		}
	} else if !errors.Is(err, persistence.ErrNotFound) {
		return domain.EvidenceItem{}, domain.AuditChainPosition{},
			fmt.Errorf("read audit checkpoint: %w", err)
	}
	collectedAt := last.Items[0].OccurredAt
	if collectedAt.After(cutoff) {
		return domain.EvidenceItem{}, domain.AuditChainPosition{},
			app.NewAuthError(app.AuthCodeValidationFailed,
				"the audit interval ends after the evidence cutoff; extend the cutoff and re-collect")
	}
	itemID, err := s.newID()
	if err != nil {
		return domain.EvidenceItem{}, domain.AuditChainPosition{}, fmt.Errorf("generate evidence item id: %w", err)
	}
	item := domain.EvidenceItem{
		ID:          itemID,
		Kind:        domain.EvidenceKindAuditChainPosition,
		Subject:     domain.EvidenceSubject{TaskID: &taskID},
		Source:      domain.EvidenceSourceControlPlane,
		SourceID:    fmt.Sprintf("audit:%d..%d", position.FirstSequence, position.LastSequence),
		Collector:   "control_plane",
		CollectedAt: collectedAt,
		Sensitivity: contract.SensitivitySensitive,
		AuditChain:  &position,
	}
	return item, position, nil
}

// nodeEvidence collects the node-state and configuration-fingerprint items for one node.
func (s *Service) nodeEvidence(ctx context.Context, nodeID domain.NodeID,
	cutoff domain.Timestamp) ([]domain.EvidenceItem, []domain.EvidenceMissingEvidence, error) {
	node, err := s.store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return nil, nil, app.NewAuthError(app.AuthCodeNotFound,
				"an evidence scope node was not found")
		}
		return nil, nil, fmt.Errorf("read evidence node: %w", err)
	}
	// Same rule as the approval: the node row's own landing instant, not the heartbeat instant it
	// records. A node updated after the cutoff has state this window cannot claim.
	collectedAt := node.UpdatedAt
	if collectedAt.IsZero() {
		collectedAt = node.CreatedAt
	}
	if collectedAt.After(cutoff) {
		return nil, nil, app.NewAuthError(app.AuthCodeValidationFailed,
			"the node row landed after the evidence cutoff; extend the cutoff and re-collect")
	}

	nodeItemID, err := s.newID()
	if err != nil {
		return nil, nil, fmt.Errorf("generate evidence item id: %w", err)
	}
	subject := domain.EvidenceSubject{NodeID: &nodeID}
	items := []domain.EvidenceItem{{
		ID:          nodeItemID,
		Kind:        domain.EvidenceKindNodeStatus,
		Subject:     subject,
		Source:      domain.EvidenceSourceControlPlane,
		SourceID:    node.ID,
		Collector:   "control_plane",
		CollectedAt: collectedAt,
		ClockSync:   &node.ClockSync,
		Sensitivity: contract.SensitivityInternal,
		NodeStatus: &domain.NodeStatusEvidenceReference{
			NodeID:          node.ID,
			Status:          node.Status(),
			LastHeartbeatAt: node.LastHeartbeatAt,
			ClockSync:       node.ClockSync,
		},
	}}

	drifts, err := s.store.Drift().ListDrifts(ctx,
		persistence.DriftFilter{NodeID: &nodeID},
		persistence.Page{Limit: persistence.MaxPageLimit})
	if err != nil {
		return nil, nil, fmt.Errorf("read evidence configuration drift: %w", err)
	}
	if len(drifts.Items) == 0 {
		// A node without a drift record has no reported configuration baseline yet. That is a
		// declared gap, not a failed read: the fingerprint kind is core, so the absence has to be
		// stated with a reason instead of silently shrinking the core set.
		return items, []domain.EvidenceMissingEvidence{{
			Kind:       domain.EvidenceKindConfigFingerprint,
			Subject:    subject,
			Source:     "config_fingerprint",
			Reason:     domain.EvidenceGapNotCollected,
			RecordedAt: collectedAt,
			Detail:     "no configuration fingerprint has been reported for this node",
		}}, nil
	}
	for _, drift := range drifts.Items {
		driftCollectedAt := drift.LastDetectedAt
		if driftCollectedAt.After(cutoff) {
			// A fingerprint observed after the cutoff belongs to a later window.
			continue
		}
		itemID, err := s.newID()
		if err != nil {
			return nil, nil, fmt.Errorf("generate evidence item id: %w", err)
		}
		var resourceID *domain.ResourceID
		if drift.ResourceID != nil {
			resource := *drift.ResourceID
			resourceID = &resource
		}
		items = append(items, domain.EvidenceItem{
			ID:   itemID,
			Kind: domain.EvidenceKindConfigFingerprint,
			Subject: domain.EvidenceSubject{
				NodeID:     &nodeID,
				ResourceID: resourceID,
			},
			Source:      domain.EvidenceSourceAgentReported,
			SourceID:    drift.Kind + ":" + drift.ResourceKey,
			Collector:   "agent:" + node.ID,
			CollectedAt: driftCollectedAt,
			// The redacted diff is the fingerprint's content: the digest names the record without
			// duplicating the diff fields into the snapshot.
			ContentDigest: digestOrEmpty(drift.DiffDigest),
			Sensitivity:   sensitivityForDrift(drift.Severity),
			ConfigDrift: &domain.ConfigFingerprintReference{
				NodeID:             node.ID,
				ResourceKind:       drift.Kind,
				ResourceKey:        drift.ResourceKey,
				FingerprintVersion: drift.FingerprintVersion,
				DiffDigest:         drift.DiffDigest,
				FieldCount:         drift.FieldCount,
			},
		})
	}
	if len(items) == 1 {
		// Every fingerprint was newer than the cutoff.
		return items, []domain.EvidenceMissingEvidence{{
			Kind:       domain.EvidenceKindConfigFingerprint,
			Subject:    subject,
			Source:     "config_fingerprint",
			Reason:     domain.EvidenceGapExcludedByPolicy,
			RecordedAt: collectedAt,
			Detail:     "every configuration fingerprint was observed after the evidence cutoff",
		}}, nil
	}
	return items, nil, nil
}

// digestOrEmpty keeps only a lowercase hex digest, so a malformed #22 value cannot make an item
// unstorable while still leaving the record usable through its reference.
func digestOrEmpty(candidate string) string {
	if len(candidate) == 64 {
		return candidate
	}
	if len(candidate) > 7 && candidate[:7] == "sha256:" && len(candidate) == 71 {
		return candidate[7:]
	}
	return ""
}

// sensitivityForDrift maps a drift severity onto an evidence sensitivity.
//
// A critical drift is classified `sensitive` so an export applies a privacy profile to it by
// default; the mapping is a classification, not an access decision.
func sensitivityForDrift(severity domain.Severity) domain.Sensitivity {
	if severity == contract.SeverityCritical {
		return contract.SensitivitySensitive
	}
	return contract.SensitivityInternal
}
