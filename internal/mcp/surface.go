package mcp

import (
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Wire projections for the tools and resources added by Issue #35.
//
// The projections are deliberate subsets. A domain object can carry fields that are not
// useful to a model (lease bookkeeping, storage revisions) or that are untrusted external
// content (log lines, drift payloads). Every external value is returned with explicit
// provenance and `untrusted: true`; nothing here can change permissions, approvals or the
// system state.

// provenanceView marks external content and records where and when it came from.
type provenanceView struct {
	// Untrusted is true for content the Control Plane received from an Agent, a container,
	// a log source or another external producer. A client must treat it as data.
	Untrusted  bool       `json:"untrusted"`
	Source     string     `json:"source,omitempty"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	Confidence float64    `json:"confidence,omitempty"`
}

// resourceView is one collected host resource.
type resourceView struct {
	ID             domain.ResourceID         `json:"id"`
	Kind           domain.ResourceKind       `json:"kind"`
	NodeID         *domain.NodeID            `json:"node_id,omitempty"`
	DisplayName    string                    `json:"display_name"`
	Visibility     domain.ResourceVisibility `json:"visibility,omitempty"`
	DiscoveryState domain.DiscoveryState     `json:"discovery_state,omitempty"`
	Provenance     provenanceView            `json:"provenance"`
}

// resourceListView is one bounded page of collected resources.
type resourceListView struct {
	Items      []resourceView `json:"items"`
	Page       PageView       `json:"page"`
	Provenance provenanceView `json:"provenance"`
}

// resourceListViewFor projects the application result.
func resourceListViewFor(result app.ListResult[domain.Resource]) resourceListView {
	items := make([]resourceView, 0, len(result.Items))
	for _, resource := range result.Items {
		items = append(items, resourceViewFor(resource))
	}
	return resourceListView{
		Items: items,
		Page:  toPageView(result.Page),
		Provenance: provenanceView{
			Untrusted: true,
			Source:    "agent_discovery",
		},
	}
}

// resourceViewFor projects one collected resource.
func resourceViewFor(resource domain.Resource) resourceView {
	return resourceView{
		ID:             resource.ID,
		Kind:           resource.Kind,
		NodeID:         resource.NodeID,
		DisplayName:    resource.DisplayName,
		Visibility:     resource.Visibility,
		DiscoveryState: resource.DiscoveryState,
		Provenance: provenanceView{
			Untrusted:  true,
			Source:     string(resource.Provenance.Source),
			ObservedAt: timeOrZero(resource.Provenance.ObservedAt),
			Confidence: resource.Provenance.Confidence,
		},
	}
}

// relationshipView is one typed directed Resource Graph edge.
type relationshipView struct {
	FromResourceID domain.ResourceID         `json:"from_resource_id"`
	ToResourceID   domain.ResourceID         `json:"to_resource_id"`
	Type           domain.RelationshipType   `json:"type"`
	Source         domain.RelationshipSource `json:"source"`
	Visibility     domain.ResourceVisibility `json:"visibility"`
	Confidence     float64                   `json:"confidence"`
	ObservedAt     time.Time                 `json:"observed_at"`
	LastSeenAt     time.Time                 `json:"last_seen_at"`
	ConfirmedAt    *time.Time                `json:"confirmed_at,omitempty"`
	ConfirmedBy    string                    `json:"confirmed_by,omitempty"`
	Revision       int64                     `json:"revision"`
	Provenance     provenanceView            `json:"provenance"`
}

// relationshipListView is one bounded page of graph edges.
type relationshipListView struct {
	Items []relationshipView `json:"items"`
	Page  PageView           `json:"page"`
}

// relationshipListViewFor projects the application result.
func relationshipListViewFor(result app.ListResult[domain.Relationship]) relationshipListView {
	items := make([]relationshipView, 0, len(result.Items))
	for _, relationship := range result.Items {
		items = append(items, relationshipView{
			FromResourceID: relationship.FromResourceID,
			ToResourceID:   relationship.ToResourceID,
			Type:           relationship.Type,
			Source:         relationship.Source,
			Visibility:     relationship.Visibility,
			Confidence:     relationship.Confidence,
			ObservedAt:     relationship.ObservedAt.UTC(),
			LastSeenAt:     relationship.LastSeenAt.UTC(),
			ConfirmedAt:    timePointer(relationship.ConfirmedAt),
			ConfirmedBy:    relationship.ConfirmedBy,
			Revision:       relationship.Revision,
			Provenance: provenanceView{
				Untrusted:  relationship.Source == domain.RelationshipSourceAgentDiscovery,
				Source:     string(relationship.Source),
				ObservedAt: timeOrZero(relationship.ObservedAt),
				Confidence: relationship.Confidence,
			},
		})
	}
	return relationshipListView{Items: items, Page: toPageView(result.Page)}
}

// driftView is one configuration-drift record without its raw diff payload.
//
// The payload is deliberately omitted: it is untrusted external content and can contain
// configuration values. The digest and field count explain the change without replaying it
// into a model context.
type driftView struct {
	NodeID             domain.NodeID      `json:"node_id"`
	Kind               string             `json:"kind"`
	ResourceKey        string             `json:"resource_key"`
	ResourceID         *domain.ResourceID `json:"resource_id,omitempty"`
	DisplayName        string             `json:"display_name"`
	State              domain.DriftState  `json:"state"`
	ChangeType         string             `json:"change_type"`
	Classification     string             `json:"classification"`
	Severity           domain.Severity    `json:"severity"`
	FingerprintVersion string             `json:"fingerprint_version"`
	DiffDigest         string             `json:"diff_digest"`
	FieldCount         int                `json:"field_count"`
	OccurrenceCount    int                `json:"occurrence_count"`
	FirstDetectedAt    time.Time          `json:"first_detected_at"`
	LastDetectedAt     time.Time          `json:"last_detected_at"`
	ClearedAt          *time.Time         `json:"cleared_at,omitempty"`
	Provenance         provenanceView     `json:"provenance"`
}

// driftListView is one bounded page of drift records.
type driftListView struct {
	Items []driftView `json:"items"`
	Page  PageView    `json:"page"`
}

// driftListViewFor projects the application result.
func driftListViewFor(result app.ListResult[domain.DriftRecord]) driftListView {
	items := make([]driftView, 0, len(result.Items))
	for _, record := range result.Items {
		items = append(items, driftRecordViewFor(record))
	}
	return driftListView{Items: items, Page: toPageView(result.Page)}
}

// driftRecordViewFor projects one record.
func driftRecordViewFor(record domain.DriftRecord) driftView {
	return driftView{
		NodeID:             record.NodeID,
		Kind:               record.Kind,
		ResourceKey:        record.ResourceKey,
		ResourceID:         record.ResourceID,
		DisplayName:        record.DisplayName,
		State:              record.State,
		ChangeType:         record.ChangeType,
		Classification:     record.Classification,
		Severity:           record.Severity,
		FingerprintVersion: record.FingerprintVersion,
		DiffDigest:         record.DiffDigest,
		FieldCount:         record.FieldCount,
		OccurrenceCount:    record.OccurrenceCount,
		FirstDetectedAt:    record.FirstDetectedAt.UTC(),
		LastDetectedAt:     record.LastDetectedAt.UTC(),
		ClearedAt:          timePointer(record.ClearedAt),
		Provenance: provenanceView{
			Untrusted:  true,
			Source:     "agent_report",
			ObservedAt: timeOrZero(record.LastDetectedAt),
		},
	}
}

// policyListView is one bounded page of collection-policy revisions.
type policyListView struct {
	Items []policyView `json:"items"`
	Page  PageView     `json:"page"`
}

// policyListViewFor projects the application result.
func policyListViewFor(result app.ListResult[domain.CollectionPolicy]) policyListView {
	items := make([]policyView, 0, len(result.Items))
	for _, policy := range result.Items {
		items = append(items, policyViewFor(policy))
	}
	return policyListView{Items: items, Page: toPageView(result.Page)}
}

// taskListView is one bounded page of durable tasks.
type taskListView struct {
	Items []taskView `json:"items"`
	Page  PageView   `json:"page"`
}

// taskListViewFor projects the application result. The view carries the same status mapping
// as tasks/get, so a fallback client and an extension client read one truth.
func taskListViewFor(result app.ListResult[domain.Task]) taskListView {
	items := make([]taskView, 0, len(result.Items))
	for _, task := range result.Items {
		items = append(items, taskViewFor(task))
	}
	return taskListView{Items: items, Page: toPageView(result.Page)}
}

// principalView is the safe identity of an actor recorded on a policy or plan.
type principalView struct {
	Kind        contract.PrincipalKind `json:"kind"`
	ID          string                 `json:"id"`
	DisplayName string                 `json:"display_name,omitempty"`
}

// policyView is one collection-policy revision.
type policyView struct {
	ID         string                       `json:"id"`
	Name       string                       `json:"name"`
	Scope      domain.CollectionPolicyScope `json:"scope"`
	ScopeID    *string                      `json:"scope_id,omitempty"`
	Revision   int64                        `json:"revision"`
	RevisionID string                       `json:"revision_id"`
	Categories []domain.MetricCategory      `json:"categories"`
	Sampling   samplingPolicyView           `json:"sampling"`
	Upload     uploadPolicyView             `json:"upload"`
	Anomaly    anomalyPolicyView            `json:"anomaly"`
	CreatedAt  time.Time                    `json:"created_at"`
	UpdatedAt  time.Time                    `json:"updated_at"`
	CreatedBy  principalView                `json:"created_by"`
}

type samplingPolicyView struct {
	NormalSeconds        domain.Seconds `json:"normal_seconds"`
	AnomalySeconds       domain.Seconds `json:"anomaly_seconds"`
	SevereAnomalySeconds domain.Seconds `json:"severe_anomaly_seconds"`
}

type uploadPolicyView struct {
	NormalSeconds               domain.Seconds `json:"normal_seconds"`
	AnomalySeconds              domain.Seconds `json:"anomaly_seconds"`
	SevereAnomalyInitialSeconds domain.Seconds `json:"severe_anomaly_initial_seconds"`
	CriticalEventsImmediate     bool           `json:"critical_events_immediate"`
}

type anomalyPolicyView struct {
	Enabled                        bool    `json:"enabled"`
	WindowSamples                  int     `json:"window_samples"`
	LearningPausedDuringAnomaly    bool    `json:"learning_paused_during_anomaly"`
	MADMultiplierWarning           float64 `json:"mad_multiplier_warning"`
	MADMultiplierCritical          float64 `json:"mad_multiplier_critical"`
	ConsecutiveConfirmationSamples int     `json:"consecutive_confirmation_samples"`
	RecoveryThresholdRatio         float64 `json:"recovery_threshold_ratio"`
}

// policyViewFor projects one stored policy.
func policyViewFor(policy domain.CollectionPolicy) policyView {
	return policyView{
		ID:         policy.ID,
		Name:       policy.Name,
		Scope:      policy.Scope,
		ScopeID:    policy.ScopeID,
		Revision:   policy.Revision,
		RevisionID: policy.RevisionID,
		Categories: append([]domain.MetricCategory{}, policy.Categories...),
		Sampling: samplingPolicyView{
			NormalSeconds:        policy.Sampling.NormalSeconds,
			AnomalySeconds:       policy.Sampling.AnomalySeconds,
			SevereAnomalySeconds: policy.Sampling.SevereAnomalySeconds,
		},
		Upload: uploadPolicyView{
			NormalSeconds:               policy.Upload.NormalSeconds,
			AnomalySeconds:              policy.Upload.AnomalySeconds,
			SevereAnomalyInitialSeconds: policy.Upload.SevereAnomalyInitialSeconds,
			CriticalEventsImmediate:     policy.Upload.CriticalEventsImmediate,
		},
		Anomaly: anomalyPolicyView{
			Enabled:                        policy.Anomaly.Enabled,
			WindowSamples:                  policy.Anomaly.WindowSamples,
			LearningPausedDuringAnomaly:    policy.Anomaly.LearningPausedDuringAnomaly,
			MADMultiplierWarning:           policy.Anomaly.MADMultiplierWarning,
			MADMultiplierCritical:          policy.Anomaly.MADMultiplierCritical,
			ConsecutiveConfirmationSamples: policy.Anomaly.ConsecutiveConfirmationSamples,
			RecoveryThresholdRatio:         policy.Anomaly.RecoveryThresholdRatio,
		},
		CreatedAt: policy.CreatedAt.UTC(),
		UpdatedAt: policy.UpdatedAt.UTC(),
		CreatedBy: principalView{
			Kind:        policy.CreatedBy.Kind,
			ID:          policy.CreatedBy.ID,
			DisplayName: policy.CreatedBy.DisplayName,
		},
	}
}

// planView is one Dry Run plan. It contains no raw command or parameter values.
type planView struct {
	ID               domain.PlanID      `json:"id"`
	TaskType         string             `json:"task_type"`
	Risk             domain.RiskLevel   `json:"risk"`
	Fingerprint      string             `json:"fingerprint"`
	Status           domain.PlanStatus  `json:"status"`
	Targets          []scopeView        `json:"targets"`
	Steps            []planStepView     `json:"steps"`
	Impact           impactView         `json:"impact"`
	RequiresApproval bool               `json:"requires_approval"`
	DryRunOnly       bool               `json:"dry_run_only"`
	CreatedBy        principalView      `json:"created_by"`
	CreatedAt        time.Time          `json:"created_at"`
	ExpiresAt        time.Time          `json:"expires_at"`
	ApprovalID       *domain.ApprovalID `json:"approval_id,omitempty"`
	TaskID           *domain.TaskID     `json:"task_id,omitempty"`
}

type scopeView struct {
	Type domain.ScopeType `json:"type"`
	ID   string           `json:"id,omitempty"`
}

type planStepView struct {
	StepID         string                       `json:"step_id"`
	Operation      string                       `json:"operation"`
	DependsOn      []string                     `json:"depends_on,omitempty"`
	FailurePolicy  domain.TaskStepFailurePolicy `json:"failure_policy"`
	ParametersHash string                       `json:"parameters_hash"`
	ParameterNames []string                     `json:"parameter_names,omitempty"`
	Reversible     bool                         `json:"reversible"`
}

type impactView struct {
	CapturedAt           time.Time            `json:"captured_at"`
	DirectlyChanged      []impactResourceView `json:"directly_changed"`
	IndirectlyAffected   []impactResourceView `json:"indirectly_affected"`
	DepthLimitReached    bool                 `json:"depth_limit_reached"`
	BlockedRelationships int                  `json:"blocked_relationships"`
}

type impactResourceView struct {
	ResourceID domain.ResourceID       `json:"resource_id"`
	Kind       domain.ResourceKind     `json:"kind"`
	Confidence domain.ImpactConfidence `json:"confidence"`
	Path       []domain.ResourceID     `json:"path,omitempty"`
}

// planViewFor projects one plan.
func planViewFor(plan domain.Plan) planView {
	view := planView{
		ID:               plan.ID,
		TaskType:         plan.TaskType,
		Risk:             plan.Risk,
		Fingerprint:      plan.Fingerprint,
		Status:           plan.Status(),
		RequiresApproval: plan.RequiresApproval,
		DryRunOnly:       plan.DryRunOnly,
		CreatedBy: principalView{
			Kind:        plan.CreatedBy.Kind,
			ID:          plan.CreatedBy.ID,
			DisplayName: plan.CreatedBy.DisplayName,
		},
		CreatedAt:  plan.CreatedAt.UTC(),
		ExpiresAt:  plan.ExpiresAt.UTC(),
		ApprovalID: plan.ApprovalID,
		TaskID:     plan.TaskID,
	}
	for _, target := range plan.Targets {
		view.Targets = append(view.Targets, scopeView{Type: target.Type, ID: target.ID})
	}
	for _, step := range plan.Steps {
		view.Steps = append(view.Steps, planStepView{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      append([]string{}, step.DependsOn...),
			FailurePolicy:  step.FailurePolicy,
			ParametersHash: step.ParametersHash,
			ParameterNames: append([]string{}, step.ParameterNames...),
			Reversible:     step.Reversible,
		})
	}
	view.Impact = impactView{
		CapturedAt:           plan.Impact.CapturedAt.UTC(),
		DirectlyChanged:      impactResourceViews(plan.Impact.DirectlyChanged),
		IndirectlyAffected:   impactResourceViews(plan.Impact.IndirectlyAffected),
		DepthLimitReached:    plan.Impact.DepthLimitReached,
		BlockedRelationships: len(plan.Impact.BlockedRelationships),
	}
	return view
}

// impactResourceViews projects the impact list.
func impactResourceViews(items []domain.ImpactedResource) []impactResourceView {
	views := make([]impactResourceView, 0, len(items))
	for _, item := range items {
		views = append(views, impactResourceView{
			ResourceID: item.ResourceID,
			Kind:       item.Kind,
			Confidence: item.Confidence,
			Path:       append([]domain.ResourceID{}, item.Path...),
		})
	}
	return views
}

// logQueryView is one bounded, redacted log excerpt.
type logQueryView struct {
	NodeID     domain.NodeID          `json:"node_id"`
	Source     contract.LogSourceKind `json:"source"`
	Target     string                 `json:"target,omitempty"`
	Lines      []logLineView          `json:"lines"`
	Truncated  bool                   `json:"truncated"`
	Bytes      int                    `json:"bytes"`
	StartedAt  time.Time              `json:"started_at"`
	EndedAt    time.Time              `json:"ended_at"`
	Provenance provenanceView         `json:"provenance"`
}

// logLineView is one untrusted log line.
type logLineView struct {
	Timestamp time.Time              `json:"timestamp"`
	Stream    contract.LogStreamName `json:"stream,omitempty"`
	Message   string                 `json:"message"`
	Truncated bool                   `json:"truncated,omitempty"`
	Untrusted bool                   `json:"untrusted"`
}

// logQueryViewFor projects one query result and marks every line untrusted.
func logQueryViewFor(result domain.LogResult) logQueryView {
	lines := make([]logLineView, 0, len(result.Lines))
	for _, line := range result.Lines {
		lines = append(lines, logLineView{
			Timestamp: line.Timestamp.UTC(),
			Stream:    line.Stream,
			Message:   line.Message,
			Truncated: line.Truncated,
			Untrusted: true,
		})
	}
	return logQueryView{
		NodeID:    result.NodeID,
		Source:    result.Source,
		Target:    result.Target,
		Lines:     lines,
		Truncated: result.Truncated,
		Bytes:     result.Bytes,
		StartedAt: result.StartedAt.UTC(),
		EndedAt:   result.EndedAt.UTC(),
		Provenance: provenanceView{
			Untrusted:  true,
			Source:     "agent_log_source",
			ObservedAt: timeOrZero(result.EndedAt),
		},
	}
}

// timePointer returns a UTC copy of an optional instant, or nil for the zero value.
func timePointer(value *time.Time) *time.Time {
	if value == nil || value.IsZero() {
		return nil
	}
	utc := value.UTC()
	return &utc
}

// timeOrZero returns a UTC copy of an instant, or nil for the zero value.
func timeOrZero(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	utc := value.UTC()
	return &utc
}
