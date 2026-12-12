package httpapi

import (
	"net/http"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// handleListCollectionPolicies returns one cursor page of current policies.
func (s *Server) handleListCollectionPolicies(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	query := r.URL.Query()
	limit, err := queryLimit(query.Get("limit"))
	if err != nil {
		problem(w, r, err)
		return
	}
	filter := app.FilterScope{}
	if raw := strings.TrimSpace(query.Get("scope")); raw != "" {
		scope, parseErr := contract.ParseCollectionPolicyScope(raw)
		if parseErr != nil {
			problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "scope is not a declared value"))
			return
		}
		value := domain.CollectionPolicyScope(scope)
		filter.Scope = &value
	}
	if raw := strings.TrimSpace(query.Get("scope_id")); raw != "" {
		filter.ScopeID = &raw
	}
	result, err := s.cfg.Policies.ListCollectionPolicies(r.Context(),
		actx.Actor(domain.TransportREST), filter, app.PageRequest{
			Cursor: query.Get("cursor"), Limit: limit, Order: query.Get("order"),
		})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	response := generated.CollectionPolicyList{
		Items:    make([]generated.CollectionPolicy, 0, len(result.Items)),
		PageInfo: apiPageInfo(result.Page),
	}
	for _, policy := range result.Items {
		response.Items = append(response.Items, apiCollectionPolicy(policy))
	}
	writeJSON(w, http.StatusOK, response)
}

// handleCreateCollectionPolicy creates a policy at revision 1.
func (s *Server) handleCreateCollectionPolicy(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	if err := requireIdempotencyHeader(r); err != nil {
		problem(w, r, err)
		return
	}
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.CollectionPolicyCreate
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	input, err := policyInput(request)
	if err != nil {
		problem(w, r, err)
		return
	}
	input.IdempotencyKey = r.Header.Get(idempotencyKeyHeader)
	result, err := s.cfg.Policies.CreateCollectionPolicy(r.Context(),
		actx.Actor(domain.TransportREST), input)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	if result.Replayed {
		w.Header().Set("Idempotency-Replayed", "true")
	}
	writeJSON(w, http.StatusCreated, apiCollectionPolicy(result.Value))
}

// handleGetCollectionPolicy returns one current policy.
func (s *Server) handleGetCollectionPolicy(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	policy, err := s.cfg.Policies.GetCollectionPolicy(r.Context(),
		actx.Actor(domain.TransportREST), r.PathValue("policyId"))
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, apiCollectionPolicy(policy))
}

// handleReviseCollectionPolicy appends one immutable revision.
func (s *Server) handleReviseCollectionPolicy(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.CollectionPolicyCreate
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	input, err := policyInput(request)
	if err != nil {
		problem(w, r, err)
		return
	}
	policy, err := s.cfg.Policies.ReviseCollectionPolicy(r.Context(),
		actx.Actor(domain.TransportREST), r.PathValue("policyId"), input)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, apiCollectionPolicy(policy))
}

// handleEffectivePolicy returns the server-resolved node > group > global policy.
func (s *Server) handleEffectivePolicy(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	effective, err := s.cfg.Policies.EffectivePolicyForNode(r.Context(),
		actx.Actor(domain.TransportREST), domain.NodeID(r.PathValue("nodeId")))
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, apiEffectivePolicy(effective))
}

// policyInput maps the generated create/revise payload onto the application input.
func policyInput(request generated.CollectionPolicyCreate) (app.CollectionPolicyInput, error) {
	input := app.CollectionPolicyInput{
		Name:             request.Name,
		Scope:            domain.CollectionPolicyScope(request.Scope),
		ScopeID:          request.ScopeID,
		Categories:       make([]domain.MetricCategory, 0, len(request.Categories)),
		AnomalyDetection: domainAnomalyPolicy(request.AnomalyDetection),
		Sampling: domain.SamplingPolicy{
			NormalSeconds:        domain.Seconds(request.Sampling.NormalSeconds),
			AnomalySeconds:       domain.Seconds(request.Sampling.AnomalySeconds),
			SevereAnomalySeconds: domain.Seconds(request.Sampling.SevereAnomalySeconds),
		},
		Upload: domain.UploadPolicy{
			NormalSeconds:               domain.Seconds(request.Upload.NormalSeconds),
			AnomalySeconds:              domain.Seconds(request.Upload.AnomalySeconds),
			SevereAnomalyInitialSeconds: domain.Seconds(request.Upload.SevereAnomalyInitialSeconds),
		},
	}
	if request.Upload.CriticalEventsImmediate != nil {
		input.Upload.CriticalEventsImmediate = *request.Upload.CriticalEventsImmediate
	}
	for _, category := range request.Categories {
		input.Categories = append(input.Categories, domain.MetricCategory(category))
	}
	return input, nil
}

// apiCollectionPolicy maps one domain policy to the frozen wire shape.
func apiCollectionPolicy(policy domain.CollectionPolicy) generated.CollectionPolicy {
	out := generated.CollectionPolicy{
		ID:         policy.ID,
		Name:       policy.Name,
		Scope:      generated.CollectionPolicyScope(policy.Scope),
		ScopeID:    policy.ScopeID,
		Revision:   policy.Revision,
		RevisionID: policy.RevisionID,
		Categories: make([]generated.MetricCategory, 0, len(policy.Categories)),
		Sampling: generated.SamplingPolicy{
			NormalSeconds:        int64(policy.Sampling.NormalSeconds),
			AnomalySeconds:       int64(policy.Sampling.AnomalySeconds),
			SevereAnomalySeconds: int64(policy.Sampling.SevereAnomalySeconds),
		},
		Upload: generated.UploadPolicy{
			NormalSeconds:               int64(policy.Upload.NormalSeconds),
			AnomalySeconds:              int64(policy.Upload.AnomalySeconds),
			SevereAnomalyInitialSeconds: int64(policy.Upload.SevereAnomalyInitialSeconds),
		},
		CreatedAt: policy.CreatedAt,
		UpdatedAt: policy.UpdatedAt,
	}
	criticalImmediate := policy.Upload.CriticalEventsImmediate
	out.Upload.CriticalEventsImmediate = &criticalImmediate
	for _, category := range policy.Categories {
		out.Categories = append(out.Categories, generated.MetricCategory(category))
	}
	if policy.Anomaly != (domain.AnomalyPolicy{}) {
		out.AnomalyDetection = apiAnomalyPolicy(policy.Anomaly)
	}
	return out
}

// apiEffectivePolicy maps the resolved policy, including its provenance.
func apiEffectivePolicy(policy domain.EffectiveCollectionPolicy) generated.EffectiveCollectionPolicy {
	out := generated.EffectiveCollectionPolicy{
		ResolvedFrom: generated.CollectionPolicyScope(policy.ResolvedFrom),
		Revision:     policy.Revision,
		RevisionID:   policy.RevisionID,
		Categories:   make([]generated.MetricCategory, 0, len(policy.Categories)),
		Sampling: generated.SamplingPolicy{
			NormalSeconds:        int64(policy.Sampling.NormalSeconds),
			AnomalySeconds:       int64(policy.Sampling.AnomalySeconds),
			SevereAnomalySeconds: int64(policy.Sampling.SevereAnomalySeconds),
		},
		Upload: generated.UploadPolicy{
			NormalSeconds:               int64(policy.Upload.NormalSeconds),
			AnomalySeconds:              int64(policy.Upload.AnomalySeconds),
			SevereAnomalyInitialSeconds: int64(policy.Upload.SevereAnomalyInitialSeconds),
		},
	}
	criticalImmediate := policy.Upload.CriticalEventsImmediate
	out.Upload.CriticalEventsImmediate = &criticalImmediate
	if policy.PolicyID != "" {
		id := policy.PolicyID
		out.PolicyID = &id
	}
	for _, category := range policy.Categories {
		out.Categories = append(out.Categories, generated.MetricCategory(category))
	}
	out.AnomalyDetection = apiAnomalyPolicy(policy.Anomaly)
	if policy.CurrentTier != "" {
		tier := generated.SamplingTier(policy.CurrentTier)
		out.CurrentTier = &tier
	}
	return out
}

// apiAnomalyPolicy maps the optional anomaly configuration.
func apiAnomalyPolicy(policy domain.AnomalyPolicy) *generated.AnomalyPolicy {
	enabled := policy.Enabled
	window := int64(policy.WindowSamples)
	learningPaused := policy.LearningPausedDuringAnomaly
	warning := policy.MADMultiplierWarning
	critical := policy.MADMultiplierCritical
	confirmation := int64(policy.ConsecutiveConfirmationSamples)
	recovery := policy.RecoveryThresholdRatio
	return &generated.AnomalyPolicy{
		Enabled:                        &enabled,
		WindowSamples:                  &window,
		LearningPausedDuringAnomaly:    &learningPaused,
		MadMultiplierWarning:           &warning,
		MadMultiplierCritical:          &critical,
		ConsecutiveConfirmationSamples: &confirmation,
		RecoveryThresholdRatio:         &recovery,
	}
}

// domainAnomalyPolicy maps the optional wire shape, filling absent fields with the
// documented defaults instead of zeroes that the policy validator would reject.
func domainAnomalyPolicy(input *generated.AnomalyPolicy) *domain.AnomalyPolicy {
	if input == nil {
		return nil
	}
	out := domain.DefaultAnomalyPolicy()
	if input.Enabled != nil {
		out.Enabled = *input.Enabled
	}
	if input.WindowSamples != nil {
		out.WindowSamples = int(*input.WindowSamples)
	}
	if input.LearningPausedDuringAnomaly != nil {
		out.LearningPausedDuringAnomaly = *input.LearningPausedDuringAnomaly
	}
	if input.MadMultiplierWarning != nil {
		out.MADMultiplierWarning = *input.MadMultiplierWarning
	}
	if input.MadMultiplierCritical != nil {
		out.MADMultiplierCritical = *input.MadMultiplierCritical
	}
	if input.ConsecutiveConfirmationSamples != nil {
		out.ConsecutiveConfirmationSamples = int(*input.ConsecutiveConfirmationSamples)
	}
	if input.RecoveryThresholdRatio != nil {
		out.RecoveryThresholdRatio = *input.RecoveryThresholdRatio
	}
	return &out
}

// apiAgentConfig maps one effective Agent configuration revision.
func apiAgentConfig(config app.AgentConfig) generated.AgentConfigSnapshot {
	out := generated.AgentConfigSnapshot{
		Revision:                 config.Revision,
		ETAG:                     config.ETag,
		GeneratedAt:              config.GeneratedAt,
		HeartbeatIntervalSeconds: int64(config.HeartbeatInterval),
		CollectionPolicy:         apiEffectivePolicy(config.Policy),
		EnabledCapabilities:      make([]generated.AgentCapabilityKind, 0, len(config.EnabledCapabilities)),
		Limits: &generated.AgentRuntimeLimits{
			OfflineBufferRetentionHours: int64(config.Limits.OfflineBufferRetentionHours),
			OfflineBufferMaxBytes:       config.Limits.OfflineBufferMaxBytes,
			MaxLogLinesPerRequest:       int64(config.Limits.MaxLogLinesPerRequest),
		},
	}
	if config.TaskPollInterval != nil {
		seconds := int64(*config.TaskPollInterval)
		out.TaskPollIntervalSeconds = &seconds
	}
	for _, capability := range config.EnabledCapabilities {
		out.EnabledCapabilities = append(out.EnabledCapabilities, generated.AgentCapabilityKind(capability))
	}
	return out
}

// handleListEvents returns one authorization-filtered page of events.
func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	query := r.URL.Query()
	limit, err := queryLimit(query.Get("limit"))
	if err != nil {
		problem(w, r, err)
		return
	}
	filter := app.EventFilter{}
	if raw := strings.TrimSpace(query.Get("node_id")); raw != "" {
		nodeID := domain.NodeID(raw)
		filter.NodeID = &nodeID
	}
	for _, raw := range query["severity"] {
		severity, parseErr := contract.ParseSeverity(raw)
		if parseErr != nil {
			problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "severity is not a declared value"))
			return
		}
		filter.Severities = append(filter.Severities, domain.Severity(severity))
	}
	if raw := strings.TrimSpace(query.Get("from")); raw != "" {
		instant, parseErr := time.Parse(time.RFC3339, raw)
		if parseErr != nil {
			problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "from is not RFC 3339"))
			return
		}
		filter.From = &instant
	}
	if raw := strings.TrimSpace(query.Get("to")); raw != "" {
		instant, parseErr := time.Parse(time.RFC3339, raw)
		if parseErr != nil {
			problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "to is not RFC 3339"))
			return
		}
		filter.To = &instant
	}
	result, err := s.cfg.Telemetry.ListEvents(r.Context(), actx.Actor(domain.TransportREST),
		filter, app.PageRequest{Cursor: query.Get("cursor"), Limit: limit, Order: query.Get("order")})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	response := generated.EventList{
		Items:    make([]generated.Event, 0, len(result.Items)),
		PageInfo: apiPageInfo(result.Page),
	}
	for _, event := range result.Items {
		response.Items = append(response.Items, apiEvent(event))
	}
	writeJSON(w, http.StatusOK, response)
}

// apiEvent maps one durable event to the frozen wire shape.
func apiEvent(event domain.Event) generated.Event {
	out := generated.Event{
		ID:         generated.EventID(event.ID),
		Type:       generated.EventType(event.Type),
		Severity:   generated.Severity(event.Severity),
		OccurredAt: event.OccurredAt,
		Source:     event.Source,
		Payload:    event.Payload,
	}
	if out.Payload == nil {
		out.Payload = map[string]any{}
	}
	if event.NodeID != nil {
		nodeID := generated.NodeID(*event.NodeID)
		out.NodeID = &nodeID
	}
	if event.ResourceID != nil {
		resourceID := generated.ResourceID(*event.ResourceID)
		out.ResourceID = &resourceID
	}
	if event.TaskID != nil {
		taskID := generated.TaskID(*event.TaskID)
		out.TaskID = &taskID
	}
	if event.CorrelationID != "" {
		correlation := event.CorrelationID
		out.CorrelationID = &correlation
	}
	return out
}
