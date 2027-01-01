package httpapi

import (
	"net/http"
	"strings"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// agentBody buffers and authenticates one Agent request.
//
// The exact bytes that were signed are the bytes the handler decodes. Reading the body once
// here is what makes the signature meaningful rather than a header a caller can attach to a
// different payload.
func (s *Server) agentBody(w http.ResponseWriter, r *http.Request, requireBody bool) (app.Actor, []byte, bool) {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		problem(w, r, app.NewAuthError(app.AuthCodeUnauthenticated, "mixed credentials are not accepted on Agent endpoints"))
		return app.Actor{}, nil, false
	}
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		problem(w, r, app.NewAuthError(app.AuthCodeUnauthenticated, "mixed credentials are not accepted on Agent endpoints"))
		return app.Actor{}, nil, false
	}
	var raw []byte
	if requireBody {
		body, err := readBody(w, r, s.cfg.MaxBodyBytes)
		if err != nil {
			problem(w, r, err)
			return app.Actor{}, nil, false
		}
		raw = body
	}
	actor, err := s.cfg.AgentAuth.AuthenticateAgentRequest(r.Context(), r, raw)
	if err != nil {
		problem(w, r, app.NewAuthError(app.AuthCodeUnauthenticated, "the Agent request signature is not valid"))
		return app.Actor{}, nil, false
	}
	if capture, ok := r.Context().Value(requestAuditKey{}).(*requestAudit); ok {
		capture.actor = &actor
	}
	return actor, raw, true
}

func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	actor, raw, ok := s.agentBody(w, r, true)
	if !ok {
		return
	}
	var request generated.HeartbeatRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	heartbeat := domain.Heartbeat{
		AgentID:        domain.AgentIdentityID(request.AgentID),
		SentAt:         request.SentAt,
		AgentVersion:   request.AgentVersion,
		ConfigRevision: request.ConfigRevision,
	}
	if request.ClockSync != nil {
		offset := float64(0)
		if request.ClockSync.OffsetSeconds != nil {
			offset = *request.ClockSync.OffsetSeconds
		}
		heartbeat.ClockSync = &domain.ClockSyncState{
			Synchronized:  request.ClockSync.Synchronized,
			OffsetSeconds: offset,
			Confidence:    request.ClockSync.Confidence,
		}
	}
	for _, id := range request.AppliedTaskIds {
		heartbeat.AppliedTaskIDs = append(heartbeat.AppliedTaskIDs, domain.TaskID(id))
	}
	ack, err := s.cfg.Heartbeat.SubmitHeartbeat(r.Context(), actor, heartbeat)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	changed := ack.ConfigChanged
	writeJSON(w, http.StatusOK, generated.HeartbeatResponse{
		ServerTime:                ack.ServerTime,
		ConfigRevision:            ack.ConfigRevision,
		ConfigChanged:             &changed,
		NextHeartbeatAfterSeconds: int64(ack.NextHeartbeatAfterSeconds),
	})
}

func (s *Server) handleAgentMetricBatch(w http.ResponseWriter, r *http.Request) {
	actor, raw, ok := s.agentBody(w, r, true)
	if !ok {
		return
	}
	var request generated.MetricBatch
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	batch := domainMetricBatch(request)
	ack, err := s.cfg.Telemetry.SubmitMetricBatch(r.Context(), actor, batch)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	rejected := int64(ack.RejectedSamples)
	writeJSON(w, http.StatusOK, generated.MetricBatchAck{
		BatchID:         generated.BatchID(ack.BatchID),
		Accepted:        ack.Accepted,
		AcceptedSamples: int64(ack.AcceptedSamples),
		RejectedSamples: &rejected,
		ServerTime:      ack.ServerTime,
	})
}

func (s *Server) handleAgentEvents(w http.ResponseWriter, r *http.Request) {
	actor, raw, ok := s.agentBody(w, r, true)
	if !ok {
		return
	}
	var request generated.EventReport
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	report := domainEventReport(request)
	ack, err := s.cfg.Telemetry.SubmitEvents(r.Context(), actor, report)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	accepted := make([]generated.EventID, 0, len(ack.AcceptedEventIDs))
	for _, id := range ack.AcceptedEventIDs {
		accepted = append(accepted, generated.EventID(id))
	}
	writeJSON(w, http.StatusOK, generated.EventReportAck{
		BatchID:          generated.BatchID(ack.BatchID),
		AcceptedEventIds: accepted,
		Duplicates:       int64(ack.Duplicates),
		ServerTime:       ack.ServerTime,
	})
}

func (s *Server) handleAgentInventory(w http.ResponseWriter, r *http.Request) {
	actor, raw, ok := s.agentBody(w, r, true)
	if !ok {
		return
	}
	var request generated.InventoryReport
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	report := domainInventoryReport(request)
	ack, err := s.cfg.Telemetry.SubmitInventory(r.Context(), actor, report)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	duplicate := ack.Duplicate
	projects := make([]generated.ProjectDecision, 0, len(ack.DiscoveryProjects))
	for _, decision := range ack.DiscoveryProjects {
		projects = append(projects, generated.ProjectDecision{
			Project: decision.Project,
			State:   generated.DiscoveryState(decision.State),
		})
	}
	writeJSON(w, http.StatusOK, generated.InventoryAck{
		BatchID:           generated.BatchID(ack.BatchID),
		Accepted:          ack.Accepted,
		Duplicate:         &duplicate,
		ServerTime:        ack.ServerTime,
		DiscoveryProjects: projects,
	})
}

func (s *Server) handleAgentConfig(w http.ResponseWriter, r *http.Request) {
	actor, _, ok := s.agentBody(w, r, false)
	if !ok {
		return
	}
	config, notModified, err := s.cfg.AgentConfig.GetAgentConfig(r.Context(), actor, r.Header.Get("If-None-Match"))
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	w.Header().Set("ETag", config.ETag)
	if s.cfg.Telemetry != nil {
		token, tokenErr := s.cfg.Telemetry.BaselineResetToken(r.Context(), actor)
		if tokenErr != nil {
			problem(w, r, serviceError(tokenErr))
			return
		}
		if token != "" {
			// The header is present on both 200 and 304: a conditional response is still a
			// delivery opportunity, and the Agent compares the token it last applied.
			w.Header().Set("X-FleetOps-Baseline-Reset", token)
		}
	}
	if notModified {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeJSON(w, http.StatusOK, apiAgentConfig(config))
}

// handleResetBaselines records an administrator request to clear one node's learned anomaly
// baselines. It uses the existing nodes.write permission and node scope; the Agent applies the
// reset when the token reaches it on the configuration response.
func (s *Server) handleResetBaselines(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	nodeID := r.PathValue("nodeId")
	if _, err := s.cfg.Telemetry.RequestBaselineReset(r.Context(),
		actx.Actor(domain.TransportREST), nodeID); err != nil {
		problem(w, r, serviceError(err))
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// --- wire to domain conversions ------------------------------------------------

func domainMetricBatch(batch generated.MetricBatch) domain.MetricBatch {
	out := domain.MetricBatch{
		BatchID:        domain.BatchID(batch.BatchID),
		NodeID:         domain.NodeID(batch.NodeID),
		AgentID:        domain.AgentIdentityID(batch.AgentID),
		Tier:           domain.UploadTier(batch.Tier),
		ConfigRevision: 0,
		Samples:        make([]domain.MetricSample, 0, len(batch.Samples)),
		Aggregates:     make([]domain.MetricAggregate, 0, len(batch.Aggregates)),
	}
	if batch.ConfigRevision != nil {
		out.ConfigRevision = *batch.ConfigRevision
	}
	for _, sample := range batch.Samples {
		mapped := domain.MetricSample{
			SampleID:  sample.SampleID,
			SeriesKey: sample.SeriesKey,
			Kind:      domain.MetricKind(sample.Kind),
			Unit:      domain.MetricUnit(sample.Unit),
			Value:     sample.Value,
			SampledAt: sample.SampledAt,
			Labels:    map[string]string{},
		}
		if sample.Category != nil {
			mapped.Category = domain.MetricCategory(*sample.Category)
		}
		if sample.StateValue != nil {
			mapped.StateValue = *sample.StateValue
		}
		for key, value := range sample.Labels {
			mapped.Labels[key] = value
		}
		out.Samples = append(out.Samples, mapped)
	}
	for _, aggregate := range batch.Aggregates {
		mapped := domain.MetricAggregate{
			SeriesKey:     aggregate.SeriesKey,
			Kind:          domain.MetricKind(aggregate.Kind),
			Unit:          domain.MetricUnit(aggregate.Unit),
			Labels:        map[string]string{},
			WindowStart:   aggregate.WindowStart,
			WindowEnd:     aggregate.WindowEnd,
			SampleCount:   int(aggregate.SampleCount),
			Min:           aggregate.Min,
			Max:           aggregate.Max,
			Avg:           aggregate.Avg,
			Last:          aggregate.Last,
			Delta:         aggregate.Delta,
			RatePerSecond: aggregate.RatePerSecond,
		}
		for key, value := range aggregate.Labels {
			mapped.Labels[key] = value
		}
		if aggregate.StateValue != nil {
			mapped.StateValue = *aggregate.StateValue
		}
		if aggregate.Transitions != nil {
			mapped.Transitions = *aggregate.Transitions
		}
		out.Aggregates = append(out.Aggregates, mapped)
	}
	return out
}

func domainEventReport(report generated.EventReport) domain.EventReport {
	out := domain.EventReport{
		BatchID: domain.BatchID(report.BatchID),
		NodeID:  domain.NodeID(report.NodeID),
		AgentID: domain.AgentIdentityID(report.AgentID),
		Events:  make([]domain.Event, 0, len(report.Events)),
	}
	for _, event := range report.Events {
		mapped := domain.Event{
			ID:         domain.EventID(event.ID),
			Type:       domain.EventType(event.Type),
			Severity:   domain.Severity(event.Severity),
			OccurredAt: event.OccurredAt,
			Source:     event.Source,
			Payload:    event.Payload,
		}
		if event.NodeID != nil {
			nodeID := domain.NodeID(*event.NodeID)
			mapped.NodeID = &nodeID
		}
		if event.ResourceID != nil {
			resourceID := domain.ResourceID(*event.ResourceID)
			mapped.ResourceID = &resourceID
		}
		if event.TaskID != nil {
			taskID := domain.TaskID(*event.TaskID)
			mapped.TaskID = &taskID
		}
		if event.CorrelationID != nil {
			mapped.CorrelationID = *event.CorrelationID
		}
		if mapped.Payload == nil {
			mapped.Payload = map[string]any{}
		}
		out.Events = append(out.Events, mapped)
	}
	return out
}

func domainInventoryReport(report generated.InventoryReport) domain.InventoryReport {
	out := domain.InventoryReport{
		BatchID:       domain.BatchID(report.BatchID),
		NodeID:        domain.NodeID(report.NodeID),
		AgentID:       domain.AgentIdentityID(report.AgentIdentityID),
		CollectedAt:   report.CollectedAt,
		Resources:     make([]domain.Resource, 0, len(report.Resources)),
		Relationships: make([]domain.RelationshipObservation, 0, len(report.Relationships)),
	}
	if report.Platform != nil {
		out.Platform = domain.PlatformInfo{
			OS:             stringValue(report.Platform.OS),
			OSVersion:      stringValue(report.Platform.OSVersion),
			Kernel:         stringValue(report.Platform.Kernel),
			Architecture:   stringValue(report.Platform.Architecture),
			MachineIDHash:  stringValue(report.Platform.MachineIDHash),
			Virtualization: stringValue(report.Platform.Virtualization),
		}
	}
	if report.ClockSync != nil {
		offset := float64(0)
		if report.ClockSync.OffsetSeconds != nil {
			offset = *report.ClockSync.OffsetSeconds
		}
		out.ClockSync = domain.ClockSyncState{
			Synchronized:  report.ClockSync.Synchronized,
			OffsetSeconds: offset,
			Confidence:    report.ClockSync.Confidence,
		}
	}
	if report.Incomplete != nil {
		out.Incomplete = *report.Incomplete
	}
	for _, resource := range report.Resources {
		mapped := domain.Resource{
			ID:          domain.ResourceID(resource.ID),
			Kind:        domain.ResourceKind(resource.Kind),
			DisplayName: resource.DisplayName,
			Visibility:  domain.ResourceVisibility(resource.Visibility),
		}
		if resource.NodeID != nil {
			nodeID := domain.NodeID(*resource.NodeID)
			mapped.NodeID = &nodeID
		}
		if resource.Provenance != nil {
			mapped.Provenance = domain.ResourceProvenance{
				Source:     domain.RelationshipSource(resource.Provenance.Source),
				ObservedAt: resource.Provenance.ObservedAt,
			}
			if resource.Provenance.Confidence != nil {
				mapped.Provenance.Confidence = *resource.Provenance.Confidence
			}
		}
		if resource.DiscoveryState != nil {
			mapped.DiscoveryState = domain.DiscoveryState(*resource.DiscoveryState)
		}
		out.Resources = append(out.Resources, mapped)
	}
	for _, relationship := range report.Relationships {
		source := domain.RelationshipSource(relationship.Source)
		if source == "" {
			source = domain.RelationshipSourceAgentDiscovery
		}
		visibility := domain.ResourceVisibility(relationship.Visibility)
		if visibility == "" {
			visibility = domain.RelationshipVisibilityUnverified
		}
		observedAt := report.CollectedAt
		if relationship.ObservedAt != nil {
			observedAt = *relationship.ObservedAt
		}
		confidence := float64(0)
		if relationship.Confidence != nil {
			confidence = *relationship.Confidence
		}
		out.Relationships = append(out.Relationships, domain.RelationshipObservation{
			FromResourceID: domain.ResourceID(relationship.FromResourceID),
			ToResourceID:   domain.ResourceID(relationship.ToResourceID),
			Type:           domain.RelationshipType(relationship.RelationshipType),
			Source:         source,
			Visibility:     visibility,
			Confidence:     confidence,
			ObservedAt:     observedAt,
		})
	}
	for _, collector := range report.Collectors {
		out.Collectors = append(out.Collectors, domain.CollectorStatus{
			Collector:     collector.Collector,
			State:         string(collector.State),
			ServerVersion: stringValue(collector.ServerVersion),
			APIVersion:    stringValue(collector.APIVersion),
			OSType:        stringValue(collector.OSType),
			Architecture:  stringValue(collector.Architecture),
			ObservedAt:    timestampValue(collector.ObservedAt),
		})
	}
	return out
}

// timestampValue dereferences an optional contract timestamp.
func timestampValue(value *generated.Timestamp) domain.Timestamp {
	if value == nil {
		return domain.Timestamp{}
	}
	return *value
}

func stringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
