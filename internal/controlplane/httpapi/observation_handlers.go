package httpapi

import (
	"net/http"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

func (s *Server) handleAgentObservationClaim(w http.ResponseWriter, r *http.Request) {
	actor, raw, ok := s.agentBody(w, r, true)
	if !ok {
		return
	}
	var request generated.ObservationClaimRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	observations, err := s.cfg.Tasks.ClaimUnknownObservations(r.Context(), actor,
		domain.AgentIdentityID(request.AgentID))
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	response := generated.ObservationClaimResponse{
		Requests:   make([]generated.ObservationRequest, 0, len(observations)),
		ServerTime: time.Now().UTC(),
	}
	for _, observation := range observations {
		targets := make([]generated.ResourceID, 0, len(observation.TargetResourceIDs))
		for _, id := range observation.TargetResourceIDs {
			targets = append(targets, generated.ResourceID(id))
		}
		response.Requests = append(response.Requests, generated.ObservationRequest{
			ID:                observation.ID,
			TaskID:            generated.TaskID(observation.TaskID),
			Attempt:           int64(observation.Attempt),
			PlanFingerprint:   observation.PlanFingerprint,
			NodeID:            generated.NodeID(observation.NodeID),
			AgentID:           generated.AgentIdentityID(observation.AgentID),
			Operation:         observation.Operation,
			Validator:         observation.Validator,
			TargetResourceIds: targets,
			RequestedAt:       observation.RequestedAt,
			ValidUntil:        observation.ValidUntil,
		})
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleAgentObservationResult(w http.ResponseWriter, r *http.Request) {
	actor, raw, ok := s.agentBody(w, r, true)
	if !ok {
		return
	}
	var request generated.ObservationResultRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	findings := make([]domain.ObservationFinding, 0, len(request.Findings))
	for _, finding := range request.Findings {
		state := make(map[string]string, len(finding.State))
		for key, value := range finding.State {
			state[key] = value
		}
		findings = append(findings, domain.ObservationFinding{
			TargetResourceID: domain.ResourceID(finding.TargetResourceID),
			Kind:             finding.Kind,
			Found:            finding.Found,
			State:            state,
			ObservedAt:       finding.ObservedAt,
		})
	}
	errorCode := ""
	if request.ErrorCode != nil {
		errorCode = *request.ErrorCode
	}
	ack, err := s.cfg.Tasks.ReportUnknownObservation(r.Context(), actor,
		r.PathValue("observationId"), app.ObservationResult{
			RequestID:       request.RequestID,
			TaskID:          domain.TaskID(request.TaskID),
			Attempt:         int(request.Attempt),
			PlanFingerprint: request.PlanFingerprint,
			NodeID:          domain.NodeID(request.NodeID),
			AgentID:         domain.AgentIdentityID(request.AgentID),
			Status:          request.Status,
			Findings:        findings,
			ErrorCode:       errorCode,
			ObservedAt:      request.ObservedAt,
		})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, generated.ObservationResultAck{
		Accepted: ack.Accepted, Duplicate: ack.Duplicate, Status: ack.Status,
		ServerTime: &ack.ServerTime,
	})
}
