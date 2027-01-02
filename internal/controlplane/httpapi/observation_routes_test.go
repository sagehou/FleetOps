package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

type observationRouteService struct {
	app.TaskService
	observations []domain.UnknownObservation
	ack          app.ObservationAck
	claimActor   app.Actor
	reportActor  app.Actor
	reportID     string
	report       app.ObservationResult
}

func (s *observationRouteService) ClaimUnknownObservations(_ context.Context, actor app.Actor, agentID domain.AgentIdentityID) ([]domain.UnknownObservation, error) {
	s.claimActor = actor
	if agentID != actor.Principal.ID {
		return nil, app.NewAuthError(app.AuthCodePermissionDenied, "wrong agent")
	}
	return s.observations, nil
}

func (s *observationRouteService) ReportUnknownObservation(_ context.Context, actor app.Actor, observationID string, result app.ObservationResult) (app.ObservationAck, error) {
	s.reportActor, s.reportID, s.report = actor, observationID, result
	return s.ack, nil
}

func TestAgentObservationRoutesMapRequestAndResult(t *testing.T) {
	const (
		agentID       = "33333333-3333-4333-8333-333333333333"
		taskID        = "11111111-1111-1111-1111-111111111111"
		observationID = "22222222-2222-4222-8222-222222222222"
		unitID        = "44444444-4444-4444-8444-444444444444"
	)
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	actor := app.Actor{Principal: domain.Principal{Kind: contract.PrincipalKindAgent, ID: agentID},
		GrantsResolved: true, Transport: domain.TransportAgent,
		Scopes: []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}}}
	service := &observationRouteService{
		observations: []domain.UnknownObservation{{
			ID: observationID, TaskID: taskID, Attempt: 1, NodeID: "node-1", AgentID: agentID,
			PlanFingerprint: "sha256:plan", Operation: domain.OperationSystemdRestart,
			Validator: domain.ObservationValidatorSystemdUnit, TargetResourceIDs: []domain.ResourceID{unitID},
			Status: domain.ObservationStatusPending, RequestedAt: now, ValidUntil: now.Add(time.Minute),
			CreatedAt: now, UpdatedAt: now,
		}},
		ack: app.ObservationAck{Accepted: true, Duplicate: true, Status: domain.ObservationStatusCompleted, ServerTime: now},
	}
	server, _, _ := newHTTPFixture(t, func(config *httpapi.Config, _ *sqlitestore.Store) {
		config.Tasks = service
		config.AgentAuth = fixedAgentAuth{actor: actor}
	})
	post := func(path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
		request.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, request)
		return recorder
	}
	claim := post("/api/v1/agent/observations/claim", `{"agent_id":"`+agentID+`"}`)
	if claim.Code != http.StatusOK {
		t.Fatalf("claim status = %d body=%s", claim.Code, claim.Body.String())
	}
	var claimResponse generated.ObservationClaimResponse
	if err := json.Unmarshal(claim.Body.Bytes(), &claimResponse); err != nil || len(claimResponse.Requests) != 1 {
		t.Fatalf("claim response = %s err=%v", claim.Body.String(), err)
	}
	request := claimResponse.Requests[0]
	if request.ID != observationID || request.TaskID != generated.TaskID(taskID) ||
		request.Attempt != 1 || request.Validator != domain.ObservationValidatorSystemdUnit ||
		len(request.TargetResourceIds) != 1 || request.TargetResourceIds[0] != generated.ResourceID(unitID) ||
		service.claimActor.Principal.ID != agentID {
		t.Fatalf("mapped request = %+v actor=%+v", request, service.claimActor)
	}
	resultBody := `{"request_id":"` + observationID + `","task_id":"` + taskID +
		`","attempt":1,"plan_fingerprint":"sha256:plan","node_id":"node-1","agent_id":"` + agentID +
		`","status":"observed","observed_at":"2027-01-02T12:00:00Z","findings":[{"target_resource_id":"` +
		unitID + `","kind":"systemd_unit","found":true,"state":{"active_state":"active"},"observed_at":"2027-01-02T11:59:59Z"}]}`
	report := post("/api/v1/agent/observations/"+observationID+"/result", resultBody)
	if report.Code != http.StatusOK {
		t.Fatalf("report status = %d body=%s", report.Code, report.Body.String())
	}
	var ack generated.ObservationResultAck
	if err := json.Unmarshal(report.Body.Bytes(), &ack); err != nil || !ack.Accepted || !ack.Duplicate ||
		ack.Status != domain.ObservationStatusCompleted {
		t.Fatalf("report ack = %s err=%v", report.Body.String(), err)
	}
	if service.reportID != observationID || service.reportActor.Principal.ID != agentID ||
		service.report.Status != domain.ObservationResultObserved || len(service.report.Findings) != 1 ||
		service.report.Findings[0].TargetResourceID != domain.ResourceID(unitID) ||
		service.report.Findings[0].State["active_state"] != "active" ||
		service.report.NodeID != "node-1" || service.report.TaskID != taskID ||
		service.report.PlanFingerprint != "sha256:plan" || service.report.ObservedAt.IsZero() {
		t.Fatalf("mapped result = %+v id=%s actor=%+v", service.report, service.reportID, service.reportActor)
	}
}
