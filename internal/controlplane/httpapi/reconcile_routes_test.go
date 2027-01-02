package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

type reconcileRouteService struct {
	app.TaskService
	history      []domain.ReconciliationRecord
	result       app.IdempotentResult[domain.Task]
	err          error
	calls        int
	resolution   app.ReconciliationResolution
	actor        app.Actor
	taskID       domain.TaskID
	historyCalls int
}

func (s *reconcileRouteService) ReconcileUnknownIdempotent(_ context.Context, actor app.Actor, taskID domain.TaskID, resolution app.ReconciliationResolution) (app.IdempotentResult[domain.Task], error) {
	s.calls++
	s.actor, s.taskID, s.resolution = actor, taskID, resolution
	return s.result, s.err
}

func (s *reconcileRouteService) ListReconciliations(_ context.Context, actor app.Actor, taskID domain.TaskID) ([]domain.ReconciliationRecord, error) {
	s.historyCalls++
	s.actor, s.taskID = actor, taskID
	return s.history, s.err
}

func newReconcileRouteServer(t *testing.T, service *reconcileRouteService) (*httpapi.Server, ownerHTTPState) {
	t.Helper()
	server, authService, clock := newHTTPFixture(t, func(config *httpapi.Config, _ *sqlitestore.Store) {
		config.Tasks = service
	})
	return server, setupOwnerHTTP(t, server, authService, clock)
}

func TestReconcileTaskRouteRequiresStepUpAndIdempotency(t *testing.T) {
	service := &reconcileRouteService{result: app.IdempotentResult[domain.Task]{
		Value: domain.Task{ID: "11111111-1111-1111-1111-111111111111", Type: "systemd.restart"}, Replayed: true,
	}}
	server, owner := newReconcileRouteServer(t, service)
	taskID := "11111111-1111-1111-1111-111111111111"
	body := []byte(`{"outcome":"succeeded","evidence_snapshot_id":"evidence-1","note":"checked receipt","step_up_method":"totp"}`)
	do := func(headers map[string]string, payload []byte) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, testServerURL+"/api/v1/tasks/"+taskID+"/reconciliations", bytes.NewReader(payload))
		request.Host = "fleetops.test"
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", testOrigin)
		request.Header.Set("X-CSRF-Token", owner.csrf)
		for key, value := range headers {
			request.Header.Set(key, value)
		}
		request.AddCookie(&http.Cookie{Name: "fleetops_session", Value: owner.sessionCookie})
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, request)
		return recorder
	}
	missingKey := do(nil, body)
	if missingKey.Code != http.StatusBadRequest || service.calls != 0 {
		t.Fatalf("missing idempotency key = %d calls=%d body=%s", missingKey.Code, service.calls, missingKey.Body.String())
	}
	wrongMethod := do(map[string]string{"Idempotency-Key": "reconcile-key-1"}, []byte(`{"outcome":"succeeded","evidence_snapshot_id":"evidence-1","note":"checked","step_up_method":"recovery_code"}`))
	if wrongMethod.Code != http.StatusForbidden || service.calls != 0 {
		t.Fatalf("mismatched step-up = %d calls=%d body=%s", wrongMethod.Code, service.calls, wrongMethod.Body.String())
	}
	ok := do(map[string]string{"Idempotency-Key": "reconcile-key-1"}, body)
	if ok.Code != http.StatusOK || ok.Header().Get("Idempotency-Replayed") != "true" || service.calls != 1 {
		t.Fatalf("reconcile route = %d calls=%d headers=%v body=%s", ok.Code, service.calls, ok.Header(), ok.Body.String())
	}
	if service.taskID != taskID || service.resolution.Outcome != domain.TaskOutcomeSucceeded ||
		service.resolution.Evidence != "evidence-1" || service.resolution.Note != "checked receipt" ||
		service.resolution.IdempotencyKey != "reconcile-key-1" ||
		service.actor.StepUpMethod != contract.StepUpMethodTOTP || service.actor.StepUpAt.IsZero() {
		t.Fatalf("service input = actor %+v task=%s resolution=%+v", service.actor, service.taskID, service.resolution)
	}
	var task generated.Task
	if err := json.Unmarshal(ok.Body.Bytes(), &task); err != nil || task.ID != generated.TaskID(taskID) {
		t.Fatalf("response task = %+v err=%v", task, err)
	}
}

func TestTaskReconciliationHistoryRouteReturnsRecords(t *testing.T) {
	up := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	role := domain.RoleAdmin
	method := contract.StepUpMethodTOTP
	records := []domain.ReconciliationRecord{{
		ID: "22222222-2222-2222-2222-222222222222", TaskID: "11111111-1111-1111-1111-111111111111", Sequence: 1,
		Kind: "manual", Decision: domain.ReconciliationConfirmedApplied,
		FromStatus: "unknown", ToStatus: "succeeded", Attempt: 1, EvidenceSnapshotID: "evidence-1",
		Reason: "checked receipt", ActorKind: "user", ActorID: "33333333-3333-3333-3333-333333333333", ActorRole: role,
		StepUpMethod: &method, StepUpAt: &up, CreatedAt: up,
	}}
	service := &reconcileRouteService{history: records}
	server, owner := newReconcileRouteServer(t, service)
	taskID := "11111111-1111-1111-1111-111111111111"
	request := httptest.NewRequest(http.MethodGet, testServerURL+"/api/v1/tasks/"+taskID+"/reconciliations", nil)
	request.Host = "fleetops.test"
	request.AddCookie(&http.Cookie{Name: "fleetops_session", Value: owner.sessionCookie})
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || service.historyCalls != 1 {
		t.Fatalf("history route = %d calls=%d body=%s", recorder.Code, service.historyCalls, recorder.Body.String())
	}
	var response generated.ReconciliationList
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil || len(response.Items) != 1 ||
		response.Items[0].Decision != generated.ReconciliationDecisionConfirmedApplied ||
		response.Items[0].EvidenceSnapshotID != "evidence-1" ||
		response.Items[0].ActorRole == nil || *response.Items[0].ActorRole != "admin" ||
		response.Items[0].StepUpMethod == nil || *response.Items[0].StepUpMethod != generated.StepUpMethodTOTP {
		t.Fatalf("history response = %+v err=%v", response, err)
	}
}

func TestReconcileTaskRouteMapsConflictsAndValidationErrors(t *testing.T) {
	service := &reconcileRouteService{err: app.NewAuthError(app.AuthCodeIdempotencyConflict,
		"the idempotency key was already used for a different reconciliation request")}
	server, owner := newReconcileRouteServer(t, service)
	taskID := "11111111-1111-1111-1111-111111111111"
	do := func(payload string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, testServerURL+"/api/v1/tasks/"+taskID+"/reconciliations", strings.NewReader(payload))
		request.Host = "fleetops.test"
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", testOrigin)
		request.Header.Set("X-CSRF-Token", owner.csrf)
		request.Header.Set("Idempotency-Key", "reconcile-key-1")
		request.AddCookie(&http.Cookie{Name: "fleetops_session", Value: owner.sessionCookie})
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, request)
		return recorder
	}
	body := `{"outcome":"succeeded","evidence_snapshot_id":"evidence-1","note":"checked","step_up_method":"totp"}`
	conflict := do(body)
	if conflict.Code != http.StatusConflict || !strings.Contains(conflict.Body.String(), `"idempotency_conflict"`) ||
		service.calls != 1 {
		t.Fatalf("conflict route = %d calls=%d body=%s", conflict.Code, service.calls, conflict.Body.String())
	}
	service.err = nil
	missingBody := do("")
	if missingBody.Code != http.StatusUnprocessableEntity || service.calls != 1 {
		t.Fatalf("empty body = %d calls=%d body=%s", missingBody.Code, service.calls, missingBody.Body.String())
	}
	unknownField := do(`{"outcome":"succeeded","evidence_snapshot_id":"evidence-1","note":"checked","step_up_method":"totp","extra":true}`)
	if unknownField.Code != http.StatusUnprocessableEntity || service.calls != 1 {
		t.Fatalf("unknown field = %d calls=%d body=%s", unknownField.Code, service.calls, unknownField.Body.String())
	}
}
