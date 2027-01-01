package httpapi_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

const (
	confirmRouteResourceID = "99999999-1111-4111-8111-111111111111"
	confirmRoutePlanID     = "99999999-2222-4222-8222-222222222222"
)

// newConfirmRouteFixture turns the shared task route fixture into one approved plan with a node
// and an active resource target, then submits the task through the real engine.
func newConfirmRouteFixture(t *testing.T) (*taskRouteServer, *sqlitestore.Store, app.Actor, domain.TaskID) {
	t.Helper()
	server, store, operator := newTaskRouteServer(t)
	ctx := t.Context()
	observed := routeNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	if _, err := store.Database().Writer().ExecContext(ctx, `INSERT INTO resources
		(id, kind, node_id, display_name, visibility, provenance_source,
		 provenance_observed_at, updated_at)
		VALUES (?, 'systemd_unit', ?, 'nginx.service', 'active', 'agent_discovery', ?, ?)`,
		confirmRouteResourceID, routeNodeID, observed, observed); err != nil {
		t.Fatalf("seed confirmation resource: %v", err)
	}
	targetsJSON := `[{"scope_type":"node","scope_id":"` + routeNodeID +
		`"},{"scope_type":"resource","scope_id":"` + confirmRouteResourceID + `"}]`
	stepsJSON := `[{"step_id":"restart","operation":"systemd.unit.restart","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params","parameters":["resource_id"]}]`
	plan := &domain.Plan{
		TaskType: domain.OperationSystemdRestart,
		Risk:     contract.RiskLevelHigh,
		Targets: []domain.ResourceScope{
			{Type: contract.ScopeTypeNode, ID: routeNodeID},
			{Type: contract.ScopeTypeResource, ID: confirmRouteResourceID},
		},
		Steps: []domain.PlanStep{{
			StepID:         "restart",
			Operation:      domain.OperationSystemdRestart,
			DependsOn:      []string{},
			FailurePolicy:  contract.TaskStepFailurePolicyStopDependents,
			ParametersHash: "sha256:params",
			ParameterNames: []string{domain.OperationParameterResourceID},
		}},
	}
	plan.TargetKey = domain.PlanTargetsDigest(plan.Targets)
	fingerprint, err := domain.PlanFingerprint(plan)
	if err != nil {
		t.Fatalf("fingerprint confirmation plan: %v", err)
	}
	instant := routeNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	expires := routeNow.Add(2 * time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z")
	provenance := fmt.Sprintf(`{"source":"empty","graph_version":%q}`,
		domain.ImpactSnapshotDigest(domain.ImpactSnapshot{}))
	if _, err := store.Database().Writer().ExecContext(ctx, `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, requires_approval,
		 dry_run_only, created_by_kind, created_by_id, created_at, expires_at, target_key,
		 impact_provenance)
		VALUES (?, 'systemd.unit.restart', 'high', 'approved', ?, ?, ?, '{}', 0, 0,
		        'user', ?, ?, ?, ?, ?)`,
		confirmRoutePlanID, fingerprint, targetsJSON, stepsJSON, routeUserID,
		instant, expires, plan.TargetKey, provenance); err != nil {
		t.Fatalf("insert confirmation plan: %v", err)
	}
	submitted, err := tasksEngine(t, store).SubmitTask(ctx, operator, confirmRoutePlanID, fingerprint, "confirm-submit-key")
	if err != nil {
		t.Fatalf("submit confirmation task: %v", err)
	}
	return server, store, operator, submitted.Value.ID
}

func claimConfirmTask(t *testing.T, server *taskRouteServer, taskID domain.TaskID) generated.Task {
	t.Helper()
	claimBody := `{"agent_id":"` + routeAgentID + `","wait_seconds":0,"supported_capabilities":["systemd_lifecycle"]}`
	response := postAgent(t, server, "/api/v1/agent/tasks/claim", claimBody)
	if response.Code != http.StatusOK {
		t.Fatalf("claim confirmation task: status=%d body=%s", response.Code, response.Body.String())
	}
	var claim generated.AgentTaskClaimResponse
	if err := json.Unmarshal(response.Body.Bytes(), &claim); err != nil || len(claim.Tasks) != 1 ||
		string(claim.Tasks[0].ID) != string(taskID) {
		t.Fatalf("claim response = %s, err=%v", response.Body.String(), err)
	}
	progressBody := fmt.Sprintf(`{"task_id":%q,"agent_id":%q,"attempt":1,"reported_at":%q,"progress_percent":10}`,
		string(taskID), routeAgentID, routeNow.Format(time.RFC3339Nano))
	response = postAgent(t, server, "/api/v1/agent/tasks/"+string(taskID)+"/progress", progressBody)
	if response.Code != http.StatusAccepted {
		t.Fatalf("start confirmation task: status=%d body=%s", response.Code, response.Body.String())
	}
	return claim.Tasks[0]
}

func confirmationBody(t *testing.T, task generated.Task, stepID, agentID string) string {
	t.Helper()
	if task.PlanFingerprint == nil || task.PlanBindingDigest == nil {
		t.Fatal("claimed task did not publish its plan binding")
	}
	return fmt.Sprintf(`{"task_id":%q,"step_id":%q,"agent_id":%q,"attempt":1,"operation":"systemd.unit.restart",`+
		`"parameters_hash":"sha256:params","plan_fingerprint":%q,"plan_binding_digest":%q,`+
		`"sub_operation":0,"resource_ids":[%q]}`,
		string(task.ID), stepID, agentID, *task.PlanFingerprint, *task.PlanBindingDigest, confirmRouteResourceID)
}

func TestConfirmTaskStepRouteIssuesSingleUsePermit(t *testing.T) {
	t.Parallel()
	server, store, _, taskID := newConfirmRouteFixture(t)
	task := claimConfirmTask(t, server, taskID)
	path := "/api/v1/agent/tasks/" + string(taskID) + "/steps/restart/confirm"
	body := confirmationBody(t, task, "restart", routeAgentID)

	unknownField := postAgent(t, server, path, strings.Replace(body, "{", `{"extra":true,`, 1))
	if unknownField.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown field status=%d body=%s", unknownField.Code, unknownField.Body.String())
	}
	if _, err := store.Tasks().GetTaskStepConfirmation(t.Context(), taskID, 1, "restart", 0); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("invalid request persisted a confirmation: %v", err)
	}

	response := postAgent(t, server, path, body)
	if response.Code != http.StatusOK {
		t.Fatalf("confirm status=%d body=%s", response.Code, response.Body.String())
	}
	var confirmation generated.TaskStepConfirmation
	if err := json.Unmarshal(response.Body.Bytes(), &confirmation); err != nil {
		t.Fatalf("decode confirmation: %v", err)
	}
	if confirmation.ConfirmationID == "" || confirmation.AuditID == "" ||
		confirmation.BindingDigest == "" || !confirmation.ExpiresAt.Equal(routeNow.Add(tasks.WriteConfirmationTTL)) {
		t.Fatalf("confirmation = %+v", confirmation)
	}
	replay := postAgent(t, server, path, body)
	if replay.Code != http.StatusOK {
		t.Fatalf("replay status=%d body=%s", replay.Code, replay.Body.String())
	}
	var replayed generated.TaskStepConfirmation
	if err := json.Unmarshal(replay.Body.Bytes(), &replayed); err != nil || replayed != confirmation {
		t.Fatalf("replayed = %+v, %v; want %+v", replayed, err, confirmation)
	}
	events, err := store.Audit().ListAuditEvents(t.Context(),
		persistence.AuditEventFilter{TaskID: &taskID}, persistence.Page{Limit: 100})
	if err != nil {
		t.Fatalf("list task audit events: %v", err)
	}
	count := 0
	for _, event := range events.Items {
		if event.Action != domain.AuditActionTaskWriteConfirmed {
			continue
		}
		count++
		if got, _ := event.Detail["confirmation_id"].(string); got != confirmation.ConfirmationID {
			t.Fatalf("confirmation audit id = %q, want %q", got, confirmation.ConfirmationID)
		}
	}
	if count != 1 {
		t.Fatalf("write confirmation audit events = %d, want 1", count)
	}

	mismatched := postAgent(t, server, "/api/v1/agent/tasks/"+string(taskID)+"/steps/other/confirm", body)
	if mismatched.Code != http.StatusUnprocessableEntity {
		t.Fatalf("step mismatch status=%d body=%s", mismatched.Code, mismatched.Body.String())
	}
	otherAgent := postAgent(t, server, path, confirmationBody(t, task, "restart", "55555555-6666-4777-8888-999999999999"))
	if otherAgent.Code != http.StatusForbidden {
		t.Fatalf("foreign agent status=%d body=%s", otherAgent.Code, otherAgent.Body.String())
	}
	denialAction := domain.AuditActionAuthorizationDenied
	denials, err := store.Audit().ListAuditEvents(t.Context(),
		persistence.AuditEventFilter{Action: &denialAction}, persistence.Page{Limit: 100})
	if err != nil {
		t.Fatalf("list denial audit events: %v", err)
	}
	if len(denials.Items) != 1 || denials.Items[0].Actor.AgentID == nil ||
		string(*denials.Items[0].Actor.AgentID) != routeAgentID ||
		denials.Items[0].Detail["reason"] != "agent_403" {
		t.Fatalf("confirmation denial audit = %+v, want one agent_403 event", denials.Items)
	}
}
