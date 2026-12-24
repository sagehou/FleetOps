package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Only the browser session and CSRF check are synthetic. Each request sees the
// current effective scope of the same user.
type submissionSession struct {
	app.AuthService
	current app.AuthContext
}

func (s *submissionSession) Authenticate(context.Context, string, string) (app.AuthContext, error) {
	return s.current, nil
}

func (s *submissionSession) CheckCSRF(context.Context, app.AuthContext, string) error {
	return nil
}

func TestDuplicateTaskSubmissionReturnsOriginal(t *testing.T) {
	c := newCase(t, "duplicate-plan-submission-returns-original-task", "e2e", "#42", "execution.7",
		"only an authorized retry returns the single task in its current state")

	ctx := context.Background()
	dir := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(dir, "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	c.NoError(err, "open store")
	defer func() { _ = store.Close() }()
	_, err = store.Migrate(ctx)
	c.NoError(err, "migrate")
	const userID = "11111111-1111-4111-8111-111111111111"
	const nodeID = "22222222-2222-4222-8222-222222222222"
	now := time.Now().UTC()
	node, err := domain.NewNode(nodeID, "submission-node", now)
	c.NoError(err, "build node")
	c.NoError(node.ApplyTrigger("enrollment_completed", now), "activate node")
	c.NoError(store.Nodes().CreateNode(ctx, *node), "create node")
	audit, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store})
	c.NoError(err, "build audit service")
	engine, err := tasks.New(tasks.Config{Store: store, AuditTx: audit, Tx: store, ReadTx: store})
	c.NoError(err, "build task engine")
	auth, err := authsvc.New(store, authsvc.Config{Audit: audit})
	c.NoError(err, "build denial recorder")
	session := &submissionSession{AuthService: auth, current: app.AuthContext{
		User: domain.User{
			ID: userID, Username: "submission-owner", Role: domain.RoleOwner,
			Status: domain.UserStatusActive, Scopes: []domain.ResourceScope{domain.InstanceScope()},
		},
		Session: domain.Session{ID: "submission-session", UserID: userID, MFAAt: now, IdleExpiresAt: now.Add(time.Hour)},
	}}
	handler, err := httpapi.New(session, auth, auth, httpapi.Config{Plans: engine, Tasks: engine, Denials: auth})
	c.NoError(err, "build HTTP handler")
	post := func(path, body string, want int) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", "csrf")
		req.AddCookie(&http.Cookie{Name: "fleetops_session", Value: "test-session"})
		if path == "/api/v1/tasks" {
			req.Header.Set("Idempotency-Key", "submission-case")
		}
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		c.Require(resp.Code == want, "POST %s returned %d, want %d", path, resp.Code, want)
		return resp
	}

	create := post("/api/v1/plans", `{"task_type":"package.update","targets":[{"scope_type":"node","scope_id":"`+nodeID+
		`"}],"steps":[{"step_id":"update","operation":"package.update","parameters":{"package":"nginx"}}],`+
		`"parameters":{"mode":"graceful"}}`, http.StatusCreated)
	var plan generated.Plan
	c.NoError(json.Unmarshal(create.Body.Bytes(), &plan), "decode plan")
	c.Require(plan.ID != "" && plan.Fingerprint != "", "plan is missing its binding")
	post("/api/v1/plans/"+string(plan.ID)+"/approval", `{"decision":"approve","step_up_method":"totp",`+
		`"expected_fingerprint":"`+plan.Fingerprint+`","reason":"window confirmed"}`, http.StatusOK)
	c.Step("created and approved a plan via REST")

	body := `{"plan_id":"` + string(plan.ID) + `","plan_fingerprint":"` + plan.Fingerprint + `"}`
	checkDenied := func() {
		session.current.EffectiveScopes = []domain.ResourceScope{{
			Type: contract.ScopeTypeNode, ID: "33333333-3333-4333-8333-333333333333",
		}}
		resp := post("/api/v1/tasks", body, http.StatusForbidden)
		session.current.EffectiveScopes = nil
		var problem generated.Problem
		c.NoError(json.Unmarshal(resp.Body.Bytes(), &problem), "decode scope denial")
		c.Require(problem.Code == generated.ErrorCodePermissionDenied, "unexpected denial code %q", problem.Code)
		var fields map[string]json.RawMessage
		c.NoError(json.Unmarshal(resp.Body.Bytes(), &fields), "inspect denial fields")
		c.Require(resp.Header().Get("Idempotency-Replayed") == "", "denial exposed replay status")
		for _, key := range []string{"id", "task", "task_id", "plan_id", "targets", "steps"} {
			c.Require(fields[key] == nil, "denial exposed %s", key)
		}
	}
	checkDenied()
	created := post("/api/v1/tasks", body, http.StatusCreated)
	var first generated.Task
	c.NoError(json.Unmarshal(created.Body.Bytes(), &first), "decode first task")
	c.Require(first.ID != "" && first.Status == generated.TaskStatusApproved, "expected a new approved task")
	c.Require(created.Header().Get("Idempotency-Replayed") == "", "first submission marked as replay")
	checkDenied()
	c.Step("rejected out-of-scope requests before and after binding")

	post("/api/v1/tasks/"+string(first.ID)+"/cancel", `{"reason_code":"window_closed"}`, http.StatusAccepted)
	retry := post("/api/v1/tasks", body, http.StatusOK)
	var replay generated.Task
	c.NoError(json.Unmarshal(retry.Body.Bytes(), &replay), "decode replay")
	c.Require(retry.Header().Get("Idempotency-Replayed") == "true", "missing replay header")
	c.Require(replay.ID == first.ID && replay.Status == generated.TaskStatusCancelled, "expected original cancelled task")

	list, err := store.Tasks().ListTasks(ctx, persistence.TaskFilter{}, persistence.Page{Limit: 2})
	c.NoError(err, "list stored tasks")
	c.Require(len(list.Items) == 1 && list.Items[0].ID == string(first.ID) &&
		list.Items[0].Status() == contract.TaskStatusCancelled, "expected exactly one cancelled task in SQLite")
	events, err := store.Audit().ListAuditEvents(ctx, persistence.AuditEventFilter{}, persistence.Page{Limit: 100})
	c.NoError(err, "read audit trail")
	creations, denials := 0, 0
	for _, event := range events.Items {
		if event.Action == domain.AuditActionTaskCreated {
			creations++
		}
		if event.Action == domain.AuditActionAuthorizationDenied && event.Detail["reason"] == "http_403" {
			denials++
		}
	}
	c.Require(creations == 1 && denials == 2, "audit recorded %d creations and %d denials", creations, denials)
	c.Step("authorized retry returned the cancelled task, with one creation and two denials audited")
	c.Pass()
}
