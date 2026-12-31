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
	"github.com/sagehou/FleetOps/internal/auth"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

const submissionOrigin = "https://fleetops.test"

type submissionClock struct{ now time.Time }

func (s *submissionClock) Now() domain.Timestamp { return s.now }

// Issue the same session used for every submission. Move to the next TOTP
// window between enrollment and login without sleeping on the runner.
func submissionOwner(c *caseRecorder, service *authsvc.Service, clock *submissionClock) app.SessionResult {
	ctx := c.t.Context()
	token, err := service.RotateSetupToken(ctx)
	c.NoError(err, "create setup challenge")
	password, err := auth.NewToken(auth.TokenBytes)
	c.NoError(err, "create test credential")
	begin, err := service.Begin(ctx, app.SetupBeginInput{
		SetupToken: token, Username: "submission-owner", DisplayName: "Owner", Password: password,
		Origin: submissionOrigin, SourceIP: "203.0.113.10",
	})
	c.NoError(err, "begin owner setup")
	code, err := auth.TOTPCode(begin.TOTPSecret, auth.TOTPStep(clock.Now()))
	c.NoError(err, "generate enrollment code")
	_, err = service.Complete(ctx, app.SetupCompleteInput{
		SetupID: begin.SetupID, Binding: begin.SetupID, Code: code,
		Origin: submissionOrigin, SourceIP: "203.0.113.10",
	})
	c.NoError(err, "complete owner setup")
	clock.now = clock.now.Add(30 * time.Second)
	login, err := service.Login(ctx, app.LoginInput{
		Username: "submission-owner", Password: password, Origin: submissionOrigin, SourceIP: "203.0.113.10",
	})
	c.NoError(err, "native login")
	c.Require(login.NextStep == app.MFANextStepVerify, "login did not require MFA")
	code, err = auth.TOTPCode(begin.TOTPSecret, auth.TOTPStep(clock.Now()))
	c.NoError(err, "generate login code")
	session, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
		ChallengeID: login.ChallengeID, Binding: login.ChallengeID, Method: domain.MFAMethodTOTP,
		Code: code, Origin: submissionOrigin, SourceIP: "203.0.113.10",
	})
	c.NoError(err, "verify TOTP")
	return session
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
	const nodeID = "22222222-2222-4222-8222-222222222222"
	now := time.Now().UTC()
	node, err := domain.NewNode(nodeID, "submission-node", now)
	c.NoError(err, "build node")
	c.NoError(node.ApplyTrigger("enrollment_completed", now), "activate node")
	c.NoError(store.Nodes().CreateNode(ctx, *node), "create node")
	clock := &submissionClock{now: now}
	audit, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: clock})
	c.NoError(err, "build audit service")
	engine, err := tasks.New(tasks.Config{Store: store, Clock: clock, AuditTx: audit, Tx: store, ReadTx: store})
	c.NoError(err, "build task engine")
	service, err := authsvc.New(store, authsvc.Config{Audit: audit, Clock: clock})
	c.NoError(err, "build auth service")
	session := submissionOwner(c, service, clock)
	const agentID = "44444444-4444-4444-8444-444444444444"
	identity, err := domain.NewAgentIdentity(agentID, nodeID, "submission-agent-key",
		contract.AgentKeyAlgorithmMLDsaX65, now)
	c.NoError(err, "build submission Agent")
	c.NoError(identity.ApplyTrigger("enrollment_consumed", now), "activate submission Agent")
	c.NoError(store.Agents().CreateAgentIdentity(ctx, *identity, session.User.ID), "create submission Agent")
	unitID := resourceid.Unit(domain.NodeID(nodeID), "nginx.service")
	nodeDomainID := domain.NodeID(nodeID)
	report := domain.InventoryReport{
		BatchID:     "submission-inventory",
		NodeID:      nodeID,
		AgentID:     agentID,
		CollectedAt: now,
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources: []domain.Resource{{
			ID:          unitID,
			Kind:        contract.ResourceKindSystemdUnit,
			NodeID:      &nodeDomainID,
			DisplayName: "nginx.service",
			Visibility:  contract.ResourceVisibilityActive,
			Provenance: domain.ResourceProvenance{
				Source:     contract.RelationshipSourceAgentDiscovery,
				ObservedAt: now,
			},
		}},
	}
	_, err = store.Telemetry().ApplyInventoryReport(ctx, report, now, domain.RelationshipPolicy{})
	c.NoError(err, "seed submission inventory")
	handler, err := httpapi.New(service, service, service, httpapi.Config{
		PublicOrigin: submissionOrigin, Plans: engine, Tasks: engine, Denials: service,
	})
	c.NoError(err, "build HTTP handler")
	post := func(path, body string, want int) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", submissionOrigin)
		req.Header.Set("X-CSRF-Token", session.CSRFToken)
		req.AddCookie(&http.Cookie{Name: "fleetops_session", Value: session.SessionToken})
		if path == "/api/v1/tasks" {
			req.Header.Set("Idempotency-Key", "submission-case")
		}
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		c.Require(resp.Code == want, "POST %s returned %d, want %d", path, resp.Code, want)
		return resp
	}

	create := post("/api/v1/plans", `{"task_type":"systemd.unit.restart","targets":[`+
		`{"scope_type":"node","scope_id":"`+nodeID+`"},`+
		`{"scope_type":"resource","scope_id":"`+string(unitID)+`"}],`+
		`"steps":[{"step_id":"restart","operation":"systemd.unit.restart",`+
		`"parameters":{"resource_id":"`+string(unitID)+`"}}]}`, http.StatusCreated)
	var plan generated.Plan
	c.NoError(json.Unmarshal(create.Body.Bytes(), &plan), "decode plan")
	c.Require(plan.ID != "" && plan.Fingerprint != "", "plan is missing its binding")
	post("/api/v1/plans/"+string(plan.ID)+"/approval", `{"decision":"approve","step_up_method":"totp",`+
		`"expected_fingerprint":"`+plan.Fingerprint+`","reason":"window confirmed"}`, http.StatusOK)
	c.Step("native TOTP login issued the session used for REST plan creation and approval")

	body := `{"plan_id":"` + string(plan.ID) + `","plan_fingerprint":"` + plan.Fingerprint + `"}`
	checkDenied := func() {
		c.NoError(store.Auth().SetScopes(ctx, session.User.ID, []domain.ResourceScope{{
			Type: contract.ScopeTypeNode, ID: "33333333-3333-4333-8333-333333333333",
		}}), "narrow stored grants")
		resp := post("/api/v1/tasks", body, http.StatusForbidden)
		c.NoError(store.Auth().SetScopes(ctx, session.User.ID, session.User.Scopes), "restore stored grants")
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
	c.NoError(store.Auth().RevokeSession(ctx, session.Session.ID, "logout", clock.Now()), "revoke session")
	refused := post("/api/v1/tasks", body, http.StatusUnauthorized)
	c.Require(refused.Header().Get("Idempotency-Replayed") == "" && !strings.Contains(refused.Body.String(), string(first.ID)),
		"revoked session disclosed replay state")
	c.Step("revoked session received 401 without task or replay information")
	c.Pass()
}
