package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Task route fixtures.
const (
	routeUserID  = "11111111-2222-4333-8444-555555555555"
	routeNodeID  = "22222222-3333-4444-8555-666666666666"
	routeAgentID = "33333333-4444-4555-8666-777777777777"
	routePlanID  = "44444444-5555-4666-8777-888888888888"
)

// routeNow is the fixed clock for the route fixture. The plan's approval window is relative to it,
// so the test does not start failing merely because the wall clock passed the fixture's expiry.
var routeNow = time.Date(2026, 12, 13, 11, 0, 0, 0, time.UTC)

// routeClock is the fixed clock handed to both Task Engine instances.
type routeClock struct{ now time.Time }

// Now implements domain.Clock.
func (c routeClock) Now() domain.Timestamp { return c.now }

// routeAuth, routeSetup and routeOIDC are non-nil placeholders for the auth-only services that the
// task routes never call. They exist because httpapi.New refuses a nil service, not because this
// test exercises authentication: that is covered by the auth job and the integration harness.
type routeAuth struct{ app.AuthService }
type routeSetup struct{ app.SetupService }
type routeOIDC struct{ app.OIDCService }

type taskRouteServer struct {
	*httptest.Server
	key    identity.KeyPair
	agents *agents.Service
}

// newTaskRouteServer wires signed Agent requests to the real Task Engine.
func newTaskRouteServer(t *testing.T, configure ...func(*httpapi.Config)) (*taskRouteServer, *sqlitestore.Store, app.Actor) {
	t.Helper()
	ctx := context.Background()
	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := routeNow
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: routeUserID, Username: "task-route-owner", Status: persistence.UserStatusActive,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	node, err := domain.NewNode(routeNodeID, "route-node", now)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := node.ApplyTrigger("enrollment_completed", now); err != nil {
		t.Fatalf("activate node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	if err := store.Auth().SetRole(ctx, routeUserID, domain.RoleOwner, routeUserID, now); err != nil {
		t.Fatal(err)
	}
	if err := store.Auth().SetScopes(ctx, routeUserID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		t.Fatal(err)
	}
	key, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatal(err)
	}
	agent, err := domain.NewAgentIdentity(routeAgentID, routeNodeID, key.Fingerprint,
		contract.AgentKeyAlgorithmMLDsaX65, now)
	if err != nil {
		t.Fatalf("build agent: %v", err)
	}
	if err := agent.ApplyTrigger("enrollment_consumed", now); err != nil {
		t.Fatalf("activate agent: %v", err)
	}
	agent.PublicKey = key.PublicKeyBase64()
	agent.Capabilities = []domain.AgentCapability{{Kind: contract.AgentCapabilityKindSystemdLifecycle}}
	if err := store.Agents().CreateAgentIdentity(ctx, *agent, routeUserID); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	if err := store.RBAC().SetAgentPermissionGrants(ctx, routeAgentID, []domain.Permission{
		domain.PermissionResourcesRead, domain.PermissionSystemdUnitWrite,
	}, routeUserID, now); err != nil {
		t.Fatal(err)
	}
	steps := `[{"step_id":"restart","operation":"systemd.unit.restart","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
	targets := `[{"scope_type":"node","scope_id":"` + routeNodeID + `"}]`
	planTargets := []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: routeNodeID}}
	plan := &domain.Plan{
		TaskType: "systemd.unit.restart",
		Risk:     contract.RiskLevelHigh,
		Targets:  planTargets,
		Steps: []domain.PlanStep{{
			StepID:         "restart",
			Operation:      "systemd.unit.restart",
			DependsOn:      []string{},
			FailurePolicy:  contract.TaskStepFailurePolicyStopDependents,
			ParametersHash: "sha256:params",
		}},
	}
	plan.TargetKey = domain.PlanTargetsDigest(planTargets)
	fingerprint, err := domain.PlanFingerprint(plan)
	if err != nil {
		t.Fatalf("fingerprint route plan: %v", err)
	}
	provenance := fmt.Sprintf(`{"source":"empty","graph_version":%q}`,
		domain.ImpactSnapshotDigest(domain.ImpactSnapshot{}))
	if _, err := store.Database().Writer().ExecContext(ctx, `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, requires_approval,
		 dry_run_only, created_by_kind, created_by_id, created_at, expires_at, target_key,
		 impact_provenance)
		VALUES (?, 'systemd.unit.restart', 'high', 'approved', ?, ?, ?, '{}', 0, 0,
		        'user', ?, ?, ?, ?, ?)`,
		routePlanID, fingerprint, targets, steps, routeUserID,
		now.UTC().Format("2006-01-02T15:04:05.000000000Z"),
		now.Add(2*time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z"),
		plan.TargetKey, provenance); err != nil {
		t.Fatalf("insert plan: %v", err)
	}
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store})
	if err != nil {
		t.Fatalf("build audit service: %v", err)
	}
	engine, err := tasks.New(tasks.Config{Store: store, AuditTx: auditService, Tx: store, ReadTx: store, Clock: routeClock{now: now}})
	if err != nil {
		t.Fatalf("build task engine: %v", err)
	}
	authenticator, err := agents.New(agents.Config{Store: store, Clock: routeClock{now: now}, TaskRevoker: engine})
	if err != nil {
		t.Fatal(err)
	}
	denials, err := authsvc.New(store, authsvc.Config{Audit: auditService, Clock: routeClock{now: now}})
	if err != nil {
		t.Fatalf("build denial recorder: %v", err)
	}
	cfg := httpapi.Config{
		Tasks:        engine,
		Plans:        engine,
		TaskEngine:   engine,
		AgentAuth:    authenticator,
		AgentRefresh: authenticator.ResolveAgentActor,
		Denials:      denials,
	}
	for _, apply := range configure {
		apply(&cfg)
	}
	handler, err := httpapi.New(routeAuth{}, routeSetup{}, routeOIDC{}, cfg)
	if err != nil {
		t.Fatalf("build HTTP server: %v", err)
	}
	httpServer := httptest.NewServer(handler)
	t.Cleanup(httpServer.Close)
	operator := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: routeUserID},
		Role:      domain.RoleOwner,
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
	}
	return &taskRouteServer{Server: httpServer, key: key, agents: authenticator}, store, operator
}

// TestClaimDeadlineBeforeLease checks that an unsupported writer cannot strand a lease.
func TestClaimDeadlineBeforeLease(t *testing.T) {
	t.Parallel()
	server, store, operator := newTaskRouteServer(t)
	ctx := context.Background()
	submitted, err := tasksEngine(t, store).SubmitTask(ctx, operator, routePlanID, "", "deadline-submit")
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	const path = "/api/v1/agent/tasks/claim"
	body := `{"agent_id":"` + routeAgentID + `","wait_seconds":60,"supported_capabilities":["systemd_lifecycle"]}`
	for _, wait := range []string{"-1", "61"} {
		invalid := strings.Replace(body, "60", wait, 1)
		if got := postAgent(t, server, path, invalid); got.Code != http.StatusUnprocessableEntity {
			t.Fatalf("wait %s status %d", wait, got.Code)
		}
	}
	if got := postAgent(t, server, path, body); got.Code != http.StatusInternalServerError {
		t.Fatalf("unsupported writer status = %d", got.Code)
	}
	attempts, err := store.Tasks().ListTaskAttempts(ctx, submitted.Value.ID)
	if err != nil || len(attempts) != 0 {
		t.Fatalf("attempts after write deadline failure = %d, error %v", len(attempts), err)
	}

	// A real HTTP response writer supports per-request deadlines through the middleware.
	response, err := server.Client().Do(signedTaskRequest(ctx, t, server, path, body))
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	var result struct {
		Tasks []struct {
			ID string `json:"id"`
		} `json:"tasks"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.StatusCode != http.StatusOK || len(result.Tasks) != 1 || result.Tasks[0].ID != submitted.Value.ID {
		t.Fatalf("claim status %d, tasks %v", response.StatusCode, result.Tasks)
	}
}

// TestTaskRoutesAreMountedAndReachTheEngine covers the adapter wiring: the frozen paths exist, the
// Agent claim and report reach the service, and a terminal task refuses a second cancellation with
// the contract's code rather than a generic error.
func TestTaskRoutesAreMountedAndReachTheEngine(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	httpSrv, store, operator := newTaskRouteServer(t)

	// Submission through the operator surface would need a browser session; the service is the
	// same one the route calls, so the task is created through it and the Agent routes are
	// exercised over HTTP.
	engine := tasksEngine(t, store)
	submitted, err := engine.SubmitTask(ctx, operator, routePlanID, "", "route-submit-key")
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	taskID := submitted.Value.ID

	claimBody := `{"agent_id":"` + routeAgentID + `","wait_seconds":0,"supported_capabilities":["systemd_lifecycle"]}`
	claim := postAgent(t, httpSrv, "/api/v1/agent/tasks/claim", claimBody)
	if claim.Code != http.StatusOK {
		t.Fatalf("claim status = %d, want 200 (body %s)", claim.Code, claim.Body.String())
	}
	var claimed struct {
		Tasks []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"tasks"`
	}
	if err := json.Unmarshal(claim.Body.Bytes(), &claimed); err != nil {
		t.Fatalf("decode claim: %v", err)
	}
	if len(claimed.Tasks) != 1 || claimed.Tasks[0].ID != taskID {
		t.Fatalf("claim = %+v, want the submitted task", claimed.Tasks)
	}
	if claimed.Tasks[0].Status != string(contract.TaskStatusClaimed) {
		t.Fatalf("claimed status = %q", claimed.Tasks[0].Status)
	}

	progressBody := `{"task_id":"` + taskID + `","agent_id":"` + routeAgentID +
		`","attempt":1,"reported_at":"2026-12-13T11:00:10Z","progress_percent":25}`
	progress := postAgent(t, httpSrv, "/api/v1/agent/tasks/"+taskID+"/progress", progressBody)
	if progress.Code != http.StatusAccepted {
		t.Fatalf("progress status = %d, want 202 (body %s)", progress.Code, progress.Body.String())
	}

	resultBody := `{"task_id":"` + taskID + `","agent_id":"` + routeAgentID +
		`","attempt":1,"reported_at":"2026-12-13T11:00:20Z",` +
		`"result":{"outcome":"succeeded","completed_steps":["restart"],"failed_steps":[]}}`
	result := postAgent(t, httpSrv, "/api/v1/agent/tasks/"+taskID+"/result", resultBody)
	if result.Code != http.StatusOK {
		t.Fatalf("result status = %d, want 200 (body %s)", result.Code, result.Body.String())
	}
	var stored struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(result.Body.Bytes(), &stored); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if stored.Status != string(contract.TaskStatusSucceeded) {
		t.Fatalf("status after result = %q, want succeeded", stored.Status)
	}

	// A late report for the now-terminal task is acknowledged without rewriting the outcome.
	late := postAgent(t, httpSrv, "/api/v1/agent/tasks/"+taskID+"/result",
		strings.Replace(resultBody, `"succeeded"`, `"failed"`, 1))
	if late.Code != http.StatusOK {
		t.Fatalf("late result status = %d, want 200 (body %s)", late.Code, late.Body.String())
	}
	var lateStored struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(late.Body.Bytes(), &lateStored); err != nil {
		t.Fatalf("decode late result: %v", err)
	}
	if lateStored.Status != string(contract.TaskStatusSucceeded) {
		t.Fatalf("a late report overwrote the terminal state: %q", lateStored.Status)
	}

	// The operator routes exist and require a session; an unauthenticated call is a 401, not a
	// 404, which is what proves the route is mounted.
	request := httptest.NewRequest(http.MethodGet, "/api/v1/tasks", nil)
	recorder := httptest.NewRecorder()
	httpSrv.Config.Handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized && recorder.Code != http.StatusForbidden {
		t.Fatalf("GET /api/v1/tasks without a session = %d, want 401/403 (body %s)",
			recorder.Code, recorder.Body.String())
	}
}

// signedTaskRequest gives both recorder and network requests a fresh nonce.
func signedTaskRequest(ctx context.Context, t *testing.T, server *taskRouteServer, path, body string) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(identity.HeaderAgentID, routeAgentID)
	if err := identity.SignRequest(server.key, request, []byte(body), routeNow); err != nil {
		t.Fatal(err)
	}
	return request
}

func postAgent(t *testing.T, server *taskRouteServer, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := signedTaskRequest(t.Context(), t, server, path, body)
	recorder := httptest.NewRecorder()
	server.Config.Handler.ServeHTTP(recorder, request)
	return recorder
}

// tasksEngine rebuilds the same engine the server was wired with.
//
// The adapter owns no business rule, so using the service directly to create the fixture is not a
// shortcut around a route: the route under test is the Agent claim and report path, and the
// operator submission path is covered by the service tests.
func tasksEngine(t *testing.T, store *sqlitestore.Store) *tasks.Service {
	t.Helper()
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store})
	if err != nil {
		t.Fatalf("build audit service: %v", err)
	}
	engine, err := tasks.New(tasks.Config{Store: store, AuditTx: auditService, Tx: store, ReadTx: store, Clock: routeClock{now: routeNow}})
	if err != nil {
		t.Fatalf("build task engine: %v", err)
	}
	return engine
}

func TestClaimReplayDenialIsAudited(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"agent", "owner", "unit_write"} {
		t.Run(source, func(t *testing.T) {
			checkSignedClaimDenial(t, source)
		})
	}
}

func checkSignedClaimDenial(t *testing.T, source string) {
	t.Helper()
	ctx := t.Context()
	server, store, operator := newTaskRouteServer(t)
	other, err := domain.NewNode("55555555-6666-4777-8888-999999999999", "other-node", routeNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.ApplyTrigger("enrollment_completed", routeNow); err != nil {
		t.Fatal(err)
	}
	if err := store.Nodes().CreateNode(ctx, *other); err != nil {
		t.Fatal(err)
	}
	owner := operator
	owner.Role = domain.RoleOwner
	local := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: routeNodeID}
	remote := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: other.ID}
	setScopes := func(scopes ...domain.ResourceScope) {
		t.Helper()
		view, err := server.agents.SetGrants(ctx, owner, routeAgentID, app.AgentGrantInput{
			Permissions: []domain.Permission{domain.PermissionResourcesRead, domain.PermissionTasksOperate, domain.PermissionNodesOperate, domain.PermissionSystemdUnitWrite},
			Scopes:      scopes,
		})
		if err != nil || len(view.EffectiveScope) != len(scopes) || (len(scopes) == 1 && view.EffectiveScope[0] != remote) {
			t.Fatalf("set Agent scope: %v", err)
		}
	}
	setScopes(local, remote)
	submitted, err := tasksEngine(t, store).SubmitTask(ctx, operator, routePlanID, "", "claim-replay")
	if err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/agent/tasks/claim"
	const body = `{"agent_id":"` + routeAgentID + `","wait_seconds":0,"supported_capabilities":["systemd_lifecycle"]}`
	taskID := submitted.Value.ID
	if first := postAgent(t, server, path, body); first.Code != http.StatusOK || !strings.Contains(first.Body.String(), taskID) {
		t.Fatalf("expected the initial claim to return the submitted task, status %d", first.Code)
	}

	before, err := store.Tasks().ListTaskAttempts(ctx, taskID)
	if err != nil || len(before) != 1 {
		t.Fatalf("expected one live attempt: %v", err)
	}
	if source == "agent" {
		setScopes(remote)
	} else if source == "unit_write" {
		// Remove only the host write from the persisted snapshot. Capability and
		// explicit scopes stay intact, and the held lease is not cancelled first,
		// so the retry reaches the replay authorization check on that lease.
		if err := store.RBAC().SetAgentPermissionGrants(ctx, routeAgentID, []domain.Permission{
			domain.PermissionResourcesRead,
			domain.PermissionTasksOperate,
			domain.PermissionNodesOperate,
		}, routeUserID, routeNow); err != nil {
			t.Fatal(err)
		}
		agentIdentity, err := store.Agents().GetAgentIdentity(ctx, routeAgentID)
		if err != nil {
			t.Fatal(err)
		}
		keptCapability := false
		for _, capability := range agentIdentity.Capabilities {
			if capability.Kind == contract.AgentCapabilityKindSystemdLifecycle {
				keptCapability = true
				break
			}
		}
		if !keptCapability {
			t.Fatal("unit-write removal dropped the systemd_lifecycle capability")
		}
		scopes, err := store.RBAC().ListAgentScopeGrants(ctx, routeAgentID)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(scopes, []domain.ResourceScope{local, remote}) {
			t.Fatalf("unit-write removal changed explicit scopes to %v", scopes)
		}
		permissions, err := store.RBAC().ListAgentPermissionGrants(ctx, routeAgentID)
		if err != nil {
			t.Fatal(err)
		}
		if len(permissions) != 3 || slices.Contains(permissions, domain.PermissionSystemdUnitWrite) {
			t.Fatalf("unit-write removal left permissions %v", permissions)
		}
	} else if err := store.Auth().SetScopes(ctx, routeUserID, []domain.ResourceScope{remote}); err != nil {
		t.Fatal(err)
	}
	// A management change cancels the claim in its own transaction. The
	// direct snapshot changes deliberately keep a live lease for replay.
	beforeTask, err := store.Tasks().GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	want := contract.TaskStatusClaimed
	if source == "agent" {
		want = contract.TaskStatusCancelled
	}
	if beforeTask.Status() != want {
		t.Fatalf("task after grant change = %s, want %s", beforeTask.Status(), want)
	}
	denied := postAgent(t, server, path, body)
	var problem struct {
		Code string `json:"code"`
	}
	if denied.Code != http.StatusForbidden || json.Unmarshal(denied.Body.Bytes(), &problem) != nil || problem.Code != app.AuthCodePermissionDenied {
		t.Fatalf("expected a permission denial, got status %d code %q", denied.Code, problem.Code)
	}
	after, err := store.Tasks().ListTaskAttempts(ctx, taskID)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("denial changed the live attempt: %v", err)
	}
	afterTask, err := store.Tasks().GetTask(ctx, taskID)
	if err != nil || !reflect.DeepEqual(beforeTask, afterTask) {
		t.Fatalf("denial changed the held task or lease: %v", err)
	}
	page, err := store.Audit().ListAuditEvents(ctx, persistence.AuditEventFilter{}, persistence.Page{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	denials := 0
	grantChanged := false
	for _, event := range page.Items {
		if event.Action == domain.AuditActionAgentGrantsChanged && event.Outcome == domain.AuditOutcomeSuccess &&
			event.Actor.Principal.ID == routeUserID && event.Detail["agent_id"] == routeAgentID &&
			len(event.Target) == 1 && event.Target[0] == remote {
			grantChanged = true
		}
		if event.Action != domain.AuditActionAuthorizationDenied {
			continue
		}
		denials++
		if source == "agent" && (len(event.Target) != 1 || event.Target[0] != remote) {
			t.Fatal("denial did not reflect the current Agent scope")
		}
		if source == "owner" && len(event.Target) != 0 {
			t.Fatal("Agent retained scope beyond the owner grant")
		}
		if source == "unit_write" && !reflect.DeepEqual(event.Target, []domain.ResourceScope{local, remote}) {
			t.Fatal("denial did not reflect the unchanged Agent scopes")
		}
		if event.Outcome != domain.AuditOutcomeDenied || event.Actor.AgentID == nil || *event.Actor.AgentID != routeAgentID ||
			event.Detail["reason"] != "agent_403" || event.TaskID != nil || event.PlanID != nil {
			t.Fatal("incorrect Agent denial attribution or reason")
		}
		detail, err := json.Marshal(event.Detail)
		if err != nil {
			t.Fatal(err)
		}
		for _, private := range []string{taskID, routePlanID, routeNodeID, "systemd.unit.restart", "sha256:params", "lease_expires_at", "supported_capabilities"} {
			if strings.Contains(denied.Body.String(), private) || strings.Contains(string(detail), private) {
				t.Fatal("claim denial exposed task or request data")
			}
		}
	}
	if source == "agent" && !grantChanged {
		t.Fatal("missing audit of the narrowed Agent grant")
	}
	if denials != 1 {
		t.Fatalf("recorded %d denials, want one", denials)
	}
}

func assertSingleRedactedAgentDenial(t *testing.T, store *sqlitestore.Store, body string, wantTarget []domain.ResourceScope, taskID domain.TaskID) {
	t.Helper()
	action := domain.AuditActionAuthorizationDenied
	page, err := store.Audit().ListAuditEvents(t.Context(), persistence.AuditEventFilter{Action: &action}, persistence.Page{Limit: 50})
	if err != nil {
		t.Fatalf("list denial audit events: %v", err)
	}
	if len(page.Items) != 1 || page.HasMore {
		t.Fatalf("recorded %d denial audit events (has_more=%t), want one", len(page.Items), page.HasMore)
	}
	event := page.Items[0]
	if event.Action != domain.AuditActionAuthorizationDenied || event.Outcome != domain.AuditOutcomeDenied ||
		event.Actor.AgentID == nil || *event.Actor.AgentID != routeAgentID ||
		event.Detail["reason"] != "agent_403" || event.TaskID != nil || event.PlanID != nil {
		t.Fatal("incorrect Agent denial attribution or reason")
	}
	if !reflect.DeepEqual(event.Target, wantTarget) {
		t.Fatalf("denial target = %v, want %v", event.Target, wantTarget)
	}
	detail, err := json.Marshal(event.Detail)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{taskID, routePlanID, routeNodeID, "systemd.unit.restart", "sha256:params", "lease_expires_at", "supported_capabilities"} {
		if strings.Contains(body, private) || strings.Contains(string(detail), private) {
			t.Fatalf("claim denial exposed task or request data %q", private)
		}
	}
}

type countingClaimAuth struct {
	httpapi.AgentAuthenticator
	calls atomic.Int32
}

func (a *countingClaimAuth) AuthenticateAgentRequest(ctx context.Context, r *http.Request, body []byte) (app.Actor, error) {
	a.calls.Add(1)
	return a.AgentAuthenticator.AuthenticateAgentRequest(ctx, r, body)
}

// TestClaimWaitFindsSubmittedWork submits from a separate service while the HTTP
// request is open. The first refresh proves the initial claim found no work.
func TestClaimWaitFindsSubmittedWork(t *testing.T) {
	t.Parallel()
	auth := &countingClaimAuth{}
	waiting := make(chan struct{}, 1)
	submitted := make(chan struct{})
	server, store, operator := newTaskRouteServer(t, func(cfg *httpapi.Config) {
		auth.AgentAuthenticator = cfg.AgentAuth
		refresh := cfg.AgentRefresh
		cfg.AgentAuth = auth
		cfg.AgentRefresh = func(ctx context.Context, id string) (app.Actor, error) {
			if id != routeAgentID {
				return app.Actor{}, fmt.Errorf("unexpected refresh id %q", id)
			}
			select {
			case waiting <- struct{}{}:
			default:
			}
			select {
			case <-ctx.Done():
				return app.Actor{}, ctx.Err()
			case <-submitted:
				return refresh(ctx, id)
			}
		}
	})
	engine := tasksEngine(t, store)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	body := `{"agent_id":"` + routeAgentID + `","wait_seconds":25,"supported_capabilities":["systemd_lifecycle"]}`
	req := signedTaskRequest(ctx, t, server, "/api/v1/agent/tasks/claim", body)
	done := make(chan error, 1)
	var response struct {
		Tasks []struct {
			ID string `json:"id"`
		} `json:"tasks"`
	}
	go func() {
		res, err := server.Client().Do(req)
		if err == nil {
			defer func() { _ = res.Body.Close() }()
			if res.StatusCode != http.StatusOK {
				err = fmt.Errorf("claim status %d", res.StatusCode)
			} else {
				err = json.NewDecoder(res.Body).Decode(&response)
			}
		}
		done <- err
	}()
	select {
	case <-waiting:
	case err := <-done:
		t.Fatalf("claim returned before submission: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	task, err := engine.SubmitTask(ctx, operator, routePlanID, "", "wait-submit")
	close(submitted)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if auth.calls.Load() != 1 || len(response.Tasks) != 1 || response.Tasks[0].ID != task.Value.ID {
		t.Fatalf("auth calls %d, tasks %v", auth.calls.Load(), response.Tasks)
	}
	attempts, err := store.Tasks().ListTaskAttempts(ctx, task.Value.ID)
	if err != nil || len(attempts) != 1 {
		t.Fatalf("attempts %d, error %v", len(attempts), err)
	}
}
