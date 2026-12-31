package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// planRouteAuth is a browser-session double for the plan routes.
//
// The real session, CSRF and origin checks are covered by the auth job; this test is about
// whether the frozen plan paths exist, decode the contract shape and reach the real service.
type planRouteAuth struct {
	app.AuthService
	ctx app.AuthContext
}

// Authenticate returns the fixed session for any presented cookie.
func (a planRouteAuth) Authenticate(context.Context, string, string) (app.AuthContext, error) {
	return a.ctx, nil
}

// CheckCSRF accepts the test's header. CSRF rejection is covered by the auth job.
func (a planRouteAuth) CheckCSRF(context.Context, app.AuthContext, string) error {
	return nil
}

// newPlanRouteServer wires the real plan service and SQLite store behind the real adapter.
func newPlanRouteServer(t *testing.T) (*httptest.Server, app.AuthContext) {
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
	now := time.Now().UTC().Truncate(time.Second)
	// The submission precheck resolves every plan target. Seed the route's node as an enrolled,
	// active node so the test exercises the real path instead of a missing-target refusal.
	node, err := domain.NewNode(routeNodeID, "plan-route-node", now)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := node.ApplyTrigger("enrollment_completed", now); err != nil {
		t.Fatalf("activate node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	actx := app.AuthContext{
		User: domain.User{
			ID:       routeUserID,
			Username: "plan-route-owner",
			Role:     domain.RoleOwner,
			Scopes:   []domain.ResourceScope{domain.InstanceScope()},
			Status:   domain.UserStatusActive,
		},
		Session: domain.Session{
			ID:            "session-plan-route",
			UserID:        routeUserID,
			MFAAt:         now,
			MFAMethod:     domain.MFAMethodTOTP,
			IdleExpiresAt: now.Add(time.Hour),
		},
		EffectiveScopes: []domain.ResourceScope{domain.InstanceScope()},
	}
	seedRouteOwner(t, store, actx.User, now)
	seedRouteSystemdUnit(t, store, now)
	engine, err := tasks.New(tasks.Config{
		Store: store, AuditTx: mustAudit(t, store), Tx: store, ReadTx: store, Clock: routeClock{now: now},
	})
	if err != nil {
		t.Fatalf("build task engine: %v", err)
	}
	handler, err := httpapi.New(planRouteAuth{ctx: actx}, routeSetup{}, routeOIDC{}, httpapi.Config{
		Plans: engine, Tasks: engine,
	})
	if err != nil {
		t.Fatalf("build HTTP server: %v", err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server, actx
}

// routeSystemdUnitID is the observed unit target used by the controlled plan fixtures.
func routeSystemdUnitID() domain.ResourceID {
	return resourceid.Unit(routeNodeID, "nginx.service")
}

// seedRouteSystemdUnit records a real observed unit for the controlled plan routes.
func seedRouteSystemdUnit(t *testing.T, store *sqlitestore.Store, now time.Time) {
	t.Helper()
	ctx := context.Background()
	identity, err := domain.NewAgentIdentity(routeAgentID, routeNodeID, "plan-route-agent-key",
		contract.AgentKeyAlgorithmMLDsaX65, now)
	if err != nil {
		t.Fatalf("build route Agent: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", now); err != nil {
		t.Fatalf("activate route Agent: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, routeUserID); err != nil {
		t.Fatalf("create route Agent: %v", err)
	}
	nodeID := domain.NodeID(routeNodeID)
	report := domain.InventoryReport{
		BatchID:     "plan-route-inventory",
		NodeID:      routeNodeID,
		AgentID:     routeAgentID,
		CollectedAt: now,
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources: []domain.Resource{{
			ID:          routeSystemdUnitID(),
			Kind:        contract.ResourceKindSystemdUnit,
			NodeID:      &nodeID,
			DisplayName: "nginx.service",
			Visibility:  contract.ResourceVisibilityActive,
			Provenance: domain.ResourceProvenance{
				Source:     contract.RelationshipSourceAgentDiscovery,
				ObservedAt: now,
			},
		}},
	}
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, report, now, domain.RelationshipPolicy{}); err != nil {
		t.Fatalf("seed route inventory: %v", err)
	}
}

// Task submission rechecks the authenticated account in its write transaction.
func seedRouteOwner(t *testing.T, store *sqlitestore.Store, owner domain.User, now time.Time) {
	t.Helper()
	if err := store.Users().CreateUser(t.Context(), persistence.UserAccount{
		ID: owner.ID, Username: owner.Username, DisplayName: "Plan route owner",
		Status: persistence.UserStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create plan owner: %v", err)
	}
	if err := store.Auth().SetRole(t.Context(), owner.ID, owner.Role, owner.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := store.Auth().SetScopes(t.Context(), owner.ID, owner.Scopes); err != nil {
		t.Fatal(err)
	}
}

func mustAudit(t *testing.T, store *sqlitestore.Store) *controlplaneaudit.Service {
	t.Helper()
	service, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store})
	if err != nil {
		t.Fatalf("build audit service: %v", err)
	}
	return service
}

// TestPlanRoutesCreateApproveAndSubmit drives the full frozen REST surface.
func TestPlanRoutesCreateApproveAndSubmit(t *testing.T) {
	t.Parallel()
	server, _ := newPlanRouteServer(t)
	unitID := routeSystemdUnitID()

	createBody := `{"task_type":"systemd.unit.restart","targets":[` +
		`{"scope_type":"node","scope_id":"` + routeNodeID + `"},` +
		`{"scope_type":"resource","scope_id":"` + string(unitID) + `"}],` +
		`"steps":[{"step_id":"restart","operation":"systemd.unit.restart",` +
		`"parameters":{"resource_id":"` + string(unitID) + `"}}]}`
	create := planRequest(t, server, "/api/v1/plans", createBody, "")
	if create.Code != http.StatusCreated {
		t.Fatalf("create status = %d, want 201 (body %s)", create.Code, create.Body.String())
	}
	var plan struct {
		ID          string `json:"id"`
		Status      string `json:"status"`
		Risk        string `json:"risk"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.Unmarshal(create.Body.Bytes(), &plan); err != nil {
		t.Fatalf("decode plan: %v", err)
	}
	if plan.Status != string(contract.PlanStatusProposed) || plan.Risk != string(contract.RiskLevelMedium) {
		t.Fatalf("plan = %+v, want a proposed approval-required plan", plan)
	}
	if plan.Fingerprint == "" {
		t.Fatalf("plan has no fingerprint")
	}

	decisionBody := `{"decision":"approve","step_up_method":"totp","expected_fingerprint":"` +
		plan.Fingerprint + `","reason":"window confirmed"}`
	decide := planRequest(t, server, "/api/v1/plans/"+plan.ID+"/approval", decisionBody, "csrf")
	if decide.Code != http.StatusOK {
		t.Fatalf("decision status = %d, want 200 (body %s)", decide.Code, decide.Body.String())
	}
	var approval struct {
		Status          string `json:"status"`
		PlanFingerprint string `json:"plan_fingerprint"`
		SelfApproved    *bool  `json:"self_approved"`
	}
	if err := json.Unmarshal(decide.Body.Bytes(), &approval); err != nil {
		t.Fatalf("decode approval: %v", err)
	}
	if approval.Status != string(contract.ApprovalStatusGranted) {
		t.Fatalf("approval status = %q, want granted", approval.Status)
	}
	if approval.PlanFingerprint != plan.Fingerprint {
		t.Fatalf("approval fingerprint = %q, want %q", approval.PlanFingerprint, plan.Fingerprint)
	}
	if approval.SelfApproved == nil || !*approval.SelfApproved {
		t.Fatalf("a same-account approval must be marked self_approved")
	}

	read := planRequest(t, server, "/api/v1/plans/"+plan.ID, "", "")
	if read.Code != http.StatusOK {
		t.Fatalf("read status = %d, want 200 (body %s)", read.Code, read.Body.String())
	}

	submitBody := `{"plan_id":"` + plan.ID + `","plan_fingerprint":"` + plan.Fingerprint + `"}`
	submit := planRequest(t, server, "/api/v1/tasks", submitBody, "csrf")
	if submit.Code != http.StatusCreated {
		t.Fatalf("submit status = %d, want 201 (body %s)", submit.Code, submit.Body.String())
	}
}

// planRequest sends one request through the real handler with the session cookie and optional
// CSRF header.
func planRequest(t *testing.T, server *httptest.Server, path, body, csrf string) *httptest.ResponseRecorder {
	t.Helper()
	method := http.MethodPost
	if body == "" {
		method = http.MethodGet
	}
	request, err := http.NewRequest(method, path, bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: "fleetops_session", Value: "test-session"})
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	recorder := httptest.NewRecorder()
	server.Config.Handler.ServeHTTP(recorder, request)
	return recorder
}
