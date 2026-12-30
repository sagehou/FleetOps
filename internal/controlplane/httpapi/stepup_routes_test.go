package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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

// Issue #43 through the frozen REST surface: an expired step-up refusal is a 403 problem AND a
// chained `authz.denied` audit event. The route is the ordinary approval + submission pair; no
// new path is invented for the check.

// stepUpClock is a mutable clock so the test can leave the step-up window without leaving the
// approval window.
type stepUpClock struct {
	now time.Time
}

func (c *stepUpClock) Now() time.Time { return c.now }

func newApprovalEngine(t *testing.T, clock domain.Clock) (*sqlitestore.Store, *tasks.Service) {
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
	now := clock.Now()
	node, err := domain.NewNode(routeNodeID, "stepup-route-node", now)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := node.ApplyTrigger("enrollment_completed", now); err != nil {
		t.Fatalf("activate node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: clock})
	if err != nil {
		t.Fatalf("build audit service: %v", err)
	}
	engine, err := tasks.New(tasks.Config{
		Store: store, AuditTx: auditService, Tx: store, ReadTx: store, Clock: clock,
	})
	if err != nil {
		t.Fatalf("build task engine: %v", err)
	}
	return store, engine
}

// newStepUpRouteServer wires the real plan/task services behind the real adapter with a movable
// clock and a real denial recorder.
func newStepUpRouteServer(t *testing.T) (*httptest.Server, *sqlitestore.Store, *stepUpClock) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	clock := &stepUpClock{now: now}
	store, engine := newApprovalEngine(t, clock)
	authService, err := authsvc.New(store, authsvc.Config{Clock: clock})
	if err != nil {
		t.Fatalf("build auth service: %v", err)
	}
	actx := app.AuthContext{
		User: domain.User{
			ID:       routeUserID,
			Username: "stepup-route-owner",
			Role:     domain.RoleOwner,
			Scopes:   []domain.ResourceScope{domain.InstanceScope()},
			Status:   domain.UserStatusActive,
		},
		Session: domain.Session{
			ID:            "session-stepup-route",
			UserID:        routeUserID,
			MFAAt:         now,
			MFAMethod:     domain.MFAMethodTOTP,
			IdleExpiresAt: now.Add(time.Hour),
		},
		EffectiveScopes: []domain.ResourceScope{domain.InstanceScope()},
	}
	seedRouteOwner(t, store, actx.User, now)
	handler, err := httpapi.New(planRouteAuth{ctx: actx}, routeSetup{}, routeOIDC{}, httpapi.Config{
		Plans: engine, Tasks: engine, Denials: authService,
	})
	if err != nil {
		t.Fatalf("build HTTP server: %v", err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server, store, clock
}

// TestStepUpRefusalIsForbiddenAndAudited drives the full REST path and asserts the denial chain.
func TestStepUpRefusalIsForbiddenAndAudited(t *testing.T) {
	t.Parallel()
	server, store, clock := newStepUpRouteServer(t)

	createBody := `{"task_type":"package.update","targets":[{"scope_type":"node","scope_id":"` + routeNodeID +
		`"}],"steps":[{"step_id":"update","operation":"package.update","parameters":{"package":"nginx"}}]}`
	create := planRequest(t, server, "/api/v1/plans", createBody, "")
	if create.Code != http.StatusCreated {
		t.Fatalf("create status = %d, want 201 (body %s)", create.Code, create.Body.String())
	}
	var plan struct {
		ID          string `json:"id"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.Unmarshal(create.Body.Bytes(), &plan); err != nil {
		t.Fatalf("decode plan: %v", err)
	}
	decisionBody := `{"decision":"approve","step_up_method":"totp","expected_fingerprint":"` + plan.Fingerprint + `"}`
	verifiedAt := clock.now
	decidedAt := verifiedAt.Add(4 * time.Minute)
	expiresAt := verifiedAt.Add(5 * time.Minute)
	for _, at := range []time.Time{decidedAt, expiresAt.Add(-time.Second)} {
		clock.now = at
		decide := planRequest(t, server, "/api/v1/plans/"+plan.ID+"/approval", decisionBody, "csrf")
		if decide.Code != http.StatusOK {
			t.Fatalf("decision status = %d, want 200 (body %s)", decide.Code, decide.Body.String())
		}
		var approval generated.Approval
		if err := json.Unmarshal(decide.Body.Bytes(), &approval); err != nil {
			t.Fatalf("decode approval: %v", err)
		}
		if approval.DecidedAt == nil || !approval.DecidedAt.Equal(decidedAt) ||
			approval.StepUp == nil || !approval.StepUp.SatisfiedAt.Equal(verifiedAt) ||
			approval.StepUp.ValidUntil == nil || !approval.StepUp.ValidUntil.Equal(expiresAt) {
			t.Fatalf("decision at %v changed verification or approval times: %s", at, decide.Body.String())
		}
	}

	// The retry one second ago did not buy another five minutes.
	clock.now = expiresAt
	submitBody := `{"plan_id":"` + plan.ID + `","plan_fingerprint":"` + plan.Fingerprint + `"}`
	submit := planRequest(t, server, "/api/v1/tasks", submitBody, "csrf")
	if submit.Code != http.StatusForbidden {
		t.Fatalf("submit status = %d, want 403 (body %s)", submit.Code, submit.Body.String())
	}
	var problem struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(submit.Body.Bytes(), &problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem.Code != string(contract.ErrorCodeStepUpRequired) {
		t.Fatalf("problem code = %q, want step_up_required", problem.Code)
	}

	action := domain.AuditActionAuthorizationDenied
	events, err := store.Audit().ListAuditEvents(context.Background(),
		persistence.AuditEventFilter{Action: &action}, persistence.Page{Limit: 20})
	if err != nil {
		t.Fatalf("list denial audit events: %v", err)
	}
	if len(events.Items) == 0 {
		t.Fatal("the 403 step-up refusal did not append an authz.denied event")
	}
	if events.Items[0].Outcome != contract.AuditOutcomeDenied {
		t.Fatalf("denial outcome = %q, want denied", events.Items[0].Outcome)
	}
}
