package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func TestStepUpApprovalSession(t *testing.T) {
	for _, method := range []generated.MFAMethod{generated.MFAMethodTOTP, generated.MFAMethodRecoveryCode} {
		t.Run(string(method), func(t *testing.T) {
			checkApprovalSession(t, method)
		})
	}
}

func checkApprovalSession(t *testing.T, method generated.MFAMethod) {
	t.Helper()
	ctx := context.Background()
	clock := &fakeClock{now: time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)}
	store, engine := newApprovalEngine(t, clock)
	service, err := authsvc.New(store, authsvc.Config{
		Clock:  clock,
		Hasher: auth.PasswordHasher{Memory: 64, Time: 1, Threads: 1, KeyLen: 16, SaltLen: 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	serverFor := func(identity app.AuthService) *httpapi.Server {
		t.Helper()
		server, err := httpapi.New(identity, service, service, httpapi.Config{
			PublicOrigin: testOrigin, Plans: engine, Tasks: engine, Denials: service,
		})
		if err != nil {
			t.Fatal(err)
		}
		return server
	}
	server := serverFor(service)
	owner := setupOwnerHTTPWithMethod(t, server, service, clock, method)
	cookies := map[string]string{"fleetops_session": owner.sessionCookie}
	actx, err := service.Authenticate(ctx, owner.sessionCookie, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	create := func(pkg string) generated.Plan {
		t.Helper()
		body := json.RawMessage(`{"task_type":"package.update","targets":[{"scope_type":"node","scope_id":"` + routeNodeID +
			`"}],"steps":[{"step_id":"update","operation":"package.update","parameters":{"package":"` + pkg + `"}}]}`)
		result := doRequest(t, server, http.MethodPost, "/api/v1/plans", body, cookies, testOrigin, owner.csrf)
		if result.status != http.StatusCreated {
			t.Fatalf("create plan status = %d", result.status)
		}
		return decodeResponse[generated.Plan](t, result)
	}
	plan := create("nginx")
	decide := func(handler *httpapi.Server, decision, claim, csrf string) httpResult {
		body := map[string]string{"decision": decision, "expected_fingerprint": plan.Fingerprint}
		if claim != "" {
			body["step_up_method"] = claim
		}
		return doRequest(t, handler, http.MethodPost, "/api/v1/plans/"+string(plan.ID)+"/approval",
			body, cookies, testOrigin, csrf)
	}
	pending := func() {
		t.Helper()
		p, err := store.Plans().GetPlan(ctx, string(plan.ID))
		if err != nil || p.Status != contract.PlanStatusProposed {
			t.Fatalf("plan changed after refusal: %s, %v", p.Status, err)
		}
		a, err := store.Plans().GetApprovalForPlan(ctx, string(plan.ID))
		if err != nil || a.Status != contract.ApprovalStatusPending || a.StepUp != nil || a.DecidedBy != nil {
			t.Fatalf("approval changed after refusal: %s, %v", a.Status, err)
		}
	}
	denials := func() int {
		t.Helper()
		action := domain.AuditActionAuthorizationDenied
		events, err := store.Audit().ListAuditEvents(ctx, persistence.AuditEventFilter{Action: &action}, persistence.Page{Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		return len(events.Items)
	}
	refuse := func(handler *httpapi.Server, decision, claim string) {
		t.Helper()
		before := denials()
		result := decide(handler, decision, claim, owner.csrf)
		if result.status != http.StatusForbidden || problemCode(t, result) != app.AuthCodeStepUpRequired {
			t.Fatalf("%s with claim %q: status %d, want step-up refusal", decision, claim, result.status)
		}
		if denials() != before+1 {
			t.Fatal("missing or duplicate denial event")
		}
		pending()
	}
	if result := decide(server, "approve", string(method), ""); result.status != http.StatusForbidden {
		t.Fatalf("missing CSRF status = %d", result.status)
	}
	pending()
	for _, decision := range []string{"approve", "reject"} {
		for _, claim := range []string{"", "unknown", "webauthn", "totp", "recovery_code"} {
			if claim != string(method) {
				refuse(server, decision, claim)
			}
		}
	}
	// Only inject snapshots that normal login cannot issue, including a legacy
	// or generic IdP session with a timestamp but no verified local method.
	for _, alter := range []func(*domain.Session){
		func(s *domain.Session) { s.MFAMethod = "" },
		func(s *domain.Session) { s.UserID = "different-user" },
		func(s *domain.Session) { s.ID = "" },
		func(s *domain.Session) { s.MFAAt = time.Time{} },
		func(s *domain.Session) { s.MFAAt = clock.Now().Add(time.Second) },
	} {
		snapshot := actx
		alter(&snapshot.Session)
		refuse(serverFor(planRouteAuth{ctx: snapshot}), "reject", string(method))
	}
	for _, decision := range []string{"approve", "reject"} {
		if decision == "approve" {
			clock.Advance(4 * time.Minute)
		}
		want := contract.ApprovalStatusGranted
		if decision == "reject" {
			plan = create("curl")
			want = contract.ApprovalStatusRejected
		}
		if result := decide(server, decision, string(method), owner.csrf); result.status != http.StatusOK {
			t.Fatalf("%s status = %d", decision, result.status)
		}
		a, err := store.Plans().GetApprovalForPlan(ctx, string(plan.ID))
		if err != nil || a.Status != want || a.StepUp == nil || string(a.StepUp.Method) != string(method) ||
			!a.StepUp.SatisfiedAt.Equal(actx.Session.MFAAt) {
			t.Fatalf("%s did not persist session evidence: %s, %v", decision, a.Status, err)
		}
	}
	plan = create("git")
	clock.Advance(time.Minute)
	refuse(server, "approve", string(method))
	if err := store.Auth().RevokeSession(ctx, actx.Session.ID, "logout", clock.Now()); err != nil {
		t.Fatal(err)
	}
	result := decide(server, "reject", string(method), owner.csrf)
	if result.status != http.StatusUnauthorized || problemCode(t, result) != app.AuthCodeSessionExpired {
		t.Fatalf("revoked session status = %d", result.status)
	}
	pending()
}
