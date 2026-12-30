package authsvc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

func TestOIDCApprovalRehearsal(t *testing.T) {
	ctx := context.Background()
	mock := newMockOIDC(t)
	service, store, clock := newServiceWithConfig(t, func(cfg *authsvc.Config) {
		cfg.OIDC = auth.OIDCClient{AllowInsecureHTTP: true, HTTPClient: mock.server.Client()}
	})
	_, secret := setupOwner(t, service, clock)
	owner := contextFor(loginWithTOTP(t, service, clock, secret))
	provider := createMockProvider(t, service, owner, mock)
	state := mock.begin(t, service, provider.ID, ownerPassword, &owner)
	if link, err := mock.complete(service, state); err != nil || !link.Linked {
		t.Fatalf("link: %v", err)
	}
	state = mock.begin(t, service, provider.ID, "", nil)
	login, err := mock.complete(service, state)
	if err != nil || login.Session == nil || login.Session.Session.MFAMethod != "" {
		t.Fatalf("expected provider session without a local method: %v", err)
	}

	const nodeID = "315492d8-370c-466b-a332-1cf202a98080"
	node, err := domain.NewNode(nodeID, "approval-node", clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := node.ApplyTrigger("enrollment_completed", clock.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatal(err)
	}
	recorder, err := audit.New(audit.Config{Store: store, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := tasks.New(tasks.Config{Store: store, AuditTx: recorder, Clock: clock, Tx: store, ReadTx: store})
	if err != nil {
		t.Fatal(err)
	}
	server, err := httpapi.New(service, service, service, httpapi.Config{
		PublicOrigin: testOrigin, Plans: engine, Tasks: engine, Denials: service,
	})
	if err != nil {
		t.Fatal(err)
	}
	post := func(session *app.SessionResult, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, testOrigin+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", testOrigin)
		req.Header.Set("X-CSRF-Token", session.CSRFToken)
		req.AddCookie(&http.Cookie{Name: "fleetops_session", Value: session.SessionToken})
		response := httptest.NewRecorder()
		server.ServeHTTP(response, req)
		return response
	}
	created := post(login.Session, "/api/v1/plans", `{"task_type":"package.update","targets":[{"scope_type":"node","scope_id":"`+nodeID+
		`"}],"steps":[{"step_id":"update","operation":"package.update","parameters":{"package":"nginx"}}]}`)
	var plan generated.Plan
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &plan) != nil || plan.ID == "" {
		t.Fatalf("create plan status %d", created.Code)
	}
	path := "/api/v1/plans/" + string(plan.ID) + "/approval"
	body := `{"decision":"approve","step_up_method":"totp","expected_fingerprint":"` + plan.Fingerprint + `"}`
	refuse := func() {
		t.Helper()
		response := post(login.Session, path, body)
		var problem generated.Problem
		if response.Code != http.StatusForbidden || json.Unmarshal(response.Body.Bytes(), &problem) != nil ||
			string(problem.Code) != app.AuthCodeStepUpRequired {
			t.Fatalf("expected step-up refusal, got %d %s", response.Code, problem.Code)
		}
		pending, err := store.Plans().GetApprovalForPlan(ctx, string(plan.ID))
		if err != nil || pending.Status != contract.ApprovalStatusPending || pending.StepUp != nil || pending.DecidedBy != nil {
			t.Fatalf("approval changed after refusal: %v", err)
		}
	}
	refuse()
	settings := providerInput(provider)
	settings.TrustIDPMFA = false
	if _, err := service.UpdateProvider(ctx, owner, provider.ID, settings); err != nil {
		t.Fatal(err)
	}
	refuse()
	state = mock.begin(t, service, provider.ID, "", nil)
	next, err := mock.complete(service, state)
	if err != nil || next.MFAPending == nil || next.Session != nil {
		t.Fatalf("expected local MFA after trust removal: %v", err)
	}
	clock.Advance(30 * time.Second)
	code, err := auth.TOTPCode(secret, auth.TOTPStep(clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	local, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
		ChallengeID: next.MFAPending.ChallengeID, Binding: next.MFAPending.ChallengeID,
		Method: domain.MFAMethodTOTP, Code: code, Origin: testOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	if response := post(&local, path, body); response.Code != http.StatusOK {
		t.Fatalf("approval after local verification: %d", response.Code)
	}
	approved, err := store.Plans().GetApprovalForPlan(ctx, string(plan.ID))
	if err != nil || approved.Status != contract.ApprovalStatusGranted || approved.StepUp == nil ||
		string(approved.StepUp.Method) != "totp" || !approved.StepUp.SatisfiedAt.Equal(clock.Now()) {
		t.Fatalf("missing persisted local approval evidence: %v", err)
	}
}
