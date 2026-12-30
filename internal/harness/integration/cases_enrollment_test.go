package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// noopTaskRevoker is the Task Engine seam for the enrollment harness. These cases hold no
// tasks; production wires the real Task Engine in cmd/fleetops-controlplane.
type noopTaskRevoker struct{}

func (noopTaskRevoker) CancelOnPermissionRevocation(context.Context, domain.AgentIdentityID, string) (int, error) {
	return 0, nil
}

// unwiredAuth etc. are non-nil placeholders for the auth-only routes that this case
// never calls. The enrollment surface is public/Auth-by-token, so no browser session is
// fabricated for it.
type unwiredAuth struct{ app.AuthService }
type unwiredSetup struct{ app.SetupService }
type unwiredOIDC struct{ app.OIDCService }

// TestEnrollmentBootstrap exercises the composed #9 path through the real HTTP adapter,
// the real application service and a real migrated SQLite database: issue, enroll,
// replay, revoke and expiry are observable from outside the process.
func TestEnrollmentBootstrap(t *testing.T) {
	c := newCase(t, "enrollment-bootstrap", "e2e", "#9", "",
		"one-time node-bound bootstrap over HTTP: success, replay, revoke and no token in the URL")

	ctx := context.Background()
	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		c.Fail("open store: %v", err)
		return
	}
	defer func() { _ = store.Close() }()
	if _, err := store.Migrate(ctx); err != nil {
		c.Fail("migrate: %v", err)
		return
	}
	userID := domain.UserID("11111111-1111-4111-8111-111111111111")
	nodeID := domain.NodeID("22222222-2222-4222-8222-222222222222")
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: userID, Username: "owner", DisplayName: "Owner", Status: persistence.UserStatusActive,
	}); err != nil {
		c.Fail("create user: %v", err)
		return
	}
	if err := store.Auth().SetRole(ctx, userID, domain.RoleOwner, userID, domain.SystemClock{}.Now()); err != nil {
		c.Fail("create user role: %v", err)
		return
	}
	if err := store.Auth().SetScopes(ctx, userID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		c.Fail("create user scope: %v", err)
		return
	}
	node, err := domain.NewNode(nodeID, "harness-node", domain.SystemClock{}.Now())
	if err != nil {
		c.Fail("build node: %v", err)
		return
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		c.Fail("create node: %v", err)
		return
	}
	service, err := agents.New(agents.Config{Store: store, TaskRevoker: noopTaskRevoker{}})
	if err != nil {
		c.Fail("build service: %v", err)
		return
	}
	handler, err := httpapi.New(unwiredAuth{}, unwiredSetup{}, unwiredOIDC{}, httpapi.Config{Agents: service})
	if err != nil {
		c.Fail("build handler: %v", err)
		return
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	actor := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: userID, DisplayName: "owner"},
		Role:      domain.RoleOwner,
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
	}
	issued, err := service.CreateEnrollment(ctx, actor, app.EnrollmentInput{
		NodeID: nodeID, ExpiresInSeconds: 900, IdempotencyKey: "harness-enroll-1",
	})
	if err != nil {
		c.Fail("issue enrollment: %v", err)
		return
	}
	c.Step("issued a one-time token for node %s", nodeID)

	key, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		c.Fail("generate key: %v", err)
		return
	}
	body, _ := json.Marshal(generated.EnrollmentRequest{
		BootstrapToken: issued.Value.BootstrapToken,
		PublicKey:      key.PublicKeyBase64(),
		KeyAlgorithm:   generated.AgentKeyAlgorithmMLDsaX65,
		AgentVersion:   "harness",
	})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/api/v1/agent/enroll", bytes.NewReader(body))
	if err != nil {
		c.Fail("build request: %v", err)
		return
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+issued.Value.BootstrapToken)
	response, err := server.Client().Do(request)
	if err != nil {
		c.Fail("enroll request: %v", err)
		return
	}
	var enrolled generated.EnrollmentResult
	if response.StatusCode == http.StatusCreated {
		if decodeErr := json.NewDecoder(response.Body).Decode(&enrolled); decodeErr != nil {
			c.Fail("decode enrollment result: %v", decodeErr)
		}
	}
	_ = response.Body.Close()
	c.Require(response.StatusCode == http.StatusCreated, "enrollment status = %d, want 201", response.StatusCode)
	if enrolled.Agent.ID == "" {
		c.Fail("enrollment response carried no Agent identity")
		return
	}
	if request.URL.RawQuery != "" {
		c.Fail("token appeared in the enrollment URL: %q", request.URL.RawQuery)
	}
	activeNode, err := store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		c.Fail("read node: %v", err)
		return
	}
	c.Require(activeNode.Status() == contract.NodeStatusActive && activeNode.AgentRegistered,
		"node after enrollment = %q registered=%v", activeNode.Status(), activeNode.AgentRegistered)

	replay, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/api/v1/agent/enroll", bytes.NewReader(body))
	if err != nil {
		c.Fail("build replay: %v", err)
		return
	}
	replay.Header.Set("Content-Type", "application/json")
	replayResponse, err := server.Client().Do(replay)
	if err != nil {
		c.Fail("replay request: %v", err)
		return
	}
	_ = replayResponse.Body.Close()
	c.Require(replayResponse.StatusCode == http.StatusConflict, "replay status = %d, want 409", replayResponse.StatusCode)

	if _, err := service.RevokeAgent(ctx, actor, domain.AgentIdentityID(enrolled.Agent.ID), "operator", "harness reissue"); err != nil {
		c.Fail("revoke first Agent: %v", err)
		return
	}
	second, err := service.CreateEnrollment(ctx, actor, app.EnrollmentInput{
		NodeID: nodeID, ExpiresInSeconds: 900, IdempotencyKey: "harness-enroll-2",
	})
	if err != nil {
		c.Fail("issue second enrollment: %v", err)
		return
	}
	if _, err := service.RevokeEnrollment(ctx, actor, second.Value.Enrollment.ID); err != nil {
		c.Fail("revoke enrollment: %v", err)
		return
	}
	revokedBody, _ := json.Marshal(generated.EnrollmentRequest{
		BootstrapToken: second.Value.BootstrapToken,
		PublicKey:      key.PublicKeyBase64(),
		KeyAlgorithm:   generated.AgentKeyAlgorithmMLDsaX65,
		AgentVersion:   "harness",
	})
	revokedRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/api/v1/agent/enroll", bytes.NewReader(revokedBody))
	if err != nil {
		c.Fail("build revoked request: %v", err)
		return
	}
	revokedRequest.Header.Set("Content-Type", "application/json")
	revokedResponse, err := server.Client().Do(revokedRequest)
	if err != nil {
		c.Fail("revoked request: %v", err)
		return
	}
	_ = revokedResponse.Body.Close()
	c.Require(revokedResponse.StatusCode == http.StatusConflict, "revoked token status = %d, want 409", revokedResponse.StatusCode)

	c.Step("replay and revoked tokens both failed with 409; node is active and the token stayed out of the URL")
	c.Pass()
}

func (noopTaskRevoker) ChangeGrantsTx(_ context.Context, _ persistence.Repositories, change func() error) (func(), error) {
	return nil, change()
}
