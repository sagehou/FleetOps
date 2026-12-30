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

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	controlplaneagents "github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

const capabilityRouteUser = "aaaaaaaa-1111-4111-8111-111111111111"
const capabilityRouteNode = "bbbbbbbb-2222-4222-8222-222222222222"
const capabilityRouteAgent = "cccccccc-3333-4333-8333-333333333333"

// TestAgentCapabilityGrantRouteGrantsAndAudits proves the product can actually enable a lifecycle
// capability through REST, not only through an internal service call.
func TestAgentCapabilityGrantRouteGrantsAndAudits(t *testing.T) {
	t.Parallel()
	server, store := newCapabilityRouteServer(t, domain.RoleOwner)
	body := `{"capabilities":[{"kind":"inventory"},{"kind":"systemd_lifecycle"}]}`
	request, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/agents/"+capabilityRouteAgent+"/capabilities", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: "fleetops_session", Value: "test-session"})
	request.Header.Set("X-CSRF-Token", "csrf")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("grant request: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}
	var view generated.AgentCapabilityList
	if err := json.NewDecoder(response.Body).Decode(&view); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	found := false
	for _, capability := range view.Capabilities {
		if capability.Kind == generated.AgentCapabilityKindSystemdLifecycle {
			found = true
		}
	}
	if !found {
		t.Fatalf("response capabilities = %+v, want systemd_lifecycle", view.Capabilities)
	}
	stored, err := store.Agents().GetAgentIdentity(context.Background(), capabilityRouteAgent)
	if err != nil {
		t.Fatalf("read stored agent: %v", err)
	}
	found = false
	for _, capability := range stored.Capabilities {
		if capability.Kind == contract.AgentCapabilityKindSystemdLifecycle {
			found = true
		}
	}
	if !found {
		t.Fatalf("stored capabilities = %+v, want systemd_lifecycle", stored.Capabilities)
	}
	action := domain.AuditActionAgentGrantsChanged
	events, err := store.Audit().ListAuditEvents(context.Background(), persistence.AuditEventFilter{
		Action: &action,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if len(events.Items) == 0 {
		t.Fatal("the capability grant is not in the audit chain")
	}
}

// TestAgentCapabilityGrantRouteRefusesAViewer keeps the new route behind the existing RBAC.
func TestAgentCapabilityGrantRouteRefusesAViewer(t *testing.T) {
	t.Parallel()
	server, _ := newCapabilityRouteServer(t, domain.RoleViewer)
	body := `{"capabilities":[{"kind":"systemd_lifecycle"}]}`
	request, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/agents/"+capabilityRouteAgent+"/capabilities", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: "fleetops_session", Value: "test-session"})
	request.Header.Set("X-CSRF-Token", "csrf")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("grant request: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
}

// newCapabilityRouteServer wires the real Agent service and SQLite store behind the HTTP adapter.
func newCapabilityRouteServer(t *testing.T, role domain.Role) (*httptest.Server, *sqlitestore.Store) {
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
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: capabilityRouteUser, Username: "cap-owner", DisplayName: "Cap Owner",
		Status: persistence.UserStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := store.Auth().SetRole(ctx, capabilityRouteUser, domain.RoleOwner, capabilityRouteUser, now); err != nil {
		t.Fatalf("set role: %v", err)
	}
	if err := store.Auth().SetScopes(ctx, capabilityRouteUser, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		t.Fatalf("set scopes: %v", err)
	}
	node, err := domain.NewNode(capabilityRouteNode, "cap-node", now)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := node.ApplyTrigger("enrollment_completed", now); err != nil {
		t.Fatalf("activate node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	identity, err := domain.NewAgentIdentity(capabilityRouteAgent, capabilityRouteNode,
		"fingerprint-capability", contract.AgentKeyAlgorithmMLDsaX65, now)
	if err != nil {
		t.Fatalf("build agent: %v", err)
	}
	identity.Capabilities = []domain.AgentCapability{{Kind: contract.AgentCapabilityKindInventory}}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, capabilityRouteUser); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", now); err != nil {
		t.Fatalf("activate agent: %v", err)
	}
	if err := store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("update agent: %v", err)
	}
	service, err := controlplaneagents.New(controlplaneagents.Config{Store: store, TaskRevoker: tasksEngine(t, store)})
	if err != nil {
		t.Fatalf("build agent service: %v", err)
	}
	actx := app.AuthContext{
		User: domain.User{
			ID: capabilityRouteUser, Username: "cap-owner", Role: role,
			Scopes: []domain.ResourceScope{domain.InstanceScope()}, Status: domain.UserStatusActive,
		},
		Session: domain.Session{
			ID: "session-capability", UserID: capabilityRouteUser, MFAAt: now,
			IdleExpiresAt: now.Add(time.Hour),
		},
		EffectiveScopes: []domain.ResourceScope{domain.InstanceScope()},
	}
	handler, err := httpapi.New(planRouteAuth{ctx: actx}, routeSetup{}, routeOIDC{}, httpapi.Config{Agents: service})
	if err != nil {
		t.Fatalf("build HTTP server: %v", err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server, store
}
