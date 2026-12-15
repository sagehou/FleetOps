package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/mcpclient"
)

// stubMCPClientConfigService records the call it receives and returns canned responses.
type stubMCPClientConfigService struct {
	views   []app.MCPClientConfigView
	view    app.MCPClientConfigView
	err     error
	input   app.MCPClientConfigInput
	owner   domain.UserID
	alias   string
	deleted bool
}

// List implements app.MCPClientConfigService.
func (s *stubMCPClientConfigService) List(context.Context, app.Actor) ([]app.MCPClientConfigView, error) {
	return s.views, s.err
}

// Get implements app.MCPClientConfigService.
func (s *stubMCPClientConfigService) Get(_ context.Context, _ app.Actor, owner domain.UserID, alias string) (app.MCPClientConfigView, error) {
	s.owner, s.alias = owner, alias
	return s.view, s.err
}

// Upsert implements app.MCPClientConfigService.
func (s *stubMCPClientConfigService) Upsert(_ context.Context, _ app.Actor, input app.MCPClientConfigInput) (app.MCPClientConfigView, error) {
	s.input = input
	return s.view, s.err
}

// Delete implements app.MCPClientConfigService.
func (s *stubMCPClientConfigService) Delete(_ context.Context, _ app.Actor, owner domain.UserID, alias string) error {
	s.owner, s.alias, s.deleted = owner, alias, true
	return s.err
}

// Profiles implements app.MCPClientConfigService.
func (s *stubMCPClientConfigService) Profiles(context.Context, app.Actor) ([]app.MCPClientProfile, error) {
	return nil, s.err
}

// sampleView is one saved configuration with a generated, secret-free template.
func sampleView() app.MCPClientConfigView {
	return app.MCPClientConfigView{
		Config: domain.MCPClientConfig{
			ID:              "d1111111-1111-4111-8111-111111111111",
			OwnerUserID:     domain.UserID("d2222222-2222-4222-8222-222222222222"),
			Alias:           "prod",
			Profile:         string(mcpclient.ProfileCodex),
			Endpoint:        "https://fleetops.example.test/mcp",
			AuthKind:        string(mcpclient.AuthStaticToken),
			CredentialRef:   "automation",
			Scopes:          []string{"mcp.read"},
			ContractVersion: "2026-07-28",
			CreatedAt:       time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC),
			UpdatedAt:       time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC),
		},
		Profile: app.MCPClientProfile{
			ID:          string(mcpclient.ProfileCodex),
			DisplayName: "Codex",
			Format:      string(mcpclient.FormatTOML),
			DefaultPaths: map[string]string{
				"linux": "~/.codex/config.toml",
			},
		},
		Snippet:   "# managed\n[mcp_servers.prod]\nurl = \"https://fleetops.example.test/mcp\"\n",
		Table:     "mcp_servers.prod",
		SecretRef: "keystore://fleetops/prod/static_token",
		TokenEnv:  "FLEETOPS_MCP_TOKEN",
		Warnings:  []string{"restart Codex after changing its configuration"},
		Status: app.MCPClientConfigStatus{
			Freshness:        string(mcpclient.FreshnessCurrent),
			InstalledVersion: "2026-07-28",
			CurrentVersion:   "2026-07-28",
		},
	}
}

// TestMCPClientConfigListReturnsASecretFreeTemplate proves the list payload carries the generated
// entry and no credential.
func TestMCPClientConfigListReturnsASecretFreeTemplate(t *testing.T) {
	service := &stubMCPClientConfigService{views: []app.MCPClientConfigView{sampleView()}}
	server := &Server{cfg: Config{MCPClientConfigs: service}}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/mcp/client-configs", nil)
	server.handleListMCPClientConfigs(recorder, request, app.AuthContext{})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", recorder.Code, recorder.Body.String())
	}
	var payload struct {
		Items []struct {
			Alias   string `json:"alias"`
			Snippet string `json:"snippet"`
			Status  struct {
				Freshness string `json:"freshness"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(payload.Items) != 1 || payload.Items[0].Alias != "prod" {
		t.Fatalf("payload = %+v", payload)
	}
	if payload.Items[0].Snippet == "" || payload.Items[0].Status.Freshness != "current" {
		t.Fatalf("payload item = %+v", payload.Items[0])
	}
	if secret := mcpclient.FindSecretMaterial(recorder.Body.String()); secret != "" {
		t.Fatalf("the response contains secret material %q", secret)
	}
}

// TestUpsertCarriesThePathOwnerAndBody proves the adapter passes the addressed account and the
// request body to the service without inventing a contract revision.
func TestUpsertCarriesThePathOwnerAndBody(t *testing.T) {
	service := &stubMCPClientConfigService{view: sampleView()}
	server := &Server{cfg: Config{MCPClientConfigs: service, MaxBodyBytes: 8 * 1024}}
	body := `{"profile":"codex","auth_kind":"static_token","credential_ref":"automation","scopes":["mcp.read"]}`
	request := httptest.NewRequest(http.MethodPut, "/api/v1/users/d2222222-2222-4222-8222-222222222222/mcp/client-configs/prod", strings.NewReader(body))
	request.SetPathValue("userId", "d2222222-2222-4222-8222-222222222222")
	request.SetPathValue("alias", "prod")
	recorder := httptest.NewRecorder()
	server.handleUpsertMCPClientConfig(recorder, request, app.AuthContext{})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", recorder.Code, recorder.Body.String())
	}
	if service.input.OwnerUserID != "d2222222-2222-4222-8222-222222222222" || service.input.Alias != "prod" {
		t.Fatalf("service input = %+v", service.input)
	}
	if service.input.Profile != "codex" || service.input.AuthKind != "static_token" ||
		service.input.CredentialRef != "automation" || len(service.input.Scopes) != 1 {
		t.Fatalf("service input body = %+v", service.input)
	}
}

// TestMCPClientConfigHandlerWritesPermissionDenied proves a service refusal becomes the stable 403
// problem code the Web maps to a translated message.
func TestMCPClientConfigHandlerWritesPermissionDenied(t *testing.T) {
	service := &stubMCPClientConfigService{err: app.NewAuthError(app.AuthCodePermissionDenied,
		"the MCP client configuration belongs to another account")}
	server := &Server{cfg: Config{MCPClientConfigs: service}}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users/other/mcp/client-configs/prod", nil)
	request.SetPathValue("userId", "other")
	request.SetPathValue("alias", "prod")
	recorder := httptest.NewRecorder()
	server.handleGetMCPClientConfig(recorder, request, app.AuthContext{})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
	var problemBody struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &problemBody); err != nil {
		t.Fatalf("decode the problem: %v", err)
	}
	if problemBody.Code != app.AuthCodePermissionDenied {
		t.Fatalf("problem code = %q", problemBody.Code)
	}
}

// TestDeleteMCPClientConfigReturnsNoContent proves a successful delete has an empty 204 response.
func TestDeleteMCPClientConfigReturnsNoContent(t *testing.T) {
	service := &stubMCPClientConfigService{}
	server := &Server{cfg: Config{MCPClientConfigs: service}}
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/users/owner/mcp/client-configs/prod", nil)
	request.SetPathValue("userId", "owner")
	request.SetPathValue("alias", "prod")
	recorder := httptest.NewRecorder()
	server.handleDeleteMCPClientConfig(recorder, request, app.AuthContext{})
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d: %s", recorder.Code, recorder.Body.String())
	}
	if !service.deleted || service.owner != "owner" || service.alias != "prod" {
		t.Fatalf("delete call = %v %q %q", service.deleted, service.owner, service.alias)
	}
}
