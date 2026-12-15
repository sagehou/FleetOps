package httpapi

import (
	"net/http"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// MCP client configuration payloads (Issue #39).
//
// The frozen OpenAPI contract publishes no route for this surface yet, so the payloads are declared
// here following the #18/#22/#23 provisional-adapter precedent. Field names are snake_case and the
// status vocabulary matches the generator's, so publishing the route later is a schema addition and
// not a payload redesign.

// mcpClientProfilePayload is one supported client profile.
type mcpClientProfilePayload struct {
	ID           string            `json:"id"`
	DisplayName  string            `json:"display_name"`
	Format       string            `json:"format"`
	DefaultPaths map[string]string `json:"default_paths"`
	Notes        []string          `json:"notes"`
}

// mcpClientStatusPayload is the freshness of one saved configuration.
type mcpClientStatusPayload struct {
	Freshness        string   `json:"freshness"`
	InstalledVersion string   `json:"installed_version"`
	CurrentVersion   string   `json:"current_version"`
	MissingScopes    []string `json:"missing_scopes"`
	ExtraScopes      []string `json:"extra_scopes"`
	EndpointChanged  bool     `json:"endpoint_changed"`
	NeedsUpdate      bool     `json:"needs_update"`
}

// mcpClientConfigPayload is one saved configuration plus its generated entry.
type mcpClientConfigPayload struct {
	Alias           string                  `json:"alias"`
	Profile         string                  `json:"profile"`
	Endpoint        string                  `json:"endpoint"`
	AuthKind        string                  `json:"auth_kind"`
	CredentialRef   string                  `json:"credential_ref"`
	Scopes          []string                `json:"scopes"`
	ContractVersion string                  `json:"contract_version"`
	CreatedAt       time.Time               `json:"created_at"`
	UpdatedAt       time.Time               `json:"updated_at"`
	Snippet         string                  `json:"snippet"`
	Table           string                  `json:"table"`
	SecretRef       string                  `json:"secret_ref"`
	TokenEnv        string                  `json:"token_env"`
	Warnings        []string                `json:"warnings"`
	Client          mcpClientProfilePayload `json:"client"`
	Status          mcpClientStatusPayload  `json:"status"`
}

// mcpClientConfigListPayload is the list envelope.
type mcpClientConfigListPayload struct {
	Items []mcpClientConfigPayload `json:"items"`
}

// mcpClientProfileListPayload is the profile catalogue envelope.
type mcpClientProfileListPayload struct {
	Items []mcpClientProfilePayload `json:"items"`
}

// mcpClientConfigRequest is the write payload. The owner and the contract revision are derived from
// the session and the deployment; a caller cannot choose either.
type mcpClientConfigRequest struct {
	Profile       string   `json:"profile"`
	Endpoint      string   `json:"endpoint"`
	AuthKind      string   `json:"auth_kind"`
	CredentialRef string   `json:"credential_ref"`
	Scopes        []string `json:"scopes"`
}

// handleListMCPClientProfiles returns the supported client catalogue.
func (s *Server) handleListMCPClientProfiles(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	profiles, err := s.cfg.MCPClientConfigs.Profiles(r.Context(), actx.Actor(domain.TransportREST))
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	response := mcpClientProfileListPayload{Items: make([]mcpClientProfilePayload, 0, len(profiles))}
	for _, profile := range profiles {
		response.Items = append(response.Items, apiMCPClientProfile(profile))
	}
	writeJSON(w, http.StatusOK, response)
}

// handleListMCPClientConfigs returns one account's saved configurations.
func (s *Server) handleListMCPClientConfigs(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	views, err := s.cfg.MCPClientConfigs.List(r.Context(), actx.Actor(domain.TransportREST))
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	response := mcpClientConfigListPayload{Items: make([]mcpClientConfigPayload, 0, len(views))}
	for _, view := range views {
		response.Items = append(response.Items, apiMCPClientConfig(view))
	}
	writeJSON(w, http.StatusOK, response)
}

// mcpOwnerID resolves the owner segment of a client-configuration route.
//
// `me` means the authenticated account, which is what the Web Console sends: the browser knows its
// own identity from the session and the server must never trust a user id it did not authenticate.
// Any other value is passed through so the service can refuse it with 403 and an audit event.
func mcpOwnerID(r *http.Request) domain.UserID {
	value := r.PathValue("userId")
	if value == "me" {
		return ""
	}
	return value
}

// handleGetMCPClientConfig returns one saved configuration of the addressed account.
func (s *Server) handleGetMCPClientConfig(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	view, err := s.cfg.MCPClientConfigs.Get(r.Context(), actx.Actor(domain.TransportREST),
		mcpOwnerID(r), r.PathValue("alias"))
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, apiMCPClientConfig(view))
}

// handleUpsertMCPClientConfig saves one configuration and returns its rendered entry.
func (s *Server) handleUpsertMCPClientConfig(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request mcpClientConfigRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	view, err := s.cfg.MCPClientConfigs.Upsert(r.Context(), actx.Actor(domain.TransportREST),
		app.MCPClientConfigInput{
			OwnerUserID:   mcpOwnerID(r),
			Alias:         r.PathValue("alias"),
			Profile:       request.Profile,
			Endpoint:      request.Endpoint,
			AuthKind:      request.AuthKind,
			CredentialRef: request.CredentialRef,
			Scopes:        request.Scopes,
		})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, apiMCPClientConfig(view))
}

// handleDeleteMCPClientConfig removes one saved configuration.
func (s *Server) handleDeleteMCPClientConfig(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	err := s.cfg.MCPClientConfigs.Delete(r.Context(), actx.Actor(domain.TransportREST),
		mcpOwnerID(r), r.PathValue("alias"))
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// apiMCPClientProfile maps one profile catalogue entry.
func apiMCPClientProfile(profile app.MCPClientProfile) mcpClientProfilePayload {
	paths := make(map[string]string, len(profile.DefaultPaths))
	for goos, path := range profile.DefaultPaths {
		paths[goos] = path
	}
	return mcpClientProfilePayload{
		ID:           profile.ID,
		DisplayName:  profile.DisplayName,
		Format:       profile.Format,
		DefaultPaths: paths,
		Notes:        append([]string{}, profile.Notes...),
	}
}

// apiMCPClientConfig maps one saved configuration without any secret.
func apiMCPClientConfig(view app.MCPClientConfigView) mcpClientConfigPayload {
	return mcpClientConfigPayload{
		Alias:           view.Config.Alias,
		Profile:         view.Config.Profile,
		Endpoint:        view.Config.Endpoint,
		AuthKind:        view.Config.AuthKind,
		CredentialRef:   view.Config.CredentialRef,
		Scopes:          append([]string{}, view.Config.Scopes...),
		ContractVersion: view.Config.ContractVersion,
		CreatedAt:       view.Config.CreatedAt,
		UpdatedAt:       view.Config.UpdatedAt,
		Snippet:         view.Snippet,
		Table:           view.Table,
		SecretRef:       view.SecretRef,
		TokenEnv:        view.TokenEnv,
		Warnings:        append([]string{}, view.Warnings...),
		Client:          apiMCPClientProfile(view.Profile),
		Status: mcpClientStatusPayload{
			Freshness:        view.Status.Freshness,
			InstalledVersion: view.Status.InstalledVersion,
			CurrentVersion:   view.Status.CurrentVersion,
			MissingScopes:    append([]string{}, view.Status.MissingScopes...),
			ExtraScopes:      append([]string{}, view.Status.ExtraScopes...),
			EndpointChanged:  view.Status.EndpointChanged,
			NeedsUpdate:      view.Status.NeedsUpdate,
		},
	}
}
