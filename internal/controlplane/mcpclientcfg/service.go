// Package mcpclientcfg is the Control Plane service for saved MCP client configurations (#39).
//
// It is the server-side half of the client-configuration feature: it stores which client, endpoint,
// credential reference and permission set an operator intends to use, renders the paste-ready entry
// from that record and the current contract, and reports when a saved configuration is stale.
//
// It deliberately never stores or returns a credential. The record names a credential
// (`fmcid_…` or an operator label); the secret lives in the operator's keystore and the generated
// entry carries only an environment placeholder or a `keystore://` reference.
//
// Authorization is ownership: the caller reads and writes only their own records, with `mcp.read`.
// Another account's alias is refused with 403 and a durable `authz.denied` audit event, even for an
// Owner, because a saved configuration describes a personal credential reference rather than fleet
// state. The frozen contract publishes no route for this surface yet (#3 owns it); the provisional
// REST adapter in controlplane/httpapi is a thin mapping, following the #18/#22/#23 precedent.
package mcpclientcfg

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/mcpclient"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Contract is the current MCP deployment a saved configuration is compared against.
type Contract struct {
	// Endpoint is the browser-visible MCP endpoint, for example https://fleetops.example.test/mcp.
	Endpoint string
	// Issuer is the credential issuer the token endpoint binds.
	Issuer string
	// Version is the MCP contract revision, for example 2026-07-28.
	Version string
	// Scopes is the permission set a current client needs.
	Scopes []string
}

// Config configures the service.
type Config struct {
	// Store is the persistence surface. Required.
	Store persistence.Store
	// Contract is the current deployment. Required.
	Contract Contract
	// Denials records a redacted audit event for a refused cross-account read or write.
	Denials app.DenialRecorder
	// Logger receives operational lines without record content.
	Logger *slog.Logger
	// Now supplies the clock. Defaults to time.Now().UTC.
	Now func() time.Time
	// NewID supplies record identifiers. Defaults to idgen.UUID.
	NewID func() (string, error)
}

// Service implements app.MCPClientConfigService.
type Service struct {
	store    persistence.Store
	contract Contract
	denials  app.DenialRecorder
	logger   *slog.Logger
	now      func() time.Time
	newID    func() (string, error)
}

var _ app.MCPClientConfigService = (*Service)(nil)

// New validates the configuration.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("mcpclientcfg: store is required")
	}
	if strings.TrimSpace(config.Contract.Endpoint) == "" {
		// A deployment that sets only an issuer still has a browser-visible origin to derive the
		// default endpoint from. Anything else is a configuration error: a template that names an
		// invented host would be worse than no template.
		config.Contract.Endpoint = strings.TrimSuffix(strings.TrimSpace(config.Contract.Issuer), "/") + "/mcp"
	}
	endpoint, err := mcpclient.ValidateEndpoint(config.Contract.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("mcpclientcfg: the contract endpoint is not valid: %w", err)
	}
	if config.Contract.Version == "" {
		return nil, errors.New("mcpclientcfg: the contract version is required")
	}
	if len(config.Contract.Scopes) == 0 {
		return nil, errors.New("mcpclientcfg: the contract scopes are required")
	}
	scopes, err := mcpclient.NormalizeScopes(config.Contract.Scopes)
	if err != nil {
		return nil, fmt.Errorf("mcpclientcfg: the contract scopes are not valid: %w", err)
	}
	config.Contract.Endpoint = endpoint
	config.Contract.Scopes = scopes
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}
	if config.Now == nil {
		config.Now = func() time.Time { return time.Now().UTC() }
	}
	if config.NewID == nil {
		config.NewID = idgen.UUID
	}
	return &Service{
		store:    config.Store,
		contract: config.Contract,
		denials:  config.Denials,
		logger:   config.Logger,
		now:      config.Now,
		newID:    config.NewID,
	}, nil
}

// List returns the caller's own saved configurations.
func (s *Service) List(ctx context.Context, actor app.Actor) ([]app.MCPClientConfigView, error) {
	if err := s.authorize(ctx, actor); err != nil {
		return nil, err
	}
	records, err := s.store.MCPClientConfigs().ListMCPClientConfigs(ctx, actor.Principal.ID)
	if err != nil {
		return nil, fmt.Errorf("list MCP client configs: %w", err)
	}
	views := make([]app.MCPClientConfigView, 0, len(records))
	for _, record := range records {
		view, viewErr := s.view(record)
		if viewErr != nil {
			return nil, viewErr
		}
		views = append(views, view)
	}
	return views, nil
}

// Get returns one saved configuration owned by ownerID.
func (s *Service) Get(ctx context.Context, actor app.Actor,
	ownerID domain.UserID, alias string) (app.MCPClientConfigView, error) {
	if err := s.authorize(ctx, actor); err != nil {
		return app.MCPClientConfigView{}, err
	}
	if err := s.requireOwner(ctx, actor, ownerID); err != nil {
		return app.MCPClientConfigView{}, err
	}
	record, err := s.load(ctx, actor.Principal.ID, alias)
	if err != nil {
		return app.MCPClientConfigView{}, err
	}
	return s.view(record)
}

// Upsert creates or replaces one saved configuration.
func (s *Service) Upsert(ctx context.Context, actor app.Actor,
	input app.MCPClientConfigInput) (app.MCPClientConfigView, error) {
	if err := s.authorize(ctx, actor); err != nil {
		return app.MCPClientConfigView{}, err
	}
	if err := s.requireOwner(ctx, actor, input.OwnerUserID); err != nil {
		return app.MCPClientConfigView{}, err
	}
	alias := strings.TrimSpace(input.Alias)
	if err := mcpclient.ValidateAlias(alias); err != nil {
		return app.MCPClientConfigView{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	profile, err := mcpclient.LookupProfile(mcpclient.ProfileID(strings.TrimSpace(input.Profile)))
	if err != nil {
		return app.MCPClientConfigView{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the client profile is not supported")
	}
	endpoint := strings.TrimSpace(input.Endpoint)
	if endpoint == "" {
		endpoint = s.contract.Endpoint
	}
	endpoint, err = mcpclient.ValidateEndpoint(endpoint)
	if err != nil {
		return app.MCPClientConfigView{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	switch mcpclient.AuthKind(strings.TrimSpace(input.AuthKind)) {
	case mcpclient.AuthStaticToken, mcpclient.AuthOAuthClient:
	default:
		return app.MCPClientConfigView{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the authentication kind must be static_token or oauth_client")
	}
	scopes, err := mcpclient.NormalizeScopes(input.Scopes)
	if err != nil {
		return app.MCPClientConfigView{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	if len(scopes) == 0 {
		scopes = append([]string{}, s.contract.Scopes...)
	}
	now := s.now().UTC()
	record := domain.MCPClientConfig{
		OwnerUserID:     actor.Principal.ID,
		Alias:           alias,
		Profile:         string(profile.ID),
		Endpoint:        endpoint,
		AuthKind:        strings.TrimSpace(input.AuthKind),
		CredentialRef:   strings.TrimSpace(input.CredentialRef),
		Scopes:          scopes,
		ContractVersion: s.contract.Version,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	existing, loadErr := s.store.MCPClientConfigs().GetMCPClientConfig(ctx, actor.Principal.ID, alias)
	switch {
	case loadErr == nil:
		record.ID = existing.ID
		record.CreatedAt = existing.CreatedAt
	case errors.Is(loadErr, persistence.ErrNotFound):
		identifier, idErr := s.newID()
		if idErr != nil {
			return app.MCPClientConfigView{}, fmt.Errorf("allocate a client config id: %w", idErr)
		}
		record.ID = identifier
	default:
		return app.MCPClientConfigView{}, fmt.Errorf("read the saved MCP client config: %w", loadErr)
	}
	// The generated entry is rendered before the write, so a template that would carry secret
	// material or an invalid endpoint fails without storing a record an adapter cannot render.
	view, err := s.render(record)
	if err != nil {
		// A render failure at write time is a rejected request (an unsupported combination the
		// generator refused), not a server fault. The stored record is not written.
		return app.MCPClientConfigView{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the client configuration could not be generated")
	}
	if err := s.store.MCPClientConfigs().UpsertMCPClientConfig(ctx, record); err != nil {
		return app.MCPClientConfigView{}, fmt.Errorf("save the MCP client config: %w", err)
	}
	s.logger.Info("MCP client config saved",
		slog.String("alias", record.Alias),
		slog.String("profile", record.Profile),
		slog.String("contract_version", record.ContractVersion))
	return view, nil
}

// Delete removes one saved configuration.
func (s *Service) Delete(ctx context.Context, actor app.Actor,
	ownerID domain.UserID, alias string) error {
	if err := s.authorize(ctx, actor); err != nil {
		return err
	}
	if err := s.requireOwner(ctx, actor, ownerID); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(alias)
	if err := mcpclient.ValidateAlias(trimmed); err != nil {
		return app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	if _, err := s.load(ctx, actor.Principal.ID, trimmed); err != nil {
		return err
	}
	if err := s.store.MCPClientConfigs().DeleteMCPClientConfig(ctx, actor.Principal.ID, trimmed); err != nil {
		return fmt.Errorf("delete the MCP client config: %w", err)
	}
	s.logger.Info("MCP client config deleted", slog.String("alias", trimmed))
	return nil
}

// Profiles returns the supported client profiles in display order.
func (s *Service) Profiles(ctx context.Context, actor app.Actor) ([]app.MCPClientProfile, error) {
	if err := s.authorize(ctx, actor); err != nil {
		return nil, err
	}
	profiles := mcpclient.Profiles()
	out := make([]app.MCPClientProfile, 0, len(profiles))
	for _, profile := range profiles {
		paths := make(map[string]string, len(profile.DefaultPaths))
		for goos, path := range profile.DefaultPaths {
			paths[goos] = path
		}
		out = append(out, app.MCPClientProfile{
			ID:           string(profile.ID),
			DisplayName:  profile.DisplayName,
			Format:       string(profile.Format),
			DefaultPaths: paths,
			Notes:        append([]string{}, profile.Notes...),
		})
	}
	return out, nil
}

// load reads one record of the owner.
func (s *Service) load(ctx context.Context, ownerID domain.UserID, alias string) (domain.MCPClientConfig, error) {
	trimmed := strings.TrimSpace(alias)
	if err := mcpclient.ValidateAlias(trimmed); err != nil {
		return domain.MCPClientConfig{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	record, err := s.store.MCPClientConfigs().GetMCPClientConfig(ctx, ownerID, trimmed)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.MCPClientConfig{}, app.NewAuthError(app.AuthCodeNotFound,
				"the MCP client configuration was not found")
		}
		return domain.MCPClientConfig{}, fmt.Errorf("read the MCP client config: %w", err)
	}
	return record, nil
}

// view renders a stored record and compares it with the current contract.
func (s *Service) view(record domain.MCPClientConfig) (app.MCPClientConfigView, error) {
	return s.render(record)
}

// render generates the entry and the freshness status of one record.
func (s *Service) render(record domain.MCPClientConfig) (app.MCPClientConfigView, error) {
	profile, err := mcpclient.LookupProfile(mcpclient.ProfileID(record.Profile))
	if err != nil {
		return app.MCPClientConfigView{}, fmt.Errorf("render the MCP client config: %w", err)
	}
	artifact, err := mcpclient.Generate(mcpclient.Target{
		Alias:           record.Alias,
		Profile:         profile.ID,
		Endpoint:        record.Endpoint,
		Issuer:          s.contract.Issuer,
		Auth:            mcpclient.AuthKind(record.AuthKind),
		CredentialRef:   record.CredentialRef,
		Scopes:          record.Scopes,
		ContractVersion: record.ContractVersion,
	})
	if err != nil {
		return app.MCPClientConfigView{}, fmt.Errorf("render the MCP client config: %w", err)
	}
	if secret := mcpclient.FindSecretMaterial(artifact.Snippet); secret != "" {
		return app.MCPClientConfigView{}, errors.New("mcpclientcfg: refusing to return an entry with secret material")
	}
	status := mcpclient.Compare(mcpclient.Instance{
		Alias:           record.Alias,
		Profile:         record.Profile,
		Endpoint:        record.Endpoint,
		ContractVersion: record.ContractVersion,
		Scopes:          record.Scopes,
	}, mcpclient.Descriptor{
		Endpoint:        s.contract.Endpoint,
		Issuer:          s.contract.Issuer,
		ContractVersion: s.contract.Version,
		Scopes:          s.contract.Scopes,
	})
	paths := make(map[string]string, len(profile.DefaultPaths))
	for goos, path := range profile.DefaultPaths {
		paths[goos] = path
	}
	return app.MCPClientConfigView{
		Config: record,
		Profile: app.MCPClientProfile{
			ID:           string(profile.ID),
			DisplayName:  profile.DisplayName,
			Format:       string(profile.Format),
			DefaultPaths: paths,
			Notes:        append([]string{}, profile.Notes...),
		},
		Snippet:   artifact.Snippet,
		Table:     artifact.Table,
		SecretRef: artifact.SecretRef,
		TokenEnv:  artifact.TokenEnv,
		Warnings:  append([]string{}, artifact.Warnings...),
		Status: app.MCPClientConfigStatus{
			Freshness:        string(status.Freshness),
			InstalledVersion: status.InstalledVersion,
			CurrentVersion:   status.CurrentVersion,
			MissingScopes:    append([]string{}, status.MissingScopes...),
			ExtraScopes:      append([]string{}, status.ExtraScopes...),
			EndpointChanged:  status.EndpointChanged,
			NeedsUpdate:      status.NeedsUpdate,
		},
	}, nil
}

// authorize enforces the human principal and the MCP read permission.
func (s *Service) authorize(ctx context.Context, actor app.Actor) error {
	if actor.Principal.IsAgent() || actor.Principal.ID == "" {
		s.recordDenial(ctx, actor, "agent_principal_refused")
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"MCP client configurations are managed by a human account")
	}
	if !actor.Can(domain.PermissionMCPRead) {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot manage MCP client configurations")
	}
	return nil
}

// requireOwner refuses a record of another account with 403 and an audit event.
func (s *Service) requireOwner(ctx context.Context, actor app.Actor, ownerID domain.UserID) error {
	trimmed := strings.TrimSpace(ownerID)
	if trimmed == "" || trimmed == actor.Principal.ID {
		return nil
	}
	s.recordDenial(ctx, actor, "cross_user_config")
	return app.NewAuthError(app.AuthCodePermissionDenied,
		"the MCP client configuration belongs to another account")
}

// recordDenial appends the durable authorization refusal.
func (s *Service) recordDenial(ctx context.Context, actor app.Actor, reason string) {
	if s.denials == nil {
		return
	}
	if err := s.denials.RecordDenial(ctx, actor, nil, reason); err != nil {
		s.logger.Warn("record MCP client config denial", slog.String("error", err.Error()))
	}
}
