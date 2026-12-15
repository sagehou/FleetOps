package httpapi

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Skill HTTP surface (Issue #38).
//
// The frozen contract has no Skill route yet, so these are provisional routes following the
// #18/#22/#39 precedent. The service owns every rule: authorization, source verification,
// atomic install and audit. The adapter only maps HTTP payloads onto the application input.

const maxSkillBodyBytes int64 = 512 << 10

type skillSourceRequest struct {
	Kind       string `json:"kind"`
	Repository string `json:"repository,omitempty"`
	Ref        string `json:"ref,omitempty"`
	Path       string `json:"path,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
}

type skillInstallRequest struct {
	Source         skillSourceRequest `json:"source"`
	BundleBase64   string             `json:"bundle_base64,omitempty"`
	ExpectedSHA256 string             `json:"expected_sha256,omitempty"`
	Scope          string             `json:"scope,omitempty"`
	ScopeKey       string             `json:"scope_key,omitempty"`
	InstallPath    string             `json:"install_path,omitempty"`
	Pinned         *bool              `json:"pinned,omitempty"`
}

type skillUpdateRequest struct {
	Source         skillSourceRequest `json:"source"`
	BundleBase64   string             `json:"bundle_base64,omitempty"`
	ExpectedSHA256 string             `json:"expected_sha256,omitempty"`
	Scope          string             `json:"scope,omitempty"`
	ScopeKey       string             `json:"scope_key,omitempty"`
	Pinned         *bool              `json:"pinned,omitempty"`
}

type skillViewPayload struct {
	Name                 string                       `json:"name"`
	Version              string                       `json:"version"`
	Description          string                       `json:"description,omitempty"`
	TemplateKind         string                       `json:"template_kind"`
	Source               domain.SkillSource           `json:"source"`
	ContentSHA256        string                       `json:"content_sha256"`
	Scope                string                       `json:"scope"`
	ScopeKey             string                       `json:"scope_key,omitempty"`
	Pinned               bool                         `json:"pinned"`
	Parameters           []domain.SkillParameter      `json:"parameters,omitempty"`
	RequiredPermissions  []domain.Permission          `json:"required_permissions,omitempty"`
	RequiredCapabilities []domain.AgentCapabilityKind `json:"required_capabilities,omitempty"`
	InstalledAt          string                       `json:"installed_at"`
}

type skillListPayload struct {
	Items []skillViewPayload `json:"items"`
}

type skillUpdatePayload struct {
	Skill           skillViewPayload `json:"skill"`
	Updated         bool             `json:"updated"`
	PreviousVersion string           `json:"previous_version,omitempty"`
}

type skillUninstallPayload struct {
	Skill skillViewPayload `json:"skill"`
}

type skillUpdateCheckPayload struct {
	Name             string             `json:"name"`
	Scope            string             `json:"scope"`
	ScopeKey         string             `json:"scope_key,omitempty"`
	CurrentVersion   string             `json:"current_version"`
	CurrentSHA256    string             `json:"current_sha256"`
	AvailableVersion string             `json:"available_version"`
	AvailableSHA256  string             `json:"available_sha256"`
	UpdateAvailable  bool               `json:"update_available"`
	Pinned           bool               `json:"pinned"`
	Source           domain.SkillSource `json:"source"`
}

type skillClientPackagePayload struct {
	Client  string            `json:"client"`
	Name    string            `json:"name"`
	Version string            `json:"version"`
	Files   map[string]string `json:"files"`
}

func (s *Server) skillService() app.SkillService {
	return s.cfg.Services.Skills
}

// handleListSkills lists active installations visible to the caller.
func (s *Server) handleListSkills(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	filter, limit, cursor, err := readSkillQuery(r, false)
	if err != nil {
		problem(w, r, err)
		return
	}
	result, err := s.skillService().ListSkills(r.Context(), actx.Actor(domain.TransportREST), filter,
		app.PageRequest{Limit: limit, Cursor: cursor})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	response := skillListPayload{Items: make([]skillViewPayload, 0, len(result.Items))}
	for _, view := range result.Items {
		response.Items = append(response.Items, apiSkillView(view))
	}
	writeJSON(w, http.StatusOK, response)
}

// handleGetSkill returns one active installation.
func (s *Server) handleGetSkill(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	filter, _, _, err := readSkillQuery(r, true)
	if err != nil {
		problem(w, r, err)
		return
	}
	view, err := s.skillService().GetSkill(r.Context(), actx.Actor(domain.TransportREST), r.PathValue("name"), filter)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, apiSkillView(view))
}

// handleInstallSkill verifies and installs one declaration.
func (s *Server) handleInstallSkill(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, maxSkillBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request skillInstallRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	source, bundle, err := skillRequestSource(request.Source, request.BundleBase64)
	if err != nil {
		problem(w, r, err)
		return
	}
	view, err := s.skillService().InstallSkill(r.Context(), actx.Actor(domain.TransportREST), app.SkillInstallInput{
		Source: source, Bundle: bundle, ExpectedSHA256: request.ExpectedSHA256,
		Scope: domain.SkillInstallScope(request.Scope), ScopeKey: request.ScopeKey,
		InstallPath: request.InstallPath, Pinned: request.Pinned == nil || *request.Pinned,
	})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusCreated, apiSkillView(view))
}

// handleUpdateSkill installs a new revision.
func (s *Server) handleUpdateSkill(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, maxSkillBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request skillUpdateRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	source, bundle, err := skillRequestSource(request.Source, request.BundleBase64)
	if err != nil {
		problem(w, r, err)
		return
	}
	result, err := s.skillService().UpdateSkill(r.Context(), actx.Actor(domain.TransportREST), app.SkillUpdateInput{
		Name: r.PathValue("name"), Source: source, Bundle: bundle,
		ExpectedSHA256: request.ExpectedSHA256, Scope: domain.SkillInstallScope(request.Scope),
		ScopeKey: request.ScopeKey, Pinned: request.Pinned,
	})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, skillUpdatePayload{
		Skill: apiSkillView(result.Skill), Updated: result.Updated, PreviousVersion: result.PreviousVersion,
	})
}

// handleCheckSkillUpdate compares the configured source with the installed lock.
func (s *Server) handleCheckSkillUpdate(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	filter, _, _, err := readSkillQuery(r, true)
	if err != nil {
		problem(w, r, err)
		return
	}
	check, err := s.skillService().CheckSkillUpdate(r.Context(), actx.Actor(domain.TransportREST), r.PathValue("name"), filter)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, skillUpdateCheckPayload{
		Name: check.Name, Scope: string(check.Scope), ScopeKey: check.ScopeKey,
		CurrentVersion: check.CurrentVersion, CurrentSHA256: check.CurrentSHA256,
		AvailableVersion: check.AvailableVersion, AvailableSHA256: check.AvailableSHA256,
		UpdateAvailable: check.UpdateAvailable, Pinned: check.Pinned, Source: check.Source,
	})
}

// handleUninstallSkill detaches one installation.
func (s *Server) handleUninstallSkill(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	filter, _, _, err := readSkillQuery(r, true)
	if err != nil {
		problem(w, r, err)
		return
	}
	result, err := s.skillService().UninstallSkill(r.Context(), actx.Actor(domain.TransportREST), r.PathValue("name"), filter)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, skillUninstallPayload{Skill: apiSkillView(result.Skill)})
}

// handleDownloadSkill returns the canonical bundle as an attachment.
func (s *Server) handleDownloadSkill(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	filter, _, _, err := readSkillQuery(r, true)
	if err != nil {
		problem(w, r, err)
		return
	}
	download, err := s.skillService().DownloadSkill(r.Context(), actx.Actor(domain.TransportREST), r.PathValue("name"), filter)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+download.Filename+"\"")
	w.Header().Set("X-FleetOps-Content-SHA256", download.BundleSHA256)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(download.Bytes)
}

// handleSkillClientPackage returns one rendered client package without any secret.
func (s *Server) handleSkillClientPackage(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	filter, _, _, err := readSkillQuery(r, true)
	if err != nil {
		problem(w, r, err)
		return
	}
	client := strings.TrimSpace(r.URL.Query().Get("client"))
	if client == "" {
		problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "client is required"))
		return
	}
	pkg, err := s.skillService().ClientPackage(r.Context(), actx.Actor(domain.TransportREST),
		r.PathValue("name"), filter, client)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, skillClientPackagePayload{
		Client: pkg.Client, Name: pkg.Name, Version: pkg.Version, Files: pkg.Files,
	})
}

func readSkillQuery(r *http.Request, requireScope bool) (app.SkillFilter, int, string, error) {
	query := r.URL.Query()
	scope := domain.SkillInstallScope(strings.TrimSpace(query.Get("scope")))
	scopeKey := strings.TrimSpace(query.Get("scope_key"))
	if requireScope && scope == "" {
		scope = domain.SkillInstallScopeGlobal
	}
	limit := 0
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 200 {
			return app.SkillFilter{}, 0, "", app.NewAuthError(app.AuthCodeValidationFailed, "limit must be between 1 and 200")
		}
		limit = parsed
	}
	return app.SkillFilter{Scope: scope, ScopeKey: scopeKey}, limit, strings.TrimSpace(query.Get("cursor")), nil
}

func skillRequestSource(request skillSourceRequest, encodedBundle string) (domain.SkillSource, []byte, error) {
	kind := domain.SkillSourceKind(strings.TrimSpace(request.Kind))
	if encodedBundle != "" {
		bundle, err := base64.StdEncoding.DecodeString(encodedBundle)
		if err != nil {
			return domain.SkillSource{}, nil, app.NewAuthError(app.AuthCodeValidationFailed, "bundle_base64 is not valid base64")
		}
		if kind == "" {
			kind = domain.SkillSourceBundle
		}
		if kind != domain.SkillSourceBundle {
			return domain.SkillSource{}, nil, app.NewAuthError(app.AuthCodeValidationFailed, "a bundle upload must use the bundle source kind")
		}
		return domain.SkillSource{Kind: kind, SHA256: request.SHA256}, bundle, nil
	}
	if kind == "" {
		kind = domain.SkillSourceGitHub
	}
	if kind != domain.SkillSourceGitHub {
		return domain.SkillSource{}, nil, app.NewAuthError(app.AuthCodeValidationFailed, "a GitHub source is required unless a bundle is uploaded")
	}
	return domain.SkillSource{
		Kind: kind, Repository: request.Repository, Ref: request.Ref,
		Path: request.Path, SHA256: request.SHA256,
	}, nil, nil
}

func apiSkillView(view app.SkillInstallView) skillViewPayload {
	return skillViewPayload{
		Name: view.Skill.Name, Version: view.Install.Version, Description: view.Skill.Description,
		TemplateKind: string(view.Skill.TemplateKind), Source: view.Revision.Source,
		ContentSHA256: view.Install.ContentSHA256, Scope: string(view.Install.Scope),
		ScopeKey: view.Install.ScopeKey, Pinned: view.Install.Pinned,
		Parameters:           view.Revision.Declaration.Parameters,
		RequiredPermissions:  view.Revision.Declaration.RequiredPermissions,
		RequiredCapabilities: view.Revision.Declaration.RequiredCapabilities,
		InstalledAt:          view.Install.InstalledAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
	}
}
