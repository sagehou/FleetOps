package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// stubSkillService records the application call made by the HTTP adapter.
type stubSkillService struct {
	app.SkillService
	installed app.SkillInstallInput
	view      app.SkillInstallView
	download  app.SkillDownload
	pkg       app.SkillClientPackage
	err       error
}

func (s *stubSkillService) InstallSkill(_ context.Context, _ app.Actor, input app.SkillInstallInput) (app.SkillInstallView, error) {
	s.installed = input
	return s.view, s.err
}

func (s *stubSkillService) UninstallSkill(context.Context, app.Actor, string, app.SkillFilter) (app.SkillUninstallResult, error) {
	return app.SkillUninstallResult{Skill: s.view}, s.err
}

func (s *stubSkillService) DownloadSkill(context.Context, app.Actor, string, app.SkillFilter) (app.SkillDownload, error) {
	return s.download, s.err
}

func (s *stubSkillService) ClientPackage(context.Context, app.Actor, string, app.SkillFilter, string) (app.SkillClientPackage, error) {
	return s.pkg, s.err
}

func skillHTTPView() app.SkillInstallView {
	return app.SkillInstallView{
		Skill: domain.Skill{Name: "node-triage", Description: "Triage one node", TemplateKind: domain.SkillTemplateInstance},
		Install: domain.SkillInstall{
			Version: "1.0.0", Scope: domain.SkillInstallScopeGlobal, ContentSHA256: "abc",
			InstalledAt: domain.Timestamp{},
		},
		Revision: domain.SkillRevision{Source: domain.SkillSource{Kind: domain.SkillSourceBundle, SHA256: "abc"}},
	}
}

// TestSkillHTTPRoutesAreMounted proves the production route table exposes every Skill verb.
func TestSkillHTTPRoutesAreMounted(t *testing.T) {
	server := &Server{cfg: Config{Services: app.Services{Skills: &stubSkillService{}}}, mux: http.NewServeMux()}
	server.routes()
	for _, route := range []struct{ method, path, pattern string }{
		{http.MethodGet, "/api/v1/skills", "GET /api/v1/skills"},
		{http.MethodPost, "/api/v1/skills", "POST /api/v1/skills"},
		{http.MethodGet, "/api/v1/skills/node-triage", "GET /api/v1/skills/{name}"},
		{http.MethodPatch, "/api/v1/skills/node-triage", "PATCH /api/v1/skills/{name}"},
		{http.MethodDelete, "/api/v1/skills/node-triage", "DELETE /api/v1/skills/{name}"},
		{http.MethodPost, "/api/v1/skills/node-triage/check-update", "POST /api/v1/skills/{name}/check-update"},
		{http.MethodGet, "/api/v1/skills/node-triage/download", "GET /api/v1/skills/{name}/download"},
		{http.MethodGet, "/api/v1/skills/node-triage/client-package", "GET /api/v1/skills/{name}/client-package"},
	} {
		request := httptest.NewRequest(route.method, route.path, nil)
		if _, pattern := server.mux.Handler(request); pattern != route.pattern {
			t.Errorf("%s %s matched %q, want %q", route.method, route.path, pattern, route.pattern)
		}
	}
}

// TestSkillHTTPInstallFromBundle proves the Web adapter submits an uploaded bundle through the
// same application input the CLI uses.
func TestSkillHTTPInstallFromBundle(t *testing.T) {
	service := &stubSkillService{view: skillHTTPView()}
	server := &Server{cfg: Config{Services: app.Services{Skills: service}, MaxBodyBytes: 512 << 10}}
	body := []byte(`{"bundle_base64":"` + base64.StdEncoding.EncodeToString([]byte(`{"name":"node-triage"}`)) + `","scope":"global"}`)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/skills", bytes.NewReader(body))
	recorder := httptest.NewRecorder()
	server.handleInstallSkill(recorder, request, app.AuthContext{})
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if service.installed.Source.Kind != domain.SkillSourceBundle || len(service.installed.Bundle) == 0 {
		t.Fatalf("install input = %+v", service.installed)
	}
}

// TestSkillHTTPClientPackage proves the client package route renders through the service.
func TestSkillHTTPClientPackage(t *testing.T) {
	service := &stubSkillService{pkg: app.SkillClientPackage{
		Client: "codex", Name: "node-triage", Version: "1.0.0",
		Files: map[string]string{"SKILL.md": "# Node triage\n", "skill.json": "{}"},
	}}
	server := &Server{cfg: Config{Services: app.Services{Skills: service}}}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/skills/node-triage/client-package?client=codex&scope=global", nil)
	request.SetPathValue("name", "node-triage")
	recorder := httptest.NewRecorder()
	server.handleSkillClientPackage(recorder, request, app.AuthContext{})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if !bytes.Contains(recorder.Body.Bytes(), []byte(`"client":"codex"`)) {
		t.Fatalf("body = %s", recorder.Body.String())
	}
}

// TestSkillHTTPPermissionDenied proves a service refusal keeps its stable 403 problem.
func TestSkillHTTPPermissionDenied(t *testing.T) {
	service := &stubSkillService{err: app.NewAuthError(app.AuthCodePermissionDenied, "not allowed")}
	server := &Server{cfg: Config{Services: app.Services{Skills: service}}}
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/skills/node-triage", nil)
	request.SetPathValue("name", "node-triage")
	recorder := httptest.NewRecorder()
	server.handleUninstallSkill(recorder, request, app.AuthContext{})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
}
