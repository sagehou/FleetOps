package httpapi_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/controlplane/mcpclientcfg"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	"github.com/sagehou/FleetOps/internal/skills"
)

func contractSkillBundle(t *testing.T, name, version string) []byte {
	t.Helper()
	raw, err := skills.EncodeBundle(domain.SkillDeclaration{
		Schema: domain.SkillSchemaV1, Name: name, Version: version,
		Entry: "SKILL.md", Files: map[string]string{"SKILL.md": "# Read-only inventory guidance\n"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestRouteContractClientOperations uses a real MFA session, both services and one
// migrated store. Only the upstream repository is replaced with a loopback fixture.
func TestRouteContractClientOperations(t *testing.T) {
	t.Parallel()
	ref := strings.Repeat("a", 40)
	initial := contractSkillBundle(t, "node-triage", "1.0.0")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(initial)
	}))
	t.Cleanup(upstream.Close)
	var skillService app.SkillService
	server, auth, clock := newHTTPFixture(t, func(cfg *httpapi.Config, store *sqlitestore.Store) {
		writer, err := audit.New(audit.Config{Store: store})
		if err != nil {
			t.Fatal(err)
		}
		cfg.Services.Skills, err = skills.New(skills.Config{
			Store: store, AuditTx: writer, InstallRoot: t.TempDir(),
			GitHub: skills.GitHubConfig{
				BaseURL: upstream.URL, AllowLoopbackHTTP: true,
				Trusted: []skills.GitHubTrustedSource{{Repository: "owner/repo", Ref: ref}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		skillService = cfg.Services.Skills
		cfg.MCPClientConfigs, err = mcpclientcfg.New(mcpclientcfg.Config{
			Store: store,
			Contract: mcpclientcfg.Contract{
				Endpoint: "https://fleetops.example.test/mcp", Issuer: "https://fleetops.example.test",
				Version: "2026-07-28", Scopes: []string{"mcp.read"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	owner := setupOwnerHTTP(t, server, auth, clock)
	cookies := map[string]string{"fleetops_session": owner.sessionCookie}
	call := func(method, path string, input any, want int) httpResult {
		t.Helper()
		csrf := ""
		if method != http.MethodGet && !strings.HasSuffix(path, "/check-update") {
			refused := doRequest(t, server, method, path, input, cookies, testOrigin, "")
			if refused.status != http.StatusForbidden {
				t.Fatalf("%s %s without CSRF returned %d", method, path, refused.status)
			}
			csrf = owner.csrf
		}
		res := doRequest(t, server, method, path, input, cookies, testOrigin, csrf)
		if res.status != want || res.headers.Get("X-Request-Id") == "" {
			t.Fatalf("%s %s returned %d, want %d with request ID", method, path, res.status, want)
		}
		return res
	}

	const list = "/api/v1/skills"
	const skill = list + "/node-triage"
	remote := map[string]any{
		"source": map[string]string{
			"kind": "github", "repository": "owner/repo", "ref": ref, "path": "skills/node-triage/skill.json",
		},
		"expected_sha256": skills.SHA256Hex(initial),
	}
	custom := t.TempDir()
	remote["install_path"] = custom
	call(http.MethodPost, list, remote, 422)
	if entries, err := os.ReadDir(custom); err != nil || len(entries) != 0 {
		t.Fatalf("rejected path had side effects: %v, %d entries", err, len(entries))
	}
	delete(remote, "install_path")
	installed := decodeResponse[generated.SkillInstallation](t, call(http.MethodPost, list, remote, 201))
	if !installed.Pinned || installed.Version != "1.0.0" || installed.Scope != "global" {
		t.Fatal("installation did not preserve version, default scope and pin")
	}
	check := decodeResponse[generated.SkillUpdateCheck](t, call(http.MethodPost, skill+"/check-update", nil, 200))
	if check.UpdateAvailable || check.CurrentVersion != installed.Version || !check.Pinned {
		t.Fatal("unexpected version comparison")
	}
	upload := map[string]any{"bundle_base64": contractSkillBundle(t, "second-skill", "1.0.0")}
	call(http.MethodPost, list, upload, 201)
	capped := decodeResponse[generated.SkillPage](t, call(http.MethodGet, list+"?limit=200", nil, 200))
	if capped.Limit != 100 || len(capped.Items) != 2 || capped.HasMore {
		t.Fatal("Skill list did not return the effective limit")
	}
	call(http.MethodGet, list+"?limit=201", nil, 422)
	first := decodeResponse[generated.SkillPage](t, call(http.MethodGet, list+"?limit=1", nil, 200))
	if len(first.Items) != 1 || !first.HasMore || first.NextCursor == nil || first.Limit != 1 {
		t.Fatal("first Skill page lost its continuation")
	}
	second := decodeResponse[generated.SkillPage](t, call(http.MethodGet, list+"?limit=1&cursor="+url.QueryEscape(*first.NextCursor), nil, 200))
	if len(second.Items) != 1 || second.Items[0].Name == first.Items[0].Name || second.HasMore || second.NextCursor != nil {
		t.Fatal("invalid final Skill page")
	}
	call(http.MethodGet, list+"?cursor=!", nil, 422)
	update := map[string]any{"bundle_base64": contractSkillBundle(t, "node-triage", "2.0.0")}
	call(http.MethodPatch, skill, update, 409)
	update["pinned"] = false
	changed := decodeResponse[generated.SkillUpdateResult](t, call(http.MethodPatch, skill, update, 200))
	current := decodeResponse[generated.SkillInstallation](t, call(http.MethodGet, skill, nil, 200))
	if !changed.Updated || current.Pinned || current.Version != "2.0.0" || changed.Skill.Version != current.Version {
		t.Fatal("explicit unpin did not update the selected installation")
	}
	download := call(http.MethodGet, skill+"/download", nil, 200)
	bundle := decodeResponse[generated.SkillBundle](t, download)
	if download.headers.Get("X-FleetOps-Content-SHA256") != skills.SHA256Hex(download.body) ||
		!strings.HasPrefix(download.headers.Get("Content-Disposition"), "attachment;") || bundle.Version != current.Version {
		t.Fatal("download bytes, attachment or version mismatch")
	}
	pkg := decodeResponse[generated.SkillClientPackage](t, call(http.MethodGet, skill+"/client-package?client=codex", nil, 200))
	if pkg.Client != "codex" || len(pkg.Files) == 0 || pkg.Version != current.Version {
		t.Fatal("client package did not match installed revision")
	}
	removed := decodeResponse[generated.SkillRemoval](t, call(http.MethodDelete, skill, nil, 200))
	if removed.Skill.Name != "node-triage" {
		t.Fatal("unexpected Skill detached")
	}
	call(http.MethodGet, skill, nil, 404)

	t.Run("local installation stays local", func(t *testing.T) {
		local := app.Actor{
			Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: "fleetopsctl-local"},
			Role:      domain.RoleOwner,
			Scopes:    []domain.ResourceScope{domain.InstanceScope()},
			Transport: domain.TransportCLI,
		}
		raw := contractSkillBundle(t, "local-guide", "1.0.0")
		_, err := skillService.InstallSkill(t.Context(), local, app.SkillInstallInput{
			Source: domain.SkillSource{Kind: domain.SkillSourceBundle}, Bundle: raw,
			InstallPath: custom, Pinned: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		const path = list + "/local-guide"
		for _, request := range []struct {
			method string
			target string
			body   any
		}{
			{http.MethodPost, list, map[string]any{"bundle_base64": raw}},
			{http.MethodPatch, path, map[string]any{"bundle_base64": raw, "pinned": false}},
			{http.MethodDelete, path, nil},
		} {
			res := doRequest(t, server, request.method, request.target, request.body, cookies, testOrigin, owner.csrf)
			if res.status != http.StatusForbidden || problemCode(t, res) != app.AuthCodePermissionDenied ||
				bytes.Contains(res.body, []byte(custom)) {
				t.Fatalf("%s did not return a redacted location refusal: %d", request.method, res.status)
			}
		}
		res := doRequest(t, server, http.MethodGet, path, nil, cookies, testOrigin, "")
		if !decodeResponse[generated.SkillInstallation](t, res).Pinned {
			t.Fatal("the remote request unpinned the local installation")
		}
		if _, err := os.Stat(filepath.Join(custom, "current.json")); err != nil {
			t.Fatal(err)
		}
	})

	const configs = "/api/v1/mcp/client-configs"
	const entry = "/api/v1/users/me/mcp/client-configs/prod"
	profiles := decodeResponse[generated.MCPClientProfiles](t, call(http.MethodGet, "/api/v1/mcp/client-profiles", nil, 200))
	if len(profiles.Items) == 0 {
		t.Fatal("missing client catalogue")
	}
	input := map[string]string{"profile": "codex", "auth_kind": "static_token", "credential_ref": "automation"}
	input["client_secret"] = "unexpected-private-field"
	rejected := call(http.MethodPut, entry, input, 422)
	if bytes.Contains(rejected.body, []byte(input["client_secret"])) {
		t.Fatal("rejection echoed an unknown secret field")
	}
	delete(input, "client_secret")
	saved := decodeResponse[generated.MCPClientConfig](t, call(http.MethodPut, entry, input, 200))
	const other = "/api/v1/users/c2222222-2222-4222-8222-222222222222/mcp/client-configs/prod"
	call(http.MethodGet, other, nil, 403)
	call(http.MethodPut, other, input, 403)
	call(http.MethodDelete, other, nil, 403)
	loaded := decodeResponse[generated.MCPClientConfig](t, call(http.MethodGet, entry, nil, 200))
	page := decodeResponse[generated.MCPClientConfigs](t, call(http.MethodGet, configs, nil, 200))
	if saved.Alias != "prod" || saved.SecretRef == "" || saved.CredentialRef != "automation" ||
		loaded.Snippet != saved.Snippet || len(page.Items) != 1 || page.Items[0].Alias != saved.Alias {
		t.Fatal("saved configuration lost its owner binding or credential reference")
	}
	if len(call(http.MethodDelete, entry, nil, 204).body) != 0 {
		t.Fatal("configuration deletion must return no content")
	}
	call(http.MethodGet, entry, nil, 404)
}
