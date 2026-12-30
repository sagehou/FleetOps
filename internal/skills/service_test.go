package skills

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestSkillSourceVerificationRefusesMismatchAndUntrustedSource distinguishes the three source
// failure classes and proves none of them leaves an installation behind.
func TestSkillSourceVerificationRefusesMismatchAndUntrustedSource(t *testing.T) {
	t.Parallel()

	body := skillBundle(t, skillTestDeclaration("1.0.0"))
	var requests atomic.Int64
	server := newSkillGitHubServer(t, http.StatusOK, body, &requests)
	h := newSkillHarness(t, skillGitHubTrusted(server.URL))
	actor := skillOwnerActor()

	_, err := h.service.InstallSkill(h.ctx, actor, app.SkillInstallInput{
		Source: skillGitHubSource(), ExpectedSHA256: strings.Repeat("b", 64),
		Scope: domain.SkillInstallScopeGlobal,
	})
	if !errors.Is(err, domain.ErrSkillHashMismatch) {
		t.Fatalf("hash mismatch install = %v, want ErrSkillHashMismatch", err)
	}
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePreconditionFailed {
		t.Fatalf("hash mismatch error = %#v, want precondition_failed", err)
	}
	refusals := skillEventByAction(h.auditEvents(t), domain.AuditActionSkillInstallRefused)
	if len(refusals) != 1 || refusals[0].Detail["reason"] != "hash_mismatch" {
		t.Fatalf("hash mismatch refusals = %+v", refusals)
	}

	untrusted := skillGitHubSource()
	untrusted.Repository = "evil/repo"
	_, err = h.service.InstallSkill(h.ctx, actor, app.SkillInstallInput{
		Source: untrusted, ExpectedSHA256: SHA256Hex(body), Scope: domain.SkillInstallScopeGlobal,
	})
	if !errors.Is(err, domain.ErrSkillSourceUntrusted) {
		t.Fatalf("untrusted install = %v, want ErrSkillSourceUntrusted", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("untrusted source made %d HTTP request(s), want no network call after the first test", requests.Load())
	}
	events := h.auditEvents(t)
	if len(skillEventByAction(events, "authz.denied")) == 0 {
		t.Fatal("an untrusted source did not record authz.denied")
	}

	unavailableServer := newSkillGitHubServer(t, http.StatusServiceUnavailable, body, nil)
	unavailable := newSkillHarness(t, skillGitHubTrusted(unavailableServer.URL))
	_, err = unavailable.service.InstallSkill(unavailable.ctx, actor, app.SkillInstallInput{
		Source: skillGitHubSource(), ExpectedSHA256: SHA256Hex(body), Scope: domain.SkillInstallScopeGlobal,
	})
	if !errors.Is(err, domain.ErrSkillSourceUnavailable) {
		t.Fatalf("unavailable install = %v, want ErrSkillSourceUnavailable", err)
	}
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeDependencyUnavailable {
		t.Fatalf("unavailable error = %#v, want dependency_unavailable", err)
	}

	for _, harness := range []*skillHarness{h, unavailable} {
		result, listErr := harness.service.ListSkills(harness.ctx, actor, app.SkillFilter{}, app.PageRequest{Limit: 10})
		if listErr != nil {
			t.Fatalf("list after refused install: %v", listErr)
		}
		if len(result.Items) != 0 {
			t.Fatalf("refused install left %d item(s)", len(result.Items))
		}
	}
}

// TestSkillGitHubInstallVersionLockAndUpdateCheck covers the fixed source shape, version lock and
// the update path.
func TestSkillGitHubInstallVersionLockAndUpdateCheck(t *testing.T) {
	t.Parallel()

	versionOne := skillBundle(t, skillTestDeclaration("1.0.0"))
	versionTwo := skillBundle(t, skillTestDeclaration("2.0.0"))
	var mu sync.Mutex
	current := versionOne
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		payload := current
		mu.Unlock()
		_, _ = w.Write(payload)
	}))
	t.Cleanup(server.Close)
	h := newSkillHarness(t, skillGitHubTrusted(server.URL))
	actor := skillOwnerActor()

	view, err := h.service.InstallSkill(h.ctx, actor, app.SkillInstallInput{
		Source: skillGitHubSource(), ExpectedSHA256: SHA256Hex(versionOne),
		Scope: domain.SkillInstallScopeGlobal, Pinned: true,
	})
	if err != nil {
		t.Fatalf("install GitHub skill: %v", err)
	}
	if view.Install.Version != "1.0.0" || !view.Install.Pinned {
		t.Fatalf("installed view = %+v, want pinned 1.0.0", view.Install)
	}
	projectView, err := h.service.InstallSkill(h.ctx, actor, app.SkillInstallInput{
		Source: skillGitHubSource(), ExpectedSHA256: SHA256Hex(versionOne),
		Scope: domain.SkillInstallScopeProject, ScopeKey: "project-one", Pinned: true,
	})
	if err != nil {
		t.Fatalf("install project-scoped skill: %v", err)
	}
	if projectView.Install.Scope != domain.SkillInstallScopeProject || projectView.Install.ScopeKey != "project-one" {
		t.Fatalf("project install = %+v", projectView.Install)
	}

	mu.Lock()
	current = versionTwo
	mu.Unlock()
	check, err := h.service.CheckSkillUpdate(h.ctx, actor, "node-triage", app.SkillFilter{})
	if err != nil {
		t.Fatalf("check update: %v", err)
	}
	if check.AvailableVersion != "2.0.0" || !check.UpdateAvailable || !check.Pinned {
		t.Fatalf("update check = %+v, want available 2.0.0 on a pinned install", check)
	}

	_, err = h.service.UpdateSkill(h.ctx, actor, app.SkillUpdateInput{
		Name: "node-triage", Scope: domain.SkillInstallScopeGlobal,
		Source: skillGitHubSource(), ExpectedSHA256: SHA256Hex(versionTwo),
	})
	if !errors.Is(err, domain.ErrSkillPinned) {
		t.Fatalf("pinned update = %v, want ErrSkillPinned", err)
	}
	unpinned := false
	result, err := h.service.UpdateSkill(h.ctx, actor, app.SkillUpdateInput{
		Name: "node-triage", Scope: domain.SkillInstallScopeGlobal,
		Source: skillGitHubSource(), ExpectedSHA256: SHA256Hex(versionTwo), Pinned: &unpinned,
	})
	if err != nil {
		t.Fatalf("unpinned update: %v", err)
	}
	if !result.Updated || result.Skill.Install.Version != "2.0.0" || result.PreviousVersion != "1.0.0" {
		t.Fatalf("update result = %+v", result)
	}
	if result.Skill.Install.Pinned {
		t.Fatal("the explicit unpin was not persisted")
	}
	projectAfter, err := h.service.GetSkill(h.ctx, actor, "node-triage", app.SkillFilter{
		Scope: domain.SkillInstallScopeProject, ScopeKey: "project-one",
	})
	if err != nil {
		t.Fatalf("get project-scoped skill after global update: %v", err)
	}
	if projectAfter.Install.Version != "1.0.0" || !projectAfter.Install.Pinned {
		t.Fatalf("project lock changed after a global update: %+v", projectAfter.Install)
	}
	audits := skillEventByAction(h.auditEvents(t), domain.AuditActionSkillUpdated)
	if len(audits) != 1 || audits[0].Detail["previous_version"] != "1.0.0" {
		t.Fatalf("update audit = %+v", audits)
	}
	check, err = h.service.CheckSkillUpdate(h.ctx, actor, "node-triage", app.SkillFilter{})
	if err != nil {
		t.Fatalf("check update after update: %v", err)
	}
	if check.UpdateAvailable {
		t.Fatalf("update check after update = %+v, want up to date", check)
	}
}

// TestSkillPermissionNonEscalationAndAgentCeiling proves a Skill cannot widen the installer's or
// an Agent's effective grants.
func TestSkillPermissionNonEscalationAndAgentCeiling(t *testing.T) {
	t.Parallel()

	h := newSkillHarness(t, GitHubConfig{})
	owner := skillOwnerActor()

	escalating := skillTestDeclaration("1.0.0")
	escalating.RequiredPermissions = []domain.Permission{domain.PermissionEvidenceExport}
	escalatingBundle := skillBundle(t, escalating)
	custom := owner
	custom.Permissions = []domain.Permission{
		domain.PermissionSkillsRead, domain.PermissionSkillsManage,
		domain.PermissionNodesRead, domain.PermissionResourcesRead,
	}
	_, err := h.service.InstallSkill(h.ctx, custom, app.SkillInstallInput{
		Source: skillBundleSource(escalatingBundle), Bundle: escalatingBundle,
		ExpectedSHA256: SHA256Hex(escalatingBundle), Scope: domain.SkillInstallScopeGlobal,
	})
	if !errors.Is(err, domain.ErrSkillPermissionEscalation) {
		t.Fatalf("escalating install = %v, want ErrSkillPermissionEscalation", err)
	}
	if len(skillEventByAction(h.auditEvents(t), "authz.denied")) == 0 {
		t.Fatal("permission escalation did not record authz.denied")
	}

	h.installBundle(t, owner, skillTestDeclaration("1.0.0"))
	ownerID := owner.Principal.ID
	missingPermission := app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-missing"},
		Permissions:    []domain.Permission{domain.PermissionSkillsRead},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindInventory},
		GrantsResolved: true, OwningUserID: &ownerID,
		Scopes: []domain.ResourceScope{domain.InstanceScope()}, Transport: domain.TransportMCP,
	}
	_, err = h.service.InvokeSkill(h.ctx, missingPermission, app.SkillInvokeInput{
		Name: "node-triage", Scope: domain.SkillInstallScopeGlobal, Parameters: map[string]string{"node_id": "node-x"},
	})
	if !errors.Is(err, domain.ErrSkillPermissionEscalation) {
		t.Fatalf("Agent missing permission = %v, want ErrSkillPermissionEscalation", err)
	}

	missingCapability := missingPermission
	missingCapability.Principal.ID = "agent-no-capability"
	missingCapability.Permissions = []domain.Permission{
		domain.PermissionSkillsRead, domain.PermissionNodesRead, domain.PermissionResourcesRead,
	}
	missingCapability.Capabilities = nil
	_, err = h.service.InvokeSkill(h.ctx, missingCapability, app.SkillInvokeInput{
		Name: "node-triage", Scope: domain.SkillInstallScopeGlobal, Parameters: map[string]string{"node_id": "node-x"},
	})
	if !errors.Is(err, domain.ErrSkillCapabilityEscalation) {
		t.Fatalf("Agent missing capability = %v, want ErrSkillCapabilityEscalation", err)
	}

	allowed := missingCapability
	allowed.Principal.ID = "agent-allowed"
	allowed.Capabilities = []domain.AgentCapabilityKind{contract.AgentCapabilityKindInventory}
	invocation, err := h.service.InvokeSkill(h.ctx, allowed, app.SkillInvokeInput{
		Name: "node-triage", Scope: domain.SkillInstallScopeGlobal, Parameters: map[string]string{"node_id": "node-x"},
	})
	if err != nil {
		t.Fatalf("Agent invoke: %v", err)
	}
	if !strings.Contains(invocation.Content, "node-x") {
		t.Fatalf("rendered content does not contain the declared parameter: %q", invocation.Content)
	}
}

// TestSkillAtomicInstallRollsBackOnFailure forces the post-pointer commit to fail and proves the
// previous live pointer and database revision survive.
func TestSkillAtomicInstallRollsBackOnFailure(t *testing.T) {
	t.Parallel()

	h := newSkillHarness(t, GitHubConfig{})
	owner := skillOwnerActor()
	h.installBundle(t, owner, skillTestDeclaration("1.0.0"))
	pointerPath := filepath.Join(skillBaseDirectory(h, "node-triage"), "current.json")
	before, err := os.ReadFile(pointerPath)
	if err != nil {
		t.Fatalf("read initial pointer: %v", err)
	}
	h.service.installer.CommitHook = func() error { return errors.New("injected commit failure") }
	versionTwo := skillBundle(t, skillTestDeclaration("2.0.0"))
	_, err = h.service.UpdateSkill(h.ctx, owner, app.SkillUpdateInput{
		Name: "node-triage", Scope: domain.SkillInstallScopeGlobal,
		Source: skillBundleSource(versionTwo), Bundle: versionTwo, ExpectedSHA256: SHA256Hex(versionTwo),
	})
	if err == nil {
		t.Fatal("update succeeded despite the injected commit failure")
	}
	after, err := os.ReadFile(pointerPath)
	if err != nil {
		t.Fatalf("read pointer after rollback: %v", err)
	}
	if string(after) != string(before) {
		t.Fatalf("pointer changed across rollback:\n before %s\n after  %s", before, after)
	}
	view, err := h.service.GetSkill(h.ctx, owner, "node-triage", app.SkillFilter{})
	if err != nil {
		t.Fatalf("get skill after rollback: %v", err)
	}
	if view.Install.Version != "1.0.0" {
		t.Fatalf("stored version after rollback = %s, want 1.0.0", view.Install.Version)
	}
	if _, statErr := os.Stat(skillVersionDirectory(h, "node-triage", "2.0.0", SHA256Hex(versionTwo))); !os.IsNotExist(statErr) {
		t.Fatalf("new version directory survived rollback: %v", statErr)
	}
}

// TestSkillUninstallDoesNotAffectRunningTask proves uninstall removes the Skill package without
// touching task rows. Tasks do not bind Skill versions in this Issue; the running task here is a
// guard that uninstall never performs a task write.
func TestSkillUninstallDoesNotAffectRunningTask(t *testing.T) {
	t.Parallel()

	h := newSkillHarness(t, GitHubConfig{})
	owner := skillOwnerActor()
	view := h.installBundle(t, owner, skillTestDeclaration("1.0.0"))
	taskID := h.createRunningTask(t)
	result, err := h.service.UninstallSkill(h.ctx, owner, "node-triage", app.SkillFilter{})
	if err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if result.Skill.Install.Status != domain.SkillInstallStatusUninstalled {
		t.Fatalf("uninstall status = %s", result.Skill.Install.Status)
	}
	if _, err := os.Stat(filepath.Join(skillBaseDirectory(h, "node-triage"), "current.json")); !os.IsNotExist(err) {
		t.Fatalf("live pointer survived uninstall: %v", err)
	}
	if _, err := os.Stat(skillVersionDirectory(h, "node-triage", view.Install.Version, view.Install.ContentSHA256)); !os.IsNotExist(err) {
		t.Fatalf("version directory survived uninstall: %v", err)
	}
	task, err := h.store.Tasks().GetTask(h.ctx, taskID)
	if err != nil {
		t.Fatalf("get running task: %v", err)
	}
	if task.Status() != contract.TaskStatusRunning {
		t.Fatalf("task status after uninstall = %s, want running", task.Status())
	}
	_, err = h.service.InvokeSkill(h.ctx, owner, app.SkillInvokeInput{
		Name: "node-triage", Scope: domain.SkillInstallScopeGlobal, Parameters: map[string]string{"node_id": "node-x"},
	})
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeNotFound {
		t.Fatalf("invoke after uninstall = %v, want not_found", err)
	}
	if len(skillEventByAction(h.auditEvents(t), domain.AuditActionSkillInvokeRefused)) == 0 {
		t.Fatal("refused invocation after uninstall was not audited")
	}
}

// TestSkillAuditRecordsWhoSkillVersionSourceHashResult checks the required audit fields on every
// successful operation.
func TestSkillAuditRecordsWhoSkillVersionSourceHashResult(t *testing.T) {
	t.Parallel()

	h := newSkillHarness(t, GitHubConfig{})
	owner := skillOwnerActor()
	versionOne := skillTestDeclaration("1.0.0")
	h.installBundle(t, owner, versionOne)
	h.updateBundle(t, owner, skillTestDeclaration("2.0.0"), nil)
	if _, err := h.service.InvokeSkill(h.ctx, owner, app.SkillInvokeInput{
		Name: "node-triage", Scope: domain.SkillInstallScopeGlobal, Parameters: map[string]string{"node_id": "node-x"},
	}); err != nil {
		t.Fatalf("invoke: %v", err)
	}
	if _, err := h.service.UninstallSkill(h.ctx, owner, "node-triage", app.SkillFilter{}); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	events := h.auditEvents(t)
	checked := map[string]bool{
		domain.AuditActionSkillInstalled:   false,
		domain.AuditActionSkillUpdated:     false,
		domain.AuditActionSkillInvoked:     false,
		domain.AuditActionSkillUninstalled: false,
	}
	for _, event := range events {
		if _, ok := checked[event.Action]; !ok {
			continue
		}
		checked[event.Action] = true
		if event.Actor.Principal.ID != owner.Principal.ID {
			t.Errorf("%s actor = %q, want %q", event.Action, event.Actor.Principal.ID, owner.Principal.ID)
		}
		if event.Detail["skill"] != "node-triage" {
			t.Errorf("%s detail skill = %v", event.Action, event.Detail["skill"])
		}
		if event.Detail["version"] == "" || event.Detail["source_sha256"] == "" || event.Detail["result"] == "" {
			t.Errorf("%s detail is incomplete: %+v", event.Action, event.Detail)
		}
	}
	for action, seen := range checked {
		if !seen {
			t.Errorf("audit action %s was not recorded", action)
		}
	}
	updated := skillEventByAction(events, domain.AuditActionSkillUpdated)
	if len(updated) != 1 || updated[0].Detail["previous_version"] != "1.0.0" {
		t.Fatalf("updated audit = %+v", updated)
	}
	invoked := skillEventByAction(events, domain.AuditActionSkillInvoked)
	if len(invoked) != 1 || invoked[0].Detail["result"] != "rendered" {
		t.Fatalf("invoked audit = %+v", invoked)
	}
}

// TestSkillDynamicContextFiltersByCurrentPermissions proves the Render path re-reads the caller's
// current scope and never leaks a revoked Resource or a credential-shaped display name.
func TestSkillDynamicContextFiltersByCurrentPermissions(t *testing.T) {
	t.Parallel()

	h := newSkillHarness(t, GitHubConfig{})
	owner := skillOwnerActor()
	firstNode := h.seedNode(t, "node-first")
	secondNode := h.seedNode(t, "node-second")
	h.seedResource(t, "systemd:first", contract.ResourceKindSystemdUnit, firstNode, "first.service")
	h.seedResource(t, "systemd:second", contract.ResourceKindSystemdUnit, secondNode, "second.service")
	h.seedResource(t, "systemd:secret", contract.ResourceKindSystemdUnit, firstNode, "bearer "+strings.Repeat("a", 20))

	declaration := skillTestDeclaration("1.0.0")
	declaration.Parameters = nil
	declaration.Context = &domain.SkillContextSpec{ResourceKinds: []domain.ResourceKind{contract.ResourceKindSystemdUnit}}
	declaration.Files = map[string]string{"SKILL.md": "# Context\n\nReview the listed units.\n"}
	h.installBundle(t, owner, declaration)

	instanceView, err := h.service.InvokeSkill(h.ctx, owner, app.SkillInvokeInput{
		Name: "node-triage", Scope: domain.SkillInstallScopeGlobal,
	})
	if err != nil {
		t.Fatalf("instance invoke: %v", err)
	}
	if len(instanceView.Context) != 3 {
		t.Fatalf("instance context = %d resource(s), want 3", len(instanceView.Context))
	}

	narrow := owner
	narrow.Principal.ID = "owner-narrow"
	narrow.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: firstNode}}
	narrowView, err := h.service.InvokeSkill(h.ctx, narrow, app.SkillInvokeInput{
		Name: "node-triage", Scope: domain.SkillInstallScopeGlobal,
	})
	if err != nil {
		t.Fatalf("narrow invoke: %v", err)
	}
	if len(narrowView.Context) != 2 {
		t.Fatalf("narrow context = %d resource(s), want 2", len(narrowView.Context))
	}
	for _, resource := range narrowView.Context {
		if resource.NodeID == nil || *resource.NodeID != firstNode {
			t.Fatalf("narrow context leaked a resource outside the grant: %+v", resource)
		}
	}
	if strings.Contains(narrowView.Content, strings.Repeat("a", 20)) {
		t.Fatal("the rendered context leaked a credential-shaped display name")
	}
	if strings.Contains(narrowView.Content, "second.service") {
		t.Fatal("the rendered context leaked a revoked Resource")
	}
}

// TestSkillDownloadAndReinstallBundle covers the service-level download and bundle-upload path.
// The real Web and CLI adapters are covered by TestSkillHTTPInstallFromBundle and
// TestSkillCLIInstallFromBundleWritesClientPackage.
func TestSkillDownloadAndReinstallBundle(t *testing.T) {
	t.Parallel()

	h := newSkillHarness(t, GitHubConfig{})
	owner := skillOwnerActor()
	h.installBundle(t, owner, skillTestDeclaration("1.0.0"))
	download, err := h.service.DownloadSkill(h.ctx, owner, "node-triage", app.SkillFilter{})
	if err != nil {
		t.Fatalf("download skill: %v", err)
	}
	if download.BundleSHA256 != SHA256Hex(download.Bytes) || download.Filename == "" {
		t.Fatalf("download = %+v", download)
	}
	if _, err := h.service.UninstallSkill(h.ctx, owner, "node-triage", app.SkillFilter{}); err != nil {
		t.Fatalf("uninstall before reinstall: %v", err)
	}
	if _, err := h.service.InstallSkill(h.ctx, owner, app.SkillInstallInput{
		Source: domain.SkillSource{Kind: domain.SkillSourceBundle, SHA256: download.BundleSHA256},
		Bundle: download.Bytes, ExpectedSHA256: download.BundleSHA256, Scope: domain.SkillInstallScopeGlobal,
	}); err != nil {
		t.Fatalf("install downloaded bundle: %v", err)
	}
	_, err = h.service.InstallSkill(h.ctx, owner, app.SkillInstallInput{
		Source: domain.SkillSource{Kind: domain.SkillSourceBundle, SHA256: download.BundleSHA256},
		Bundle: download.Bytes, ExpectedSHA256: strings.Repeat("c", 64), Scope: domain.SkillInstallScopeGlobal,
	})
	if !errors.Is(err, domain.ErrSkillHashMismatch) {
		t.Fatalf("bundle hash mismatch = %v, want ErrSkillHashMismatch", err)
	}
}

// TestSkillCustomInstallPath covers the explicit arbitrary path accepted by an operator.
func TestSkillCustomInstallPath(t *testing.T) {
	t.Parallel()

	h := newSkillHarness(t, GitHubConfig{})
	owner := skillOwnerActor()
	owner.Transport = domain.TransportCLI
	data := skillBundle(t, skillTestDeclaration("1.0.0"))
	custom := filepath.Join(t.TempDir(), "custom", "node-triage")
	view, err := h.service.InstallSkill(h.ctx, owner, app.SkillInstallInput{
		Source: skillBundleSource(data), Bundle: data, ExpectedSHA256: SHA256Hex(data),
		Scope: domain.SkillInstallScopeGlobal, InstallPath: custom,
	})
	if err != nil {
		t.Fatalf("custom-path install: %v", err)
	}
	if view.Install.InstallPath != custom {
		t.Fatalf("install path = %q, want %q", view.Install.InstallPath, custom)
	}
	if _, err := os.Stat(filepath.Join(custom, "current.json")); err != nil {
		t.Fatalf("custom install pointer is missing: %v", err)
	}
	if _, err := h.service.UninstallSkill(h.ctx, owner, "node-triage", app.SkillFilter{}); err != nil {
		t.Fatalf("custom-path uninstall: %v", err)
	}
	if _, err := os.Stat(filepath.Join(custom, "current.json")); !os.IsNotExist(err) {
		t.Fatalf("custom install pointer survived uninstall: %v", err)
	}
}

// TestSkillUnauthorizedReturns403AndAuthzDenied covers the negative authorization path.
func TestSkillUnauthorizedReturns403AndAuthzDenied(t *testing.T) {
	t.Parallel()

	h := newSkillHarness(t, GitHubConfig{})
	viewer := skillViewerActor()
	data := skillBundle(t, skillTestDeclaration("1.0.0"))
	_, err := h.service.InstallSkill(h.ctx, viewer, app.SkillInstallInput{
		Source: skillBundleSource(data), Bundle: data, ExpectedSHA256: SHA256Hex(data),
		Scope: domain.SkillInstallScopeGlobal,
	})
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePermissionDenied || authErr.Status != 403 {
		t.Fatalf("viewer install = %#v, want 403 permission_denied", err)
	}
	denials := skillEventByAction(h.auditEvents(t), "authz.denied")
	if len(denials) == 0 {
		t.Fatal("viewer install did not record authz.denied")
	}
	if len(skillEventByAction(h.auditEvents(t), domain.AuditActionSkillInstallRefused)) == 0 {
		t.Fatal("viewer install did not record skill.install_refused")
	}

	noSkills := app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: "no-skills"},
		Role:        domain.RoleOwner,
		Permissions: []domain.Permission{domain.PermissionNodesRead},
		Scopes:      []domain.ResourceScope{domain.InstanceScope()}, Transport: domain.TransportREST,
	}
	_, err = h.service.ListSkills(h.ctx, noSkills, app.SkillFilter{}, app.PageRequest{Limit: 10})
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePermissionDenied {
		t.Fatalf("list without skills.read = %v, want permission_denied", err)
	}
}
