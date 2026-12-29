package skills

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

func requireLocationDenied(t *testing.T, err error) {
	t.Helper()
	refusal, ok := app.AsAuthError(err)
	if !ok || refusal.Code != app.AuthCodePermissionDenied || refusal.Status != 403 {
		t.Fatalf("expected installation location denial, got %v", err)
	}
}

func TestSkillStoredLocationBoundary(t *testing.T) {
	t.Parallel()
	h := newSkillHarness(t, GitHubConfig{})
	local, remote := skillOwnerActor(), skillOwnerActor()
	local.Transport = domain.TransportCLI
	data := skillBundle(t, skillTestDeclaration("1.0.0"))
	custom := filepath.Join(t.TempDir(), "custom-project", "node-triage")
	input := app.SkillInstallInput{
		Source: skillBundleSource(data), Bundle: data, Pinned: true, InstallPath: custom,
		Scope: domain.SkillInstallScopeProject, ScopeKey: "primary",
	}
	_, err := h.service.InstallSkill(h.ctx, remote, input)
	requireLocationDenied(t, err)
	installed, err := h.service.InstallSkill(h.ctx, local, input)
	if err != nil {
		t.Fatal(err)
	}
	readPointer := func() []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(custom, currentPointerName))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before := readPointer()
	service, err := New(Config{
		Store: h.store, AuditTx: h.service.audit, Denials: h.denials,
		Clock: h.clock, InstallRoot: h.installRoot,
	})
	if err != nil {
		t.Fatal(err)
	}
	input.InstallPath = ""
	filter := app.SkillFilter{Scope: input.Scope, ScopeKey: input.ScopeKey}
	_, err = service.InstallSkill(h.ctx, remote, input)
	requireLocationDenied(t, err)
	unpin := false
	update := app.SkillUpdateInput{
		Name: installed.Skill.Name, Scope: input.Scope, ScopeKey: input.ScopeKey,
		Source: input.Source, Bundle: data, Pinned: &unpin,
	}
	_, err = service.UpdateSkill(h.ctx, remote, update)
	requireLocationDenied(t, err)
	update.Bundle = skillBundle(t, skillTestDeclaration("2.0.0"))
	update.Source = skillBundleSource(update.Bundle)
	_, err = service.UpdateSkill(h.ctx, remote, update)
	requireLocationDenied(t, err)
	_, err = service.UninstallSkill(h.ctx, remote, update.Name, filter)
	requireLocationDenied(t, err)
	current, err := service.GetSkill(h.ctx, remote, update.Name, filter)
	if err != nil || !current.Install.Pinned || current.Install.RevisionID != installed.Install.RevisionID ||
		current.Install.InstallPath != custom || !bytes.Equal(readPointer(), before) {
		t.Fatalf("refused operation changed the custom installation: %v", err)
	}
	if versions, err := os.ReadDir(filepath.Join(custom, versionsDirName)); err != nil || len(versions) != 1 {
		t.Fatalf("version directory changed: %v", err)
	}
	if _, err := service.UpdateSkill(h.ctx, local, update); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UninstallSkill(h.ctx, local, update.Name, filter); err != nil {
		t.Fatal(err)
	}
	_, err = service.InstallSkill(h.ctx, remote, input)
	requireLocationDenied(t, err)
	if _, err := os.Stat(filepath.Join(custom, currentPointerName)); !os.IsNotExist(err) {
		t.Fatal("remote reinstall restored a detached pointer")
	}
	if _, err := os.Stat(filepath.Join(h.installRoot, "project", "primary")); !os.IsNotExist(err) {
		t.Fatal("remote reinstall silently fell back to another directory")
	}
	events := h.auditEvents(t)
	for _, tc := range []struct {
		action string
		want   int
	}{
		{domain.AuditActionSkillInstallRefused, 3},
		{domain.AuditActionSkillUpdateRefused, 2},
		{domain.AuditActionSkillUninstallRefused, 1},
		{"authz.denied", 6},
	} {
		action, want := tc.action, tc.want
		matches := skillEventByAction(events, action)
		if len(matches) != want {
			t.Fatalf("%s recorded %d times, want %d", action, len(matches), want)
		}
		for _, event := range matches {
			raw, err := json.Marshal(event)
			if err != nil || bytes.Contains(raw, []byte(custom)) || event.Detail["reason"] != "skill_install_location_denied" {
				t.Fatalf("invalid or unredacted refusal for %s", action)
			}
		}
	}
}

func TestSkillManagedDirectoryLinks(t *testing.T) {
	t.Parallel()
	h := newSkillHarness(t, GitHubConfig{})
	owner := skillOwnerActor()
	data := skillBundle(t, skillTestDeclaration("1.0.0"))
	input := app.SkillInstallInput{
		Source: skillBundleSource(data), Bundle: data, Scope: domain.SkillInstallScopeProject, ScopeKey: "sample",
	}
	outside := t.TempDir()
	project := filepath.Join(h.installRoot, "project")
	if err := os.Symlink(outside, project); err != nil {
		t.Fatal(err)
	}
	_, err := h.service.InstallSkill(h.ctx, owner, input)
	requireLocationDenied(t, err)
	if err := os.Remove(project); err != nil {
		t.Fatal(err)
	}
	view, err := h.service.InstallSkill(h.ctx, owner, input)
	if err != nil {
		t.Fatal(err)
	}
	base := view.Install.InstallPath
	filter := app.SkillFilter{Scope: input.Scope, ScopeKey: input.ScopeKey}
	revision := filepath.Join(versionsDirName, view.Install.Version+"-"+view.Install.ContentSHA256[:12])
	for _, leaf := range []string{currentPointerName, versionsDirName, revision} {
		path := filepath.Join(base, leaf)
		if err := os.Rename(path, path+".saved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, path); err != nil {
			t.Fatal(err)
		}
		_, err := h.service.InstallSkill(h.ctx, owner, input)
		requireLocationDenied(t, err)
		_, err = h.service.UninstallSkill(h.ctx, owner, view.Skill.Name, filter)
		requireLocationDenied(t, err)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".saved", path); err != nil {
			t.Fatal(err)
		}
	}
	if contents, err := os.ReadDir(outside); err != nil || len(contents) != 0 {
		t.Fatal("linked directory was modified")
	}
	local := owner
	local.Transport = domain.TransportCLI
	for _, bad := range []string{string(filepath.Separator), h.installRoot, filepath.Join(project, "other", view.Skill.Name)} {
		legacy := view.Install
		legacy.InstallPath = bad
		if err := h.store.Skills().UpsertSkillInstall(h.ctx, legacy); err != nil {
			t.Fatal(err)
		}
		for _, caller := range []app.Actor{owner, local} {
			_, err := h.service.InstallSkill(h.ctx, caller, input)
			requireLocationDenied(t, err)
		}
	}
	if err := h.store.Skills().UpsertSkillInstall(h.ctx, view.Install); err != nil {
		t.Fatal(err)
	}
	if _, err := h.service.UninstallSkill(h.ctx, owner, view.Skill.Name, filter); err != nil {
		t.Fatal(err)
	}
}
