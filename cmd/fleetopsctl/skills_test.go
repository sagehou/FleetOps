package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	controlskills "github.com/sagehou/FleetOps/internal/skills"
)

func newSkillCLIStore(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	store, err := sqlitestore.New(context.Background(), sqlitestore.Config{
		Path:             filepath.Join(dir, "fleetops.db"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := store.Migrate(context.Background()); err != nil {
		_ = store.Close()
		t.Fatalf("migrate: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	return dir
}

func skillCLIDeclaration(version string) domain.SkillDeclaration {
	return domain.SkillDeclaration{
		Schema: domain.SkillSchemaV1, Name: "node-triage", Version: version,
		Description: "Read-only triage guidance for one node.", Entry: "SKILL.md",
		Files: map[string]string{"SKILL.md": "# Node triage\n\nVersion " + version + ".\n"},
	}
}

func writeSkillBundle(t *testing.T, dir, version string) (string, string) {
	t.Helper()
	bundle, err := controlskills.EncodeBundle(skillCLIDeclaration(version))
	if err != nil {
		t.Fatalf("encode bundle: %v", err)
	}
	path := filepath.Join(dir, "skill-"+version+".json")
	if err := os.WriteFile(path, bundle, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	sum := sha256.Sum256(bundle)
	return path, hex.EncodeToString(sum[:])
}

// TestSkillCLIInstallFromBundleWritesClientPackage drives the real local CLI dispatch, service,
// audit and client-package writer rather than calling the service directly.
func TestSkillCLIInstallFromBundleWritesClientPackage(t *testing.T) {
	dir := newSkillCLIStore(t)
	bundlePath, _ := writeSkillBundle(t, dir, "1.0.0")
	home := t.TempDir()
	target := filepath.Join(home, ".codex", "skills", "node-triage")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--data-dir", dir, "skills", "install",
		"--bundle-file", bundlePath, "--client", "codex", "--client-path", target, "--home", home,
	}, os.Stdin, &stdout, &stderr); err != nil {
		t.Fatalf("skills install: %v\nstderr: %s", err, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(target, "SKILL.md")); err != nil {
		t.Fatalf("client package was not written: %v", err)
	}
	if !strings.Contains(stdout.String(), `"node-triage"`) {
		t.Fatalf("install output = %s", stdout.String())
	}

	updatePath, _ := writeSkillBundle(t, dir, "2.0.0")
	stdout.Reset()
	if err := run([]string{"--data-dir", dir, "skills", "update", "--name", "node-triage",
		"--bundle-file", updatePath, "--unpin", "--client", "codex", "--client-path", target, "--home", home,
	}, os.Stdin, &stdout, &stderr); err != nil {
		t.Fatalf("skills update: %v\nstderr: %s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"version": "2.0.0"`) {
		t.Fatalf("update output = %s", stdout.String())
	}

	stdout.Reset()
	if err := run([]string{"--data-dir", dir, "skills", "uninstall", "--name", "node-triage",
		"--client-path", target,
	}, os.Stdin, &stdout, &stderr); err != nil {
		t.Fatalf("skills uninstall: %v\nstderr: %s", err, stderr.String())
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("client package survived uninstall: %v", err)
	}

	store, err := sqlitestore.New(context.Background(), sqlitestore.Config{
		Path: filepath.Join(dir, "fleetops.db"), BackupDirectory: filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = store.Close() }()
	page, err := store.Audit().ListAuditEvents(context.Background(), persistence.AuditEventFilter{}, persistence.Page{Limit: 100})
	if err != nil {
		t.Fatalf("list audit events: %v", err)
	}
	found := false
	for _, event := range page.Items {
		if event.Action == domain.AuditActionSkillUninstalled {
			found = true
		}
	}
	if !found {
		t.Fatal("CLI uninstall did not write skill.uninstalled audit")
	}
}

// TestSkillCLIGitHubCheckUpdate drives the real CLI check-update against a configured source.
func TestSkillCLIGitHubCheckUpdate(t *testing.T) {
	dir := newSkillCLIStore(t)
	version := "1.0.0"
	bundle, err := controlskills.EncodeBundle(skillCLIDeclaration(version))
	if err != nil {
		t.Fatalf("encode bundle: %v", err)
	}
	sum := sha256.Sum256(bundle)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bundle)
	}))
	defer server.Close()
	source := "owner/repo@refs/heads/main"
	args := []string{"--data-dir", dir, "skills", "install", "--repository", "owner/repo",
		"--ref", "refs/heads/main", "--path", "skill.json", "--sha256", hex.EncodeToString(sum[:]),
		"--github-source", source, "--github-base-url", server.URL}
	var stdout, stderr bytes.Buffer
	if err := run(args, os.Stdin, &stdout, &stderr); err != nil {
		t.Fatalf("GitHub install: %v\nstderr: %s", err, stderr.String())
	}
	stdout.Reset()
	if err := run([]string{"--data-dir", dir, "skills", "check-update", "--name", "node-triage",
		"--github-source", source, "--github-base-url", server.URL,
	}, os.Stdin, &stdout, &stderr); err != nil {
		t.Fatalf("check-update: %v\nstderr: %s", err, stderr.String())
	}
	var check struct {
		UpdateAvailable bool `json:"update_available"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &check); err != nil {
		t.Fatalf("decode check-update: %v\n%s", err, stdout.String())
	}
	if check.UpdateAvailable {
		t.Fatal("check-update reported an update for the installed version")
	}
}
