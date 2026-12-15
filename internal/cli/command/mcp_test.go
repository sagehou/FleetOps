package command_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/cli/command"
	"github.com/sagehou/FleetOps/internal/cli/output"
)

// mcpHarness runs local-only MCP client commands against a temporary home directory.
type mcpHarness struct {
	t      *testing.T
	stdout bytes.Buffer
	stderr bytes.Buffer
	home   string
	stdin  *bytes.Reader
}

// newMCPHarness builds one isolated local environment.
func newMCPHarness(t *testing.T, stdin string) *mcpHarness {
	t.Helper()
	return &mcpHarness{t: t, home: t.TempDir(), stdin: bytes.NewReader([]byte(stdin))}
}

// run executes one command line.
func (h *mcpHarness) run(args ...string) int {
	h.t.Helper()
	var calls int
	env := command.Environment{
		Stdout:  &h.stdout,
		Stderr:  &h.stderr,
		HomeDir: h.home,
		GOOS:    "linux",
		Now: func() time.Time {
			calls++
			return time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC).Add(time.Duration(calls) * time.Second)
		},
		ConfigPath:       filepath.Join(h.home, "cli-config.json"),
		CredentialStream: h.stdin,
	}
	return command.Run(h.t.Context(), env, args)
}

// installArgs is the shared command prefix with the temporary overrides.
func (h *mcpHarness) installArgs(extra ...string) []string {
	return append([]string{
		"mcp", "config", "install",
		"--profile", "codex",
		"--alias", "prod",
		"--endpoint", "https://fleetops.example.test/mcp",
		"--contract-version", "2026-07-28",
		"--scope", "mcp.read",
		"--config-path", filepath.Join(h.home, "codex", "config.toml"),
		"--state", filepath.Join(h.home, "state", "mcp-clients.json"),
		"--secret-dir", filepath.Join(h.home, "secrets"),
	}, extra...)
}

// TestMCPGeneratePrintsAPasteReadyEntry proves the template command writes nothing and leaks no
// secret.
func TestMCPGeneratePrintsAPasteReadyEntry(t *testing.T) {
	harness := newMCPHarness(t, "")
	code := harness.run("mcp", "config", "generate",
		"--profile", "codex",
		"--alias", "prod",
		"--endpoint", "https://fleetops.example.test/mcp",
		"--contract-version", "2026-07-28",
		"--scope", "mcp.read",
	)
	if code != output.ExitOK {
		t.Fatalf("exit = %d: %s", code, harness.stderr.String())
	}
	if !strings.Contains(harness.stdout.String(), "[mcp_servers.prod]") {
		t.Fatalf("stdout does not contain the entry:\n%s", harness.stdout.String())
	}
	if strings.Contains(harness.stdout.String(), "fms_") || strings.Contains(harness.stdout.String(), "fmcs_") {
		t.Fatalf("stdout contains a secret-shaped value:\n%s", harness.stdout.String())
	}
	if _, err := os.Stat(filepath.Join(harness.home, "codex", "config.toml")); !os.IsNotExist(err) {
		t.Fatal("generate wrote a configuration file")
	}

	harness = newMCPHarness(t, "")
	code = harness.run("mcp", "config", "generate",
		"--profile", "codex",
		"--alias", "prod",
		"--endpoint", "https://fleetops.example.test/mcp",
		"--contract-version", "2026-07-28",
		"--output", "json",
	)
	if code != output.ExitOK {
		t.Fatalf("json exit = %d: %s", code, harness.stderr.String())
	}
	var artifact struct {
		Alias   string `json:"Alias"`
		Snippet string `json:"Snippet"`
	}
	if err := json.Unmarshal(harness.stdout.Bytes(), &artifact); err != nil {
		t.Fatalf("decode json: %v\n%s", err, harness.stdout.String())
	}
	if artifact.Alias != "prod" || artifact.Snippet == "" {
		t.Fatalf("artifact = %+v", artifact)
	}
}

// TestMCPInstallWritesProtectedFilesAndKeepsTheSecretOutOfTheConfiguration proves the install path:
// the credential lands in a 0600 keystore file, the configuration carries only a placeholder and
// the state file records the installation.
func TestMCPInstallWritesProtectedFilesAndKeepsTheSecretOutOfTheConfiguration(t *testing.T) {
	harness := newMCPHarness(t, "fms_cli-installed-secret\n")
	if code := harness.run(harness.installArgs("--secret-stdin")...); code != output.ExitOK {
		t.Fatalf("exit = %d: %s", code, harness.stderr.String())
	}
	configPath := filepath.Join(harness.home, "codex", "config.toml")
	content, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read the configuration: %v", err)
	}
	if strings.Contains(string(content), "fms_cli-installed-secret") {
		t.Fatalf("the configuration contains the secret:\n%s", content)
	}
	if !strings.Contains(string(content), "${FLEETOPS_MCP_TOKEN}") {
		t.Fatalf("the configuration does not carry the placeholder:\n%s", content)
	}
	secretPath := filepath.Join(harness.home, "secrets", "mcp-prod")
	info, err := os.Stat(secretPath)
	if err != nil {
		t.Fatalf("stat the keystore file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("keystore mode = %o, want 0600", info.Mode().Perm())
	}
	stored, err := os.ReadFile(secretPath)
	if err != nil || strings.TrimSpace(string(stored)) != "fms_cli-installed-secret" {
		t.Fatalf("stored secret = %q, err = %v", stored, err)
	}
	stateInfo, err := os.Stat(filepath.Join(harness.home, "state", "mcp-clients.json"))
	if err != nil || stateInfo.Mode().Perm() != 0o600 {
		t.Fatalf("state file = %v, err = %v", stateInfo, err)
	}
	if strings.Contains(harness.stdout.String(), "fms_cli-installed-secret") {
		t.Fatal("the command output contains the secret")
	}

	harness.stdout.Reset()
	if code := harness.run("mcp", "config", "list",
		"--state", filepath.Join(harness.home, "state", "mcp-clients.json"),
		"--secret-dir", filepath.Join(harness.home, "secrets"),
	); code != output.ExitOK {
		t.Fatalf("list exit = %d: %s", code, harness.stderr.String())
	}
	if !strings.Contains(harness.stdout.String(), "prod") || !strings.Contains(harness.stdout.String(), "codex") {
		t.Fatalf("list output = %s", harness.stdout.String())
	}
}

// TestMCPInstallRefusesASecretOnTheCommandLine proves there is no argv path for a credential.
func TestMCPInstallRefusesASecretOnTheCommandLine(t *testing.T) {
	harness := newMCPHarness(t, "")
	code := harness.run(harness.installArgs("--secret", "fms_argv-secret")...)
	if code == output.ExitOK {
		t.Fatal("a secret on the command line was accepted")
	}
	if _, err := os.Stat(filepath.Join(harness.home, "codex", "config.toml")); !os.IsNotExist(err) {
		t.Fatal("a refused invocation still wrote a configuration")
	}
}

// TestMCPStatusReportsStaleContract proves the freshness command distinguishes a stale revision.
func TestMCPStatusReportsStaleContract(t *testing.T) {
	harness := newMCPHarness(t, "")
	if code := harness.run(harness.installArgs()...); code != output.ExitOK {
		t.Fatalf("install exit = %d: %s", code, harness.stderr.String())
	}
	harness.stdout.Reset()
	code := harness.run("mcp", "config", "status",
		"--endpoint", "https://fleetops.example.test/mcp",
		"--contract-version", "2026-08-01",
		"--scope", "mcp.read",
		"--state", filepath.Join(harness.home, "state", "mcp-clients.json"),
		"--secret-dir", filepath.Join(harness.home, "secrets"),
	)
	if code != output.ExitOK {
		t.Fatalf("status exit = %d: %s", code, harness.stderr.String())
	}
	if !strings.Contains(harness.stdout.String(), "stale_version") {
		t.Fatalf("status output = %s", harness.stdout.String())
	}
}

// TestMCPUpdateAndRollbackRestoreThePreviousFile proves a hand edit is preserved by rollback and
// that the update path refuses to overwrite it silently.
func TestMCPUpdateAndRollbackRestoreThePreviousFile(t *testing.T) {
	harness := newMCPHarness(t, "")
	configPath := filepath.Join(harness.home, "codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatalf("create the configuration directory: %v", err)
	}
	original := "model = \"gpt-5\"\n"
	if err := os.WriteFile(configPath, []byte(original), 0o600); err != nil {
		t.Fatalf("seed the configuration: %v", err)
	}
	if code := harness.run(harness.installArgs()...); code != output.ExitOK {
		t.Fatalf("install exit = %d: %s", code, harness.stderr.String())
	}
	installed, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read the configuration: %v", err)
	}
	edited := strings.Replace(string(installed), "streamable_http", "hand-edited", 1)
	if err := os.WriteFile(configPath, []byte(edited), 0o600); err != nil {
		t.Fatalf("edit the configuration: %v", err)
	}
	statePath := filepath.Join(harness.home, "state", "mcp-clients.json")
	secretDir := filepath.Join(harness.home, "secrets")
	harness.stdout.Reset()
	updateArgs := []string{"mcp", "config", "update",
		"--endpoint", "https://fleetops.example.test/mcp",
		"--contract-version", "2026-08-01",
		"--state", statePath,
		"--secret-dir", secretDir,
		"prod"}
	if code := harness.run(updateArgs...); code == output.ExitOK {
		t.Fatal("the update overwrote a hand-edited entry")
	}
	if current, readErr := os.ReadFile(configPath); readErr != nil || string(current) != edited {
		t.Fatalf("the refused update still rewrote the file: %v", readErr)
	}
	rollbackArgs := []string{"mcp", "config", "rollback",
		"--state", statePath,
		"--secret-dir", secretDir,
		"prod"}
	if code := harness.run(rollbackArgs...); code != output.ExitOK {
		t.Fatalf("rollback exit = %d: %s", code, harness.stderr.String())
	}
	restored, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read the restored configuration: %v", err)
	}
	if string(restored) != original {
		t.Fatalf("rollback did not restore the pre-install copy:\n%s", restored)
	}
}

// TestMCPRemoveDeletesTheEntryAndTheCredential proves remove is complete.
func TestMCPRemoveDeletesTheEntryAndTheCredential(t *testing.T) {
	harness := newMCPHarness(t, "fms_remove-me\n")
	if code := harness.run(harness.installArgs("--secret-stdin")...); code != output.ExitOK {
		t.Fatalf("install exit = %d: %s", code, harness.stderr.String())
	}
	if code := harness.run("mcp", "config", "remove",
		"--state", filepath.Join(harness.home, "state", "mcp-clients.json"),
		"--secret-dir", filepath.Join(harness.home, "secrets"),
		"prod",
	); code != output.ExitOK {
		t.Fatalf("remove exit = %d: %s", code, harness.stderr.String())
	}
	content, err := os.ReadFile(filepath.Join(harness.home, "codex", "config.toml"))
	if err != nil {
		t.Fatalf("read the configuration: %v", err)
	}
	if strings.Contains(string(content), "[mcp_servers.prod]") {
		t.Fatalf("the entry survived removal:\n%s", content)
	}
	if _, err := os.Stat(filepath.Join(harness.home, "secrets", "mcp-prod")); !os.IsNotExist(err) {
		t.Fatal("the stored credential survived removal")
	}
}
