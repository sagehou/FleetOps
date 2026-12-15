package mcpclient

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testContractVersion = "2026-07-28"

// fixedClock returns a deterministic clock that advances one second per call, so two backups in
// the same test never share a name.
func fixedClock() func() time.Time {
	base := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	var calls int
	return func() time.Time {
		calls++
		return base.Add(time.Duration(calls) * time.Second)
	}
}

// fileKeyStore builds the protected-file backend inside a temporary directory.
func fileKeyStore(t *testing.T) (KeyStore, string) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "secrets")
	store, err := ResolveKeyStore(KeyStoreConfig{Backend: BackendFile, Directory: directory})
	if err != nil {
		t.Fatalf("resolve the file keystore: %v", err)
	}
	return store, directory
}

// newTestManager builds a manager whose state, home directory and keystore are temporary.
func newTestManager(t *testing.T, store KeyStore) *Manager {
	t.Helper()
	root := t.TempDir()
	manager, err := NewManager(Config{
		StatePath: filepath.Join(root, "state", StateFileName),
		KeyStore:  store,
		GOOS:      "linux",
		HomeDir:   filepath.Join(root, "home"),
		Now:       fixedClock(),
	})
	if err != nil {
		t.Fatalf("build the manager: %v", err)
	}
	return manager
}

// baseTarget is one valid static-token target.
func baseTarget(alias string, profile ProfileID) Target {
	return Target{
		Alias:           alias,
		Profile:         profile,
		Endpoint:        "https://fleetops.example.test/mcp",
		Auth:            AuthStaticToken,
		Scopes:          []string{"mcp.read", "nodes.read"},
		ContractVersion: testContractVersion,
	}
}

// readFile reads a file or fails the test.
func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(raw)
}

// TestProfileCatalogueRendersEverySupportedClient proves every declared profile produces a
// parseable, secret-free entry and resolves a default path per platform.
func TestProfileCatalogueRendersEverySupportedClient(t *testing.T) {
	for _, profile := range Profiles() {
		t.Run(string(profile.ID), func(t *testing.T) {
			target := baseTarget("prod", profile.ID)
			target.Auth = AuthOAuthClient
			target.CredentialRef = "fmcid_exampleclient"
			artifact, err := Generate(target)
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			if artifact.Format != profile.Format {
				t.Fatalf("format = %q, want %q", artifact.Format, profile.Format)
			}
			if artifact.Snippet == "" {
				t.Fatal("the snippet is empty")
			}
			if secret := FindSecretMaterial(artifact.Snippet); secret != "" {
				t.Fatalf("the snippet contains secret material %q", secret)
			}
			if !strings.Contains(artifact.Snippet, profile.EntryContainer) {
				t.Fatalf("the snippet does not contain the container %q:\n%s", profile.EntryContainer, artifact.Snippet)
			}
			if !strings.Contains(artifact.Snippet, "https://fleetops.example.test/mcp") {
				t.Fatalf("the snippet does not contain the endpoint:\n%s", artifact.Snippet)
			}
			if !strings.Contains(artifact.Snippet, "mcp.read") || !strings.Contains(artifact.Snippet, "nodes.read") {
				t.Fatalf("the snippet does not contain the scopes:\n%s", artifact.Snippet)
			}
			for _, goos := range []string{"linux", "darwin", "windows"} {
				path, pathErr := ResolveConfigPath(profile, goos, "/home/operator")
				if pathErr != nil {
					t.Fatalf("resolve the path for %s: %v", goos, pathErr)
				}
				if !strings.HasPrefix(path, "/home/operator") {
					t.Fatalf("the %s path escapes the home directory: %s", goos, path)
				}
			}
		})
	}
}

// TestGeneratedEntryNeverCarriesASecretValue proves a generated entry names the credential rather
// than embedding it, for both credential kinds.
func TestGeneratedEntryNeverCarriesASecretValue(t *testing.T) {
	cases := []struct {
		name   string
		target Target
		want   string
	}{
		{
			name:   "static token",
			target: baseTarget("prod", ProfileCodex),
			want:   "${FLEETOPS_MCP_TOKEN}",
		},
		{
			name: "oauth client",
			target: Target{
				Alias:           "prod",
				Profile:         ProfileClaudeDesktop,
				Endpoint:        "https://fleetops.example.test/mcp",
				Auth:            AuthOAuthClient,
				CredentialRef:   "fmcid_exampleclient",
				Scopes:          []string{"mcp.read"},
				ContractVersion: testContractVersion,
			},
			want: "${FLEETOPS_MCP_CLIENT_SECRET}",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			artifact, err := Generate(testCase.target)
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			if !strings.Contains(artifact.Snippet, testCase.want) {
				t.Fatalf("the snippet does not reference %s:\n%s", testCase.want, artifact.Snippet)
			}
			if !strings.Contains(artifact.Snippet, "keystore://fleetops/prod/") {
				t.Fatalf("the snippet does not carry the keystore reference:\n%s", artifact.Snippet)
			}
			if secret := FindSecretMaterial(artifact.Snippet); secret != "" {
				t.Fatalf("the snippet contains secret material %q", secret)
			}
		})
	}
}

// TestGenerateRejectsSecretLookingReferences proves a pasted secret is refused before it can reach
// a configuration file.
func TestGenerateRejectsSecretLookingReferences(t *testing.T) {
	for _, reference := range []string{"fms_static-token-value", "fmcs_client-secret", "fmo_access"} {
		target := baseTarget("prod", ProfileCodex)
		target.Auth = AuthOAuthClient
		target.CredentialRef = reference
		if _, err := Generate(target); err == nil {
			t.Fatalf("the reference %q was accepted", reference)
		}
	}
}

// TestGenerateValidatesEndpointAndScopes proves the input rules that keep a generated snippet
// from pointing at an insecure or ambiguous endpoint.
func TestGenerateValidatesEndpointAndScopes(t *testing.T) {
	bad := []Target{
		{Alias: "prod", Profile: ProfileCodex, Endpoint: "http://fleetops.example.test/mcp", Auth: AuthStaticToken, Scopes: []string{"mcp.read"}, ContractVersion: testContractVersion},
		{Alias: "prod", Profile: ProfileCodex, Endpoint: "https://fleetops.example.test/mcp?x=1", Auth: AuthStaticToken, Scopes: []string{"mcp.read"}, ContractVersion: testContractVersion},
		{Alias: "PROD", Profile: ProfileCodex, Endpoint: "https://fleetops.example.test/mcp", Auth: AuthStaticToken, Scopes: []string{"mcp.read"}, ContractVersion: testContractVersion},
		{Alias: "prod", Profile: ProfileCodex, Endpoint: "https://fleetops.example.test/mcp", Auth: AuthStaticToken, Scopes: []string{"mcp read"}, ContractVersion: testContractVersion},
		{Alias: "prod", Profile: ProfileCodex, Endpoint: "https://fleetops.example.test/mcp", Auth: AuthStaticToken, Scopes: []string{"mcp.read"}, ContractVersion: "latest"},
		{Alias: "prod", Profile: "unknown", Endpoint: "https://fleetops.example.test/mcp", Auth: AuthStaticToken, Scopes: []string{"mcp.read"}, ContractVersion: testContractVersion},
	}
	for index, target := range bad {
		if _, err := Generate(target); err == nil {
			t.Fatalf("target %d was accepted", index)
		}
	}
	loopback := baseTarget("local", ProfileCodex)
	loopback.Endpoint = "http://127.0.0.1:8080/mcp"
	if _, err := Generate(loopback); err != nil {
		t.Fatalf("a loopback endpoint was refused: %v", err)
	}
}

// TestMergePreservesExistingUserMCPServers proves a JSON and a TOML configuration keep every
// foreign server, both on first install and on replacement.
func TestMergePreservesExistingUserMCPServers(t *testing.T) {
	t.Run("json", func(t *testing.T) {
		profile, err := LookupProfile(ProfileClaudeDesktop)
		if err != nil {
			t.Fatalf("profile: %v", err)
		}
		existing := []byte(`{
  "theme": "dark",
  "mcpServers": {
    "notes": {"command": "notes-mcp", "args": ["--stdio"]},
    "fleetops": {"url": "https://old.example.test/mcp"}
  }
}
`)
		artifact, err := Generate(baseTarget("fleetops", profile.ID))
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		artifact.Path = "/tmp/claude.json"
		document, err := MergeEntry(profile, "fleetops", existing, artifact)
		if err != nil {
			t.Fatalf("merge: %v", err)
		}
		merged := string(document.Content)
		if !document.Replaced {
			t.Fatal("the existing FleetOps entry was not reported as replaced")
		}
		if !strings.Contains(merged, `"theme": "dark"`) {
			t.Fatalf("a top-level key was lost:\n%s", merged)
		}
		if !strings.Contains(merged, `"notes"`) || !strings.Contains(merged, "notes-mcp") {
			t.Fatalf("a foreign MCP server was lost:\n%s", merged)
		}
		if !strings.Contains(merged, "https://fleetops.example.test/mcp") {
			t.Fatalf("the new endpoint is missing:\n%s", merged)
		}
		if strings.Contains(merged, "https://old.example.test/mcp") {
			t.Fatalf("the old FleetOps entry survived:\n%s", merged)
		}
	})

	t.Run("toml", func(t *testing.T) {
		profile, err := LookupProfile(ProfileCodex)
		if err != nil {
			t.Fatalf("profile: %v", err)
		}
		existing := []byte(`model = "gpt-5"

[mcp_servers.notes]
command = "notes-mcp"

[mcp_servers.fleetops]
url = "https://old.example.test/mcp"

[mcp_servers.fleetops.headers]
Authorization = "Bearer old"
`)
		artifact, err := Generate(baseTarget("fleetops", profile.ID))
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		artifact.Path = "/tmp/config.toml"
		document, err := MergeEntry(profile, "fleetops", existing, artifact)
		if err != nil {
			t.Fatalf("merge: %v", err)
		}
		merged := string(document.Content)
		if !strings.Contains(merged, `model = "gpt-5"`) {
			t.Fatalf("a top-level key was lost:\n%s", merged)
		}
		if !strings.Contains(merged, "[mcp_servers.notes]") {
			t.Fatalf("a foreign table was lost:\n%s", merged)
		}
		if !strings.Contains(merged, "https://fleetops.example.test/mcp") {
			t.Fatalf("the new endpoint is missing:\n%s", merged)
		}
		if strings.Contains(merged, "https://old.example.test/mcp") || strings.Contains(merged, `"Bearer old"`) {
			t.Fatalf("the old FleetOps entry survived:\n%s", merged)
		}
		if secret := FindSecretMaterial(merged); secret != "" {
			t.Fatalf("the merged file contains secret material %q", secret)
		}
	})
}

// TestMergeIsIdempotent proves re-merging the same artifact does not accumulate headers, blank
// lines or duplicate tables.
func TestMergeIsIdempotent(t *testing.T) {
	for _, profileID := range []ProfileID{ProfileCodex, ProfileCursor} {
		profile, err := LookupProfile(profileID)
		if err != nil {
			t.Fatalf("profile: %v", err)
		}
		artifact, err := Generate(baseTarget("fleetops", profileID))
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		first, err := MergeEntry(profile, "fleetops", []byte{}, artifact)
		if err != nil {
			t.Fatalf("first merge: %v", err)
		}
		second, err := MergeEntry(profile, "fleetops", first.Content, artifact)
		if err != nil {
			t.Fatalf("second merge: %v", err)
		}
		if string(first.Content) != string(second.Content) {
			t.Fatalf("the merge is not idempotent for %s:\nfirst:\n%s\nsecond:\n%s",
				profileID, first.Content, second.Content)
		}
	}
}

// TestUnparseableConfigIsRefused proves a file this build cannot read is never overwritten.
func TestUnparseableConfigIsRefused(t *testing.T) {
	profile, err := LookupProfile(ProfileCursor)
	if err != nil {
		t.Fatalf("profile: %v", err)
	}
	artifact, err := Generate(baseTarget("fleetops", profile.ID))
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if _, err := MergeEntry(profile, "fleetops", []byte("{not json"), artifact); !errors.Is(err, ErrUnparseableConfig) {
		t.Fatalf("error = %v, want ErrUnparseableConfig", err)
	}
	wrongShape, err := MergeEntry(profile, "fleetops", []byte(`{"mcpServers": "nope"}`), artifact)
	if err == nil {
		t.Fatalf("a non-object container was accepted: %s", wrongShape.Content)
	}
}

// TestInstallBacksUpAndPreservesForeignServers proves the end-to-end write path: a backup is taken,
// the operator's server survives and the managed entry is recorded.
func TestInstallBacksUpAndPreservesForeignServers(t *testing.T) {
	store, _ := fileKeyStore(t)
	manager := newTestManager(t, store)
	profile, err := LookupProfile(ProfileClaudeDesktop)
	if err != nil {
		t.Fatalf("profile: %v", err)
	}
	path := filepath.Join(t.TempDir(), "claude_desktop_config.json")
	if err := os.WriteFile(path, []byte(`{"mcpServers":{"notes":{"command":"notes-mcp"}}}`), 0o600); err != nil {
		t.Fatalf("seed the config: %v", err)
	}
	result, err := manager.Install(context.Background(), InstallRequest{
		Alias:           "prod",
		Profile:         profile.ID,
		ConfigPath:      path,
		Endpoint:        "https://fleetops.example.test/mcp",
		Auth:            AuthStaticToken,
		Scopes:          []string{"mcp.read", "nodes.read"},
		ContractVersion: testContractVersion,
		Secret:          "fms_installed-secret-value",
	})
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if result.BackupPath == "" {
		t.Fatal("no backup was taken before the write")
	}
	if info, statErr := os.Stat(result.BackupPath); statErr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the backup is not a protected file: %v %v", info, statErr)
	}
	content := readFile(t, path)
	if !strings.Contains(content, "notes-mcp") {
		t.Fatalf("the operator's server was lost:\n%s", content)
	}
	if strings.Contains(content, "fms_installed-secret-value") {
		t.Fatalf("the configuration contains the secret:\n%s", content)
	}
	instances, err := manager.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(instances) != 1 || instances[0].Alias != "prod" || instances[0].ManagedHash == "" {
		t.Fatalf("recorded installations = %+v", instances)
	}
	stored, err := store.Load(context.Background(), "prod")
	if err != nil {
		t.Fatalf("load the stored secret: %v", err)
	}
	if stored != "fms_installed-secret-value" {
		t.Fatal("the keystore does not hold the installed secret")
	}
}

// TestKeyStoreFailureFailsClosed proves a keystore failure aborts before any configuration is
// written and never falls back to a plaintext file.
func TestKeyStoreFailureFailsClosed(t *testing.T) {
	store, err := ResolveKeyStore(KeyStoreConfig{
		Backend: BackendExternal,
		Store:   failingStore{err: errors.New("keychain is locked")},
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	manager := newTestManager(t, store)
	path := filepath.Join(t.TempDir(), "mcp.json")
	_, err = manager.Install(context.Background(), InstallRequest{
		Alias:           "prod",
		Profile:         ProfileCursor,
		ConfigPath:      path,
		Endpoint:        "https://fleetops.example.test/mcp",
		Auth:            AuthStaticToken,
		Scopes:          []string{"mcp.read"},
		ContractVersion: testContractVersion,
		Secret:          "fms_must-not-be-written",
	})
	if err == nil {
		t.Fatal("the install succeeded despite a keystore failure")
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("the configuration file exists after a keystore failure: %v", statErr)
	}
}

// TestStateFileAndSecretsAreProtected proves both local files are 0600 and that a loosened state
// file is refused rather than trusted.
func TestStateFileAndSecretsAreProtected(t *testing.T) {
	store, secretDirectory := fileKeyStore(t)
	manager := newTestManager(t, store)
	if _, err := manager.Install(context.Background(), InstallRequest{
		Alias:           "prod",
		Profile:         ProfileCursor,
		ConfigPath:      filepath.Join(t.TempDir(), "mcp.json"),
		Endpoint:        "https://fleetops.example.test/mcp",
		Auth:            AuthStaticToken,
		Scopes:          []string{"mcp.read"},
		ContractVersion: testContractVersion,
		Secret:          "fms_protected-value",
	}); err != nil {
		t.Fatalf("install: %v", err)
	}
	statePath := manager.cfg.StatePath
	if info, err := os.Stat(statePath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the state file is not 0600: %v %v", info, err)
	}
	secretPath := filepath.Join(secretDirectory, SecretName("prod"))
	if info, err := os.Stat(secretPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the secret file is not 0600: %v %v", info, err)
	}
	if err := os.Chmod(statePath, 0o644); err != nil {
		t.Fatalf("loosen the state file: %v", err)
	}
	if _, err := LoadState(statePath); !errors.Is(err, ErrInsecureStateFile) {
		t.Fatalf("a world-readable state file was accepted: %v", err)
	}
}

// TestUpdateRefusesToOverwriteAUserEdit proves a hand-edited entry is reported, not replaced,
// unless the caller explicitly forces it.
func TestUpdateRefusesToOverwriteAUserEdit(t *testing.T) {
	store, _ := fileKeyStore(t)
	manager := newTestManager(t, store)
	path := filepath.Join(t.TempDir(), "mcp.json")
	if _, err := manager.Install(context.Background(), InstallRequest{
		Alias:           "prod",
		Profile:         ProfileCursor,
		ConfigPath:      path,
		Endpoint:        "https://fleetops.example.test/mcp",
		Auth:            AuthStaticToken,
		Scopes:          []string{"mcp.read"},
		ContractVersion: testContractVersion,
	}); err != nil {
		t.Fatalf("install: %v", err)
	}
	edited := strings.Replace(readFile(t, path), "streamable_http", "edited-by-hand", 1)
	if edited == readFile(t, path) {
		t.Fatal("the fixture edit did not change the file")
	}
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatalf("edit the config: %v", err)
	}
	current := Descriptor{Endpoint: "https://fleetops.example.test/mcp", ContractVersion: "2026-08-01", Scopes: []string{"mcp.read"}}
	if _, err := manager.Update(context.Background(), "prod", current, false); !errors.Is(err, ErrUserModified) {
		t.Fatalf("error = %v, want ErrUserModified", err)
	}
	if got := readFile(t, path); got != edited {
		t.Fatal("the refused update still rewrote the file")
	}
	if _, err := manager.Update(context.Background(), "prod", current, true); err != nil {
		t.Fatalf("forced update: %v", err)
	}
	if got := readFile(t, path); strings.Contains(got, "edited-by-hand") {
		t.Fatal("the forced update did not replace the edited entry")
	}
}

// TestUpdateRegeneratesAgainstNewContract proves an update rewrites the entry, records the new
// revision and reports the installation as current.
func TestUpdateRegeneratesAgainstNewContract(t *testing.T) {
	store, _ := fileKeyStore(t)
	manager := newTestManager(t, store)
	path := filepath.Join(t.TempDir(), "config.toml")
	if _, err := manager.Install(context.Background(), InstallRequest{
		Alias:           "prod",
		Profile:         ProfileCodex,
		ConfigPath:      path,
		Endpoint:        "https://fleetops.example.test/mcp",
		Auth:            AuthStaticToken,
		Scopes:          []string{"mcp.read"},
		ContractVersion: testContractVersion,
	}); err != nil {
		t.Fatalf("install: %v", err)
	}
	current := Descriptor{
		Endpoint:        "https://fleetops.example.test/mcp",
		ContractVersion: "2026-08-01",
		Scopes:          []string{"mcp.read", "tasks.read"},
	}
	result, err := manager.Update(context.Background(), "prod", current, false)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if result.BackupPath == "" {
		t.Fatal("no backup was taken before the update")
	}
	content := readFile(t, path)
	if !strings.Contains(content, "2026-08-01") || !strings.Contains(content, "tasks.read") {
		t.Fatalf("the update did not regenerate the entry:\n%s", content)
	}
	statuses, err := manager.Statuses(current)
	if err != nil {
		t.Fatalf("statuses: %v", err)
	}
	if len(statuses) != 1 || statuses[0].Freshness != FreshnessCurrent {
		t.Fatalf("status after update = %+v", statuses)
	}
}

// TestRollbackRestoresThePreviousConfiguration proves a rollback restores the newest backup and
// reports the restored installation as unknown rather than current.
func TestRollbackRestoresThePreviousConfiguration(t *testing.T) {
	store, _ := fileKeyStore(t)
	manager := newTestManager(t, store)
	path := filepath.Join(t.TempDir(), "mcp.json")
	original := `{"mcpServers":{"notes":{"command":"notes-mcp"}}}`
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatalf("seed the config: %v", err)
	}
	if _, err := manager.Install(context.Background(), InstallRequest{
		Alias:           "prod",
		Profile:         ProfileCursor,
		ConfigPath:      path,
		Endpoint:        "https://fleetops.example.test/mcp",
		Auth:            AuthStaticToken,
		Scopes:          []string{"mcp.read"},
		ContractVersion: testContractVersion,
	}); err != nil {
		t.Fatalf("install: %v", err)
	}
	if _, err := manager.Rollback(context.Background(), "prod"); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if got := readFile(t, path); got != original {
		t.Fatalf("rollback did not restore the original file:\n%s", got)
	}
	instances, err := manager.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(instances) != 1 || instances[0].RolledBackAt == nil {
		t.Fatalf("the rollback was not recorded: %+v", instances)
	}
	status := Compare(instances[0], Descriptor{Endpoint: "https://fleetops.example.test/mcp", ContractVersion: testContractVersion, Scopes: []string{"mcp.read"}})
	if status.Freshness != FreshnessUnknown {
		t.Fatalf("freshness after rollback = %q, want unknown", status.Freshness)
	}
}

// TestRemoveDeletesOnlyTheFleetOpsEntry proves removal preserves foreign servers and destroys the
// stored secret.
func TestRemoveDeletesOnlyTheFleetOpsEntry(t *testing.T) {
	store, _ := fileKeyStore(t)
	manager := newTestManager(t, store)
	path := filepath.Join(t.TempDir(), "mcp.json")
	if _, err := manager.Install(context.Background(), InstallRequest{
		Alias:           "prod",
		Profile:         ProfileCursor,
		ConfigPath:      path,
		Endpoint:        "https://fleetops.example.test/mcp",
		Auth:            AuthStaticToken,
		Scopes:          []string{"mcp.read"},
		ContractVersion: testContractVersion,
		Secret:          "fms_remove-me",
	}); err != nil {
		t.Fatalf("install: %v", err)
	}
	if _, err := manager.Remove(context.Background(), "prod"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if content := readFile(t, path); strings.Contains(content, `"prod"`) {
		t.Fatalf("the FleetOps entry survived removal:\n%s", content)
	}
	if _, err := store.Load(context.Background(), "prod"); err == nil {
		t.Fatal("the stored secret survived removal")
	}
	if instances, err := manager.List(); err != nil || len(instances) != 0 {
		t.Fatalf("installations after removal = %+v, err = %v", instances, err)
	}
}

// TestMultipleAliasesAndCustomPathsAreIndependent proves two FleetOps instances in one client file
// and one instance under a custom path do not interfere.
func TestMultipleAliasesAndCustomPathsAreIndependent(t *testing.T) {
	store, _ := fileKeyStore(t)
	manager := newTestManager(t, store)
	path := filepath.Join(t.TempDir(), "mcp.json")
	custom := filepath.Join(t.TempDir(), "project", ".cursor", "mcp.json")
	for _, request := range []struct {
		alias    string
		endpoint string
		path     string
	}{
		{alias: "prod", endpoint: "https://prod.example.test/mcp", path: path},
		{alias: "staging", endpoint: "https://staging.example.test/mcp", path: path},
		{alias: "local", endpoint: "https://local.example.test/mcp", path: custom},
	} {
		if _, err := manager.Install(context.Background(), InstallRequest{
			Alias:           request.alias,
			Profile:         ProfileCursor,
			ConfigPath:      request.path,
			Endpoint:        request.endpoint,
			Auth:            AuthStaticToken,
			Scopes:          []string{"mcp.read"},
			ContractVersion: testContractVersion,
		}); err != nil {
			t.Fatalf("install %s: %v", request.alias, err)
		}
	}
	content := readFile(t, path)
	if !strings.Contains(content, "https://prod.example.test/mcp") || !strings.Contains(content, "https://staging.example.test/mcp") {
		t.Fatalf("the shared file does not carry both instances:\n%s", content)
	}
	customContent := readFile(t, custom)
	if !strings.Contains(customContent, "https://local.example.test/mcp") {
		t.Fatalf("the custom path does not carry its instance:\n%s", customContent)
	}
	if _, err := manager.Remove(context.Background(), "staging"); err != nil {
		t.Fatalf("remove staging: %v", err)
	}
	content = readFile(t, path)
	if strings.Contains(content, "https://staging.example.test/mcp") {
		t.Fatalf("the removed instance survived:\n%s", content)
	}
	if !strings.Contains(content, "https://prod.example.test/mcp") {
		t.Fatalf("the removal also deleted the other instance:\n%s", content)
	}
	if !strings.Contains(readFile(t, custom), "https://local.example.test/mcp") {
		t.Fatal("the removal touched the custom-path file")
	}
	instances, err := manager.List()
	if err != nil || len(instances) != 2 {
		t.Fatalf("installations = %+v, err = %v", instances, err)
	}
}

// TestForeignEntryRequiresForce proves an entry under the FleetOps name that this tool did not
// write is not replaced silently.
func TestForeignEntryRequiresForce(t *testing.T) {
	store, _ := fileKeyStore(t)
	manager := newTestManager(t, store)
	path := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(path, []byte(`{"mcpServers":{"fleetops":{"command":"someone-else"}}}`), 0o600); err != nil {
		t.Fatalf("seed the config: %v", err)
	}
	request := InstallRequest{
		Alias:           "fleetops",
		Profile:         ProfileCursor,
		ConfigPath:      path,
		Endpoint:        "https://fleetops.example.test/mcp",
		Auth:            AuthStaticToken,
		Scopes:          []string{"mcp.read"},
		ContractVersion: testContractVersion,
	}
	if _, err := manager.Install(context.Background(), request); !errors.Is(err, ErrUserModified) {
		t.Fatalf("error = %v, want ErrUserModified", err)
	}
	if content := readFile(t, path); !strings.Contains(content, "someone-else") {
		t.Fatal("the foreign entry was overwritten")
	}
	request.Force = true
	if _, err := manager.Install(context.Background(), request); err != nil {
		t.Fatalf("forced install: %v", err)
	}
	if content := readFile(t, path); strings.Contains(content, "someone-else") {
		t.Fatal("the forced install did not replace the foreign entry")
	}
}

// TestRotationAndRevocationKeepTheConfigurationStable proves a secret rotation does not rewrite the
// configuration, and a revocation removes the entry and the secret.
func TestRotationAndRevocationKeepTheConfigurationStable(t *testing.T) {
	store, _ := fileKeyStore(t)
	manager := newTestManager(t, store)
	path := filepath.Join(t.TempDir(), "mcp.json")
	if _, err := manager.Install(context.Background(), InstallRequest{
		Alias:           "prod",
		Profile:         ProfileCursor,
		ConfigPath:      path,
		Endpoint:        "https://fleetops.example.test/mcp",
		Auth:            AuthOAuthClient,
		CredentialRef:   "fmcid_client",
		Scopes:          []string{"mcp.read"},
		ContractVersion: testContractVersion,
		Secret:          "fmcs_first-secret",
	}); err != nil {
		t.Fatalf("install: %v", err)
	}
	before := readFile(t, path)
	if err := manager.RotateSecret(context.Background(), "prod", "fmcs_second-secret"); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if after := readFile(t, path); after != before {
		t.Fatal("a rotation rewrote the configuration")
	}
	stored, err := store.Load(context.Background(), "prod")
	if err != nil || stored != "fmcs_second-secret" {
		t.Fatalf("stored secret = %q, err = %v", stored, err)
	}
	if _, err := manager.Revoke(context.Background(), "prod"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if content := readFile(t, path); strings.Contains(content, `"prod"`) {
		t.Fatal("revocation left the entry behind")
	}
	if _, err := store.Load(context.Background(), "prod"); err == nil {
		t.Fatal("revocation left the secret behind")
	}
}

// TestFreshnessReportsTheReasonAnInstallationIsStale proves each stale reason is distinguishable.
func TestFreshnessReportsTheReasonAnInstallationIsStale(t *testing.T) {
	instance := Instance{
		Alias:           "prod",
		Endpoint:        "https://fleetops.example.test/mcp",
		ContractVersion: testContractVersion,
		Scopes:          []string{"mcp.read", "nodes.read"},
	}
	cases := []struct {
		name        string
		current     Descriptor
		freshness   Freshness
		needsUpdate bool
	}{
		{
			name:      "current",
			current:   Descriptor{Endpoint: "https://fleetops.example.test/mcp", ContractVersion: testContractVersion, Scopes: []string{"nodes.read", "mcp.read"}},
			freshness: FreshnessCurrent,
		},
		{
			name:        "version",
			current:     Descriptor{Endpoint: "https://fleetops.example.test/mcp", ContractVersion: "2026-08-01", Scopes: []string{"mcp.read", "nodes.read"}},
			freshness:   FreshnessStaleVersion,
			needsUpdate: true,
		},
		{
			name:        "scopes",
			current:     Descriptor{Endpoint: "https://fleetops.example.test/mcp", ContractVersion: testContractVersion, Scopes: []string{"mcp.read", "tasks.read"}},
			freshness:   FreshnessStaleScopes,
			needsUpdate: true,
		},
		{
			name:        "endpoint",
			current:     Descriptor{Endpoint: "https://new.example.test/mcp", ContractVersion: testContractVersion, Scopes: []string{"mcp.read", "nodes.read"}},
			freshness:   FreshnessStaleEndpoint,
			needsUpdate: true,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			status := Compare(instance, testCase.current)
			if status.Freshness != testCase.freshness {
				t.Fatalf("freshness = %q, want %q", status.Freshness, testCase.freshness)
			}
			if status.NeedsUpdate != testCase.needsUpdate {
				t.Fatalf("needs update = %v, want %v", status.NeedsUpdate, testCase.needsUpdate)
			}
			if status.Summary() == "" {
				t.Fatal("the summary is empty")
			}
		})
	}
}

// failingStore is a keystore adapter that always fails, standing in for a locked OS keychain.
type failingStore struct {
	err error
}

// Load implements credclient.SecretStore.
func (f failingStore) Load(context.Context, string) (string, error) { return "", f.err }

// Save implements credclient.SecretStore.
func (f failingStore) Save(context.Context, string, string) error { return f.err }

// Delete implements credclient.SecretStore.
func (f failingStore) Delete(context.Context, string) error { return f.err }
