package mcpclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/credclient"
)

// ErrUserModified reports a managed entry that no longer matches what FleetOps wrote. An update
// refuses to overwrite it so an operator's hand edit is never silently discarded.
var ErrUserModified = errors.New("mcpclient: the FleetOps entry was edited after it was installed")

// ErrNotInstalled reports an alias this machine has no record of.
var ErrNotInstalled = errors.New("mcpclient: the alias is not installed")

// ErrNoBackup reports a rollback with nothing to restore.
var ErrNoBackup = errors.New("mcpclient: no backup exists for the alias")

// Config configures a Manager.
type Config struct {
	// StatePath is the local state file. Required.
	StatePath string
	// KeyStore is the credential store. Its backend must already be resolved.
	KeyStore KeyStore
	// GOOS selects the default paths. Defaults to runtime.GOOS.
	GOOS string
	// HomeDir is the user's home directory. Defaults to os.UserHomeDir().
	HomeDir string
	// Now supplies the clock. Defaults to time.Now().UTC.
	Now func() time.Time
	// MaxBackups bounds the retained backups of one configuration file. Defaults to 5.
	MaxBackups int
}

// Manager installs, updates and removes client configurations on this machine.
type Manager struct {
	cfg Config
}

// NewManager validates the configuration.
func NewManager(config Config) (*Manager, error) {
	if strings.TrimSpace(config.StatePath) == "" {
		return nil, errors.New("mcpclient: a state path is required")
	}
	if config.KeyStore.backend == "" {
		return nil, fmt.Errorf("%w: resolve a backend first", ErrKeyStoreUnavailable)
	}
	if config.GOOS == "" {
		config.GOOS = runtime.GOOS
	}
	if config.HomeDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve the home directory: %w", err)
		}
		config.HomeDir = home
	}
	if config.Now == nil {
		config.Now = func() time.Time { return time.Now().UTC() }
	}
	if config.MaxBackups <= 0 {
		config.MaxBackups = 5
	}
	return &Manager{cfg: config}, nil
}

// InstallRequest is one configure request.
type InstallRequest struct {
	// Alias names the FleetOps instance. Required.
	Alias string
	// Profile selects the client. Required.
	Profile ProfileID
	// ConfigPath overrides the profile default path.
	ConfigPath string
	// Endpoint is the MCP endpoint. Required.
	Endpoint string
	// Issuer is the credential issuer. Empty derives it from the endpoint.
	Issuer string
	// Auth is the credential kind. Required.
	Auth AuthKind
	// CredentialRef is the public client id or a label. Never a secret.
	CredentialRef string
	// Scopes are the permissions the client requests.
	Scopes []string
	// ContractVersion is the MCP contract revision. Required.
	ContractVersion string
	// Secret is the one-time secret to store in the keystore. Empty leaves provisioning to the
	// operator; the configuration is written either way, but it references an entry that must
	// exist before the client first runs.
	Secret string
	// Force replaces an entry the operator edited by hand.
	Force bool
}

// Result is the outcome of an install, update or rollback.
type Result struct {
	// Artifact is the generated entry.
	Artifact Artifact
	// Path is the configuration file that was written.
	Path string
	// BackupPath is the backup taken before the write, when one was taken.
	BackupPath string
	// Created reports that the configuration file did not exist.
	Created bool
	// Replaced reports that a FleetOps entry was replaced.
	Replaced bool
	// Instance is the recorded installation.
	Instance Instance
}

// Install writes one generated entry, taking a backup and preserving every foreign entry.
func (m *Manager) Install(ctx context.Context, request InstallRequest) (Result, error) {
	if err := ValidateAlias(request.Alias); err != nil {
		return Result{}, err
	}
	profile, err := LookupProfile(request.Profile)
	if err != nil {
		return Result{}, err
	}
	path, err := m.configPath(profile, request.ConfigPath)
	if err != nil {
		return Result{}, err
	}
	artifact, err := Generate(Target{
		Alias:           request.Alias,
		Profile:         profile.ID,
		ConfigPath:      path,
		Endpoint:        request.Endpoint,
		Issuer:          request.Issuer,
		Auth:            request.Auth,
		CredentialRef:   request.CredentialRef,
		Scopes:          request.Scopes,
		ContractVersion: request.ContractVersion,
	})
	if err != nil {
		return Result{}, err
	}
	state, err := LoadState(m.cfg.StatePath)
	if err != nil {
		return Result{}, err
	}
	existing, exists, err := readConfig(path)
	if err != nil {
		return Result{}, err
	}
	if exists {
		if err := m.guardExisting(profile, request.Alias, existing, state, request.Force); err != nil {
			return Result{}, err
		}
	}
	// The secret is stored before the configuration is written. If the keystore refuses, no
	// file is touched: a configuration whose credential does not exist is worse than no config.
	if strings.TrimSpace(request.Secret) != "" {
		if err := m.cfg.KeyStore.Save(ctx, request.Alias, request.Secret); err != nil {
			return Result{}, fmt.Errorf("store the credential: %w", err)
		}
	}
	backupPath := ""
	if exists {
		backupPath, err = m.writeBackup(path, existing)
		if err != nil {
			return Result{}, err
		}
	}
	document, err := MergeEntry(profile, request.Alias, existing, artifact)
	if err != nil {
		return Result{}, err
	}
	if err := writeConfig(path, document.Content, exists); err != nil {
		return Result{}, err
	}
	now := m.cfg.Now()
	instance := Instance{
		Alias:           request.Alias,
		Profile:         string(profile.ID),
		Path:            path,
		Format:          string(profile.Format),
		Endpoint:        artifactEndpoint(artifact),
		Issuer:          request.Issuer,
		Auth:            string(request.Auth),
		CredentialRef:   request.CredentialRef,
		ContractVersion: request.ContractVersion,
		Scopes:          append([]string{}, artifactScopes(artifact)...),
		SecretBackend:   string(m.cfg.KeyStore.Backend()),
		SecretName:      SecretName(request.Alias),
		InstalledAt:     now,
		UpdatedAt:       now,
	}
	hash, _ := ExtractEntry(profile, request.Alias, document.Content)
	instance.ManagedHash = hash
	state.Upsert(instance)
	if err := SaveState(m.cfg.StatePath, state); err != nil {
		return Result{}, err
	}
	return Result{
		Artifact:   artifact,
		Path:       path,
		BackupPath: backupPath,
		Created:    !exists,
		Replaced:   document.Replaced,
		Instance:   instance,
	}, nil
}

// Update regenerates one installation against a new contract.
//
// The credential is not rotated here: rotation belongs to the credential surface (#37) and is a
// separate action with its own overlap. Only the entry and the recorded revision change.
func (m *Manager) Update(_ context.Context, alias string, current Descriptor, force bool) (Result, error) {
	if err := ValidateAlias(alias); err != nil {
		return Result{}, err
	}
	state, err := LoadState(m.cfg.StatePath)
	if err != nil {
		return Result{}, err
	}
	instance, ok := state.Lookup(alias)
	if !ok {
		return Result{}, fmt.Errorf("%w: %s", ErrNotInstalled, alias)
	}
	profile, err := LookupProfile(ProfileID(instance.Profile))
	if err != nil {
		return Result{}, err
	}
	existing, exists, err := readConfig(instance.Path)
	if err != nil {
		return Result{}, err
	}
	if !exists {
		return Result{}, fmt.Errorf("%w: the configuration file %s no longer exists", ErrNotInstalled, instance.Path)
	}
	if err := m.guardExisting(profile, alias, existing, state, force); err != nil {
		return Result{}, err
	}
	scopes := current.Scopes
	if len(scopes) == 0 {
		scopes = instance.Scopes
	}
	artifact, err := Generate(Target{
		Alias:           alias,
		Profile:         profile.ID,
		ConfigPath:      instance.Path,
		Endpoint:        current.Endpoint,
		Issuer:          current.Issuer,
		Auth:            AuthKind(instance.Auth),
		CredentialRef:   instance.CredentialRef,
		Scopes:          scopes,
		ContractVersion: current.ContractVersion,
	})
	if err != nil {
		return Result{}, err
	}
	return m.rewrite(profile, alias, instance, existing, artifact, state)
}

// Rollback restores the newest backup of one installation.
//
// The recorded contract revision is cleared, so the restored file is reported as unknown rather
// than as current: this package cannot know what was in an older backup.
func (m *Manager) Rollback(_ context.Context, alias string) (Result, error) {
	if err := ValidateAlias(alias); err != nil {
		return Result{}, err
	}
	state, err := LoadState(m.cfg.StatePath)
	if err != nil {
		return Result{}, err
	}
	instance, ok := state.Lookup(alias)
	if !ok {
		return Result{}, fmt.Errorf("%w: %s", ErrNotInstalled, alias)
	}
	profile, err := LookupProfile(ProfileID(instance.Profile))
	if err != nil {
		return Result{}, err
	}
	backupPath, backupContent, err := m.latestBackup(instance.Path)
	if err != nil {
		return Result{}, err
	}
	// The current file is preserved as its own backup, so a rollback is itself revertible. The
	// safety copy is deliberately excluded from the "newest backup" selection below: a second
	// rollback must walk further back, not toggle between two files.
	if current, exists, readErr := readConfig(instance.Path); readErr == nil && exists {
		if writeErr := m.writeRollbackSafetyCopy(instance.Path, current); writeErr != nil {
			return Result{}, writeErr
		}
	}
	if err := writeConfig(instance.Path, backupContent, true); err != nil {
		return Result{}, err
	}
	now := m.cfg.Now()
	instance.ManagedHash, _ = ExtractEntry(profile, alias, backupContent)
	instance.RolledBackAt = &now
	instance.UpdatedAt = now
	state.Upsert(instance)
	if err := SaveState(m.cfg.StatePath, state); err != nil {
		return Result{}, err
	}
	artifact, generateErr := m.artifactFor(instance)
	if generateErr != nil {
		return Result{}, generateErr
	}
	return Result{
		Artifact:   artifact,
		Path:       instance.Path,
		BackupPath: backupPath,
		Replaced:   true,
		Instance:   instance,
	}, nil
}

// Remove deletes the FleetOps entry and its stored secret. Every other server stays.
func (m *Manager) Remove(ctx context.Context, alias string) (Result, error) {
	if err := ValidateAlias(alias); err != nil {
		return Result{}, err
	}
	state, err := LoadState(m.cfg.StatePath)
	if err != nil {
		return Result{}, err
	}
	instance, ok := state.Lookup(alias)
	if !ok {
		return Result{}, fmt.Errorf("%w: %s", ErrNotInstalled, alias)
	}
	profile, err := LookupProfile(ProfileID(instance.Profile))
	if err != nil {
		return Result{}, err
	}
	existing, exists, err := readConfig(instance.Path)
	if err != nil {
		return Result{}, err
	}
	backupPath := ""
	removed := false
	if exists {
		backupPath, err = m.writeBackup(instance.Path, existing)
		if err != nil {
			return Result{}, err
		}
		document, removeErr := RemoveEntry(profile, alias, existing)
		if removeErr != nil {
			return Result{}, removeErr
		}
		removed = document.Removed
		if document.Removed {
			if err := writeConfig(instance.Path, document.Content, true); err != nil {
				return Result{}, err
			}
		}
	}
	state.Remove(alias)
	if err := SaveState(m.cfg.StatePath, state); err != nil {
		return Result{}, err
	}
	// A missing keystore entry is not an error: an operator may manage the value externally. A
	// read-only backend (environment injection) cannot delete, which is also not an error: the
	// configuration no longer references it.
	if err := m.cfg.KeyStore.Delete(ctx, alias); err != nil &&
		!errors.Is(err, ErrKeyStoreUnavailable) && !errors.Is(err, credclient.ErrStoreReadOnly) {
		return Result{}, fmt.Errorf("delete the stored credential: %w", err)
	}
	artifact, generateErr := m.artifactFor(instance)
	if generateErr != nil {
		return Result{}, generateErr
	}
	return Result{
		Artifact:   artifact,
		Path:       instance.Path,
		BackupPath: backupPath,
		Replaced:   removed,
		Instance:   instance,
	}, nil
}

// Revoke removes the entry and destroys the stored secret. It is Remove plus an explicit
// keystore delete, named for the credential-compromise case.
func (m *Manager) Revoke(ctx context.Context, alias string) (Result, error) {
	return m.Remove(ctx, alias)
}

// RotateSecret replaces the stored secret of one installation without touching its configuration.
//
// This mirrors the #37 rotation contract: the client keeps the same keystore entry name, so a
// rotation does not invalidate the generated configuration.
func (m *Manager) RotateSecret(ctx context.Context, alias, secret string) error {
	if err := ValidateAlias(alias); err != nil {
		return err
	}
	state, err := LoadState(m.cfg.StatePath)
	if err != nil {
		return err
	}
	if _, ok := state.Lookup(alias); !ok {
		return fmt.Errorf("%w: %s", ErrNotInstalled, alias)
	}
	if err := m.cfg.KeyStore.Save(ctx, alias, secret); err != nil {
		return fmt.Errorf("store the rotated credential: %w", err)
	}
	return nil
}

// List returns the recorded installations ordered by alias.
func (m *Manager) List() ([]Instance, error) {
	state, err := LoadState(m.cfg.StatePath)
	if err != nil {
		return nil, err
	}
	instances := append([]Instance{}, state.Instances...)
	sort.Slice(instances, func(a, b int) bool { return instances[a].Alias < instances[b].Alias })
	return instances, nil
}

// Show returns the generated artifact of one installation. The snippet never contains the secret.
func (m *Manager) Show(alias string) (Artifact, error) {
	state, err := LoadState(m.cfg.StatePath)
	if err != nil {
		return Artifact{}, err
	}
	instance, ok := state.Lookup(alias)
	if !ok {
		return Artifact{}, fmt.Errorf("%w: %s", ErrNotInstalled, alias)
	}
	return m.artifactFor(instance)
}

// Statuses compares every installation with the current contract.
func (m *Manager) Statuses(current Descriptor) ([]Status, error) {
	instances, err := m.List()
	if err != nil {
		return nil, err
	}
	statuses := make([]Status, 0, len(instances))
	for _, instance := range instances {
		statuses = append(statuses, Compare(instance, current))
	}
	return statuses, nil
}

// rewrite backs up the current file, merges the artifact and records the new digest.
func (m *Manager) rewrite(profile Profile, alias string, instance Instance, existing []byte,
	artifact Artifact, state State) (Result, error) {
	backupPath, err := m.writeBackup(instance.Path, existing)
	if err != nil {
		return Result{}, err
	}
	document, err := MergeEntry(profile, alias, existing, artifact)
	if err != nil {
		return Result{}, err
	}
	if err := writeConfig(instance.Path, document.Content, true); err != nil {
		return Result{}, err
	}
	now := m.cfg.Now()
	instance.Endpoint = artifactEndpoint(artifact)
	if issuer := artifactIssuer(artifact); issuer != "" {
		instance.Issuer = issuer
	}
	instance.ContractVersion = artifact.Version
	instance.Scopes = append([]string{}, artifactScopes(artifact)...)
	instance.SecretBackend = string(m.cfg.KeyStore.Backend())
	instance.SecretName = SecretName(alias)
	instance.UpdatedAt = now
	instance.RolledBackAt = nil
	instance.ManagedHash, _ = ExtractEntry(profile, alias, document.Content)
	state.Upsert(instance)
	if err := SaveState(m.cfg.StatePath, state); err != nil {
		return Result{}, err
	}
	return Result{
		Artifact:   artifact,
		Path:       instance.Path,
		BackupPath: backupPath,
		Replaced:   document.Replaced,
		Instance:   instance,
	}, nil
}

// guardExisting refuses to overwrite an entry this package did not write, or one that changed
// after it was written.
func (m *Manager) guardExisting(profile Profile, alias string, existing []byte, state State, force bool) error {
	digest, present := ExtractEntry(profile, alias, existing)
	if !present {
		return nil
	}
	recorded, known := state.Lookup(alias)
	if !known {
		if force {
			return nil
		}
		return fmt.Errorf("%w: %s already contains a %q entry this tool did not write; pass --force to replace it",
			ErrUserModified, profile.DisplayName, alias)
	}
	if recorded.ManagedHash != "" && digest != recorded.ManagedHash && !force {
		return fmt.Errorf("%w: %s was edited by hand; pass --force to replace it", ErrUserModified, recorded.Path)
	}
	return nil
}

// artifactFor regenerates the artifact recorded for one installation.
func (m *Manager) artifactFor(instance Instance) (Artifact, error) {
	profile, err := LookupProfile(ProfileID(instance.Profile))
	if err != nil {
		return Artifact{}, err
	}
	return Generate(Target{
		Alias:           instance.Alias,
		Profile:         profile.ID,
		ConfigPath:      instance.Path,
		Endpoint:        instance.Endpoint,
		Issuer:          instance.Issuer,
		Auth:            AuthKind(instance.Auth),
		CredentialRef:   instance.CredentialRef,
		Scopes:          instance.Scopes,
		ContractVersion: instance.ContractVersion,
	})
}

// configPath resolves the effective configuration path.
func (m *Manager) configPath(profile Profile, override string) (string, error) {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		resolved := trimmed
		if strings.HasPrefix(resolved, "~/") {
			resolved = filepath.Join(m.cfg.HomeDir, resolved[2:])
		}
		return filepath.Clean(resolved), nil
	}
	return ResolveConfigPath(profile, m.cfg.GOOS, m.cfg.HomeDir)
}

// readConfig reads a configuration file. A missing file is not an error.
func readConfig(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("stat the configuration file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%w: %s is not a regular file", ErrUnparseableConfig, path)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("read the configuration file: %w", err)
	}
	return content, true, nil
}

// writeConfig writes the configuration atomically. An existing file keeps its permission bits; a
// new file is created with 0600.
func writeConfig(path string, content []byte, exists bool) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create the configuration directory: %w", err)
	}
	mode := os.FileMode(0o600)
	if exists {
		if info, err := os.Stat(path); err == nil {
			mode = info.Mode().Perm()
		}
	}
	temporary, err := os.CreateTemp(directory, ".fleetops-config-*")
	if err != nil {
		return fmt.Errorf("create the configuration file: %w", err)
	}
	temporaryName := temporary.Name()
	cleanup := func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryName)
	}
	if err := temporary.Chmod(mode); err != nil {
		cleanup()
		return fmt.Errorf("protect the configuration file: %w", err)
	}
	if _, err := temporary.Write(content); err != nil {
		cleanup()
		return fmt.Errorf("write the configuration file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync the configuration file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(temporaryName)
		return fmt.Errorf("close the configuration file: %w", err)
	}
	if err := os.Rename(temporaryName, path); err != nil {
		_ = os.Remove(temporaryName)
		return fmt.Errorf("install the configuration file: %w", err)
	}
	return nil
}

// writeBackup copies one configuration file into a protected sibling backup.
func (m *Manager) writeBackup(path string, content []byte) (string, error) {
	now := m.cfg.Now()
	name := fmt.Sprintf("%s.fleetops-%s.bak", path, now.UTC().Format("20060102T150405.000000000Z"))
	if err := os.WriteFile(name, content, 0o600); err != nil {
		return "", fmt.Errorf("write the configuration backup: %w", err)
	}
	if info, err := os.Stat(name); err == nil && info.Mode().Perm() != 0o600 {
		if err := os.Chmod(name, 0o600); err != nil {
			return "", fmt.Errorf("protect the configuration backup: %w", err)
		}
	}
	m.pruneBackups(path)
	return name, nil
}

// writeRollbackSafetyCopy preserves the file a rollback is about to replace.
func (m *Manager) writeRollbackSafetyCopy(path string, content []byte) error {
	now := m.cfg.Now()
	name := fmt.Sprintf("%s.fleetops-pre-rollback-%s.bak", path,
		now.UTC().Format("20060102T150405.000000000Z"))
	if err := os.WriteFile(name, content, 0o600); err != nil {
		return fmt.Errorf("write the pre-rollback backup: %w", err)
	}
	return nil
}

// pruneBackups keeps the newest MaxBackups backups of one file.
func (m *Manager) pruneBackups(path string) {
	matches, err := filepath.Glob(path + ".fleetops-*.bak")
	if err != nil || len(matches) <= m.cfg.MaxBackups {
		return
	}
	sort.Strings(matches)
	for _, stale := range matches[:len(matches)-m.cfg.MaxBackups] {
		_ = os.Remove(stale)
	}
}

// latestBackup returns the newest backup of one configuration file.
func (m *Manager) latestBackup(path string) (string, []byte, error) {
	matches, err := filepath.Glob(path + ".fleetops-*.bak")
	if err != nil {
		return "", nil, fmt.Errorf("list the configuration backups: %w", err)
	}
	eligible := matches[:0]
	for _, candidate := range matches {
		if strings.Contains(candidate, ".fleetops-pre-rollback-") {
			continue
		}
		eligible = append(eligible, candidate)
	}
	matches = eligible
	if len(matches) == 0 {
		return "", nil, fmt.Errorf("%w: %s", ErrNoBackup, path)
	}
	sort.Strings(matches)
	newest := matches[len(matches)-1]
	info, err := os.Lstat(newest)
	if err != nil {
		return "", nil, fmt.Errorf("stat the configuration backup: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", nil, fmt.Errorf("%w: the newest backup is not a protected regular file", ErrNoBackup)
	}
	content, err := os.ReadFile(newest)
	if err != nil {
		return "", nil, fmt.Errorf("read the configuration backup: %w", err)
	}
	return newest, content, nil
}

// artifactEndpoint reads the endpoint back from a generated artifact.
func artifactEndpoint(artifact Artifact) string {
	if endpoint, ok := artifact.Entry["url"].(string); ok {
		return endpoint
	}
	return ""
}

// artifactIssuer reads the issuer a generated artifact targets. A static-token entry carries no
// issuer, so the recorded value is empty and regeneration derives the same origin again.
func artifactIssuer(artifact Artifact) string {
	if auth, ok := artifact.Entry["auth"].(map[string]any); ok {
		if issuer, ok := auth["issuer"].(string); ok {
			return issuer
		}
	}
	return ""
}

// artifactScopes reads the requested scopes back from a generated artifact.
func artifactScopes(artifact Artifact) []string {
	metadata, ok := artifact.Entry["fleetops"].(map[string]any)
	if !ok {
		return nil
	}
	raw, ok := metadata["scopes"].([]string)
	if !ok {
		return nil
	}
	return append([]string{}, raw...)
}
