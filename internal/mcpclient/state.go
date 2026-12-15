package mcpclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// StateVersion is the local state schema version. A newer file is refused rather than partially
// understood, so an older binary cannot silently drop an installation it does not know.
const StateVersion = 1

// StateFileName is the local state file name inside the FleetOps configuration directory.
const StateFileName = "mcp-clients.json"

// ErrInsecureStateFile reports a state file this build will not trust or rewrite.
var ErrInsecureStateFile = errors.New("mcpclient: the local state file is not protected")

// Instance is one managed client installation.
//
// It records what was written, not the secret: SecretName is a keystore entry name, and
// ManagedHash is the digest of the entry recorded at install time. It is what lets an update
// notice that the operator edited the entry by hand.
type Instance struct {
	Alias           string     `json:"alias"`
	Profile         string     `json:"profile"`
	Path            string     `json:"path"`
	Format          string     `json:"format"`
	Endpoint        string     `json:"endpoint"`
	Issuer          string     `json:"issuer,omitempty"`
	Auth            string     `json:"auth"`
	CredentialRef   string     `json:"credential_ref,omitempty"`
	ContractVersion string     `json:"contract_version"`
	Scopes          []string   `json:"scopes"`
	SecretBackend   string     `json:"secret_backend"`
	SecretName      string     `json:"secret_name"`
	ManagedHash     string     `json:"managed_hash"`
	InstalledAt     time.Time  `json:"installed_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
	RolledBackAt    *time.Time `json:"rolled_back_at,omitempty"`
}

// State is the complete local state file.
type State struct {
	Version   int        `json:"version"`
	Instances []Instance `json:"instances"`
}

// Lookup returns one instance by alias.
func (s State) Lookup(alias string) (Instance, bool) {
	for _, instance := range s.Instances {
		if instance.Alias == alias {
			return instance, true
		}
	}
	return Instance{}, false
}

// Upsert inserts or replaces one instance, keeping the list ordered by alias.
func (s *State) Upsert(instance Instance) {
	for index := range s.Instances {
		if s.Instances[index].Alias == instance.Alias {
			s.Instances[index] = instance
			return
		}
	}
	s.Instances = append(s.Instances, instance)
	sortInstances(s.Instances)
}

// Remove deletes one instance by alias.
func (s *State) Remove(alias string) bool {
	for index := range s.Instances {
		if s.Instances[index].Alias == alias {
			s.Instances = append(s.Instances[:index], s.Instances[index+1:]...)
			return true
		}
	}
	return false
}

// sortInstances orders installations by alias so two runs produce the same file.
func sortInstances(instances []Instance) {
	for i := 1; i < len(instances); i++ {
		for j := i; j > 0 && instances[j].Alias < instances[j-1].Alias; j-- {
			instances[j], instances[j-1] = instances[j-1], instances[j]
		}
	}
}

// LoadState reads the local state file. A missing file is an empty state, not an error.
//
// A file that is group- or world-readable is refused: it names endpoints, aliases and credential
// identifiers, and a shared account could otherwise read which deployments this operator reaches.
func LoadState(path string) (State, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return State{}, errors.New("mcpclient: a state file path is required")
	}
	info, err := os.Lstat(trimmed)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return State{Version: StateVersion}, nil
		}
		return State{}, fmt.Errorf("stat the local state file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return State{}, fmt.Errorf("%w: the state path is not a regular file", ErrInsecureStateFile)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return State{}, fmt.Errorf("%w: the state file must not be group- or world-accessible", ErrInsecureStateFile)
	}
	raw, err := os.ReadFile(trimmed)
	if err != nil {
		return State{}, fmt.Errorf("read the local state file: %w", err)
	}
	var state State
	if err := json.Unmarshal(raw, &state); err != nil {
		return State{}, fmt.Errorf("%w: the state file is not valid JSON", ErrInsecureStateFile)
	}
	if state.Version != StateVersion {
		return State{}, fmt.Errorf("%w: unsupported state version %d", ErrInsecureStateFile, state.Version)
	}
	return state, nil
}

// SaveState writes the local state atomically with mode 0600 in a 0700 directory.
func SaveState(path string, state State) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return errors.New("mcpclient: a state file path is required")
	}
	state.Version = StateVersion
	if state.Instances == nil {
		state.Instances = []Instance{}
	}
	sortInstances(state.Instances)
	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return errors.New("mcpclient: the state could not be encoded")
	}
	directory := filepath.Dir(trimmed)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create the state directory: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".mcp-clients-*")
	if err != nil {
		return fmt.Errorf("create the state file: %w", err)
	}
	temporaryName := temporary.Name()
	cleanup := func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryName)
	}
	if err := temporary.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("protect the state file: %w", err)
	}
	if _, err := temporary.Write(append(encoded, '\n')); err != nil {
		cleanup()
		return fmt.Errorf("write the state file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync the state file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(temporaryName)
		return fmt.Errorf("close the state file: %w", err)
	}
	if err := os.Rename(temporaryName, trimmed); err != nil {
		_ = os.Remove(temporaryName)
		return fmt.Errorf("install the state file: %w", err)
	}
	return nil
}

// DefaultStatePath returns the local state file path.
func DefaultStatePath(goos, home string) string {
	return filepath.Join(configDirectory(goos, home), StateFileName)
}

// configDirectory returns the FleetOps configuration directory for one platform.
func configDirectory(goos, home string) string {
	if goos == "windows" {
		return filepath.Join(home, "AppData", "Roaming", "FleetOps")
	}
	if base := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); base != "" && goos != "darwin" {
		return filepath.Join(base, "fleetops")
	}
	if goos == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "FleetOps")
	}
	return filepath.Join(home, ".config", "fleetops")
}
