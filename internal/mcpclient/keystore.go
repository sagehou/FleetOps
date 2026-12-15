package mcpclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sagehou/FleetOps/internal/credclient"
)

// SecretBackend names where a client credential is stored on the operator's machine.
//
// The OS keystore is the first choice in the product documentation, but it is not implemented in
// this repository: an adapter is injected through the same SecretStore port as every other
// backend, so adding Keychain/Credential Manager/Secret Service is a caller-supplied store rather
// than a change here.
type SecretBackend string

// The supported backends.
const (
	// BackendFile is a 0700 directory of 0600 files, the headless fallback.
	BackendFile SecretBackend = "file"
	// BackendEnv reads one injected environment variable and cannot persist a rotation.
	BackendEnv SecretBackend = "env"
	// BackendMemory is the deterministic test backend.
	BackendMemory SecretBackend = "memory"
	// BackendExternal is an injected OS-keystore or secret-manager adapter.
	BackendExternal SecretBackend = "external"
)

// ErrKeyStoreUnavailable reports that no secure store could be established. It is terminal: the
// package refuses to write configuration that would need a plaintext credential instead.
var ErrKeyStoreUnavailable = errors.New("mcpclient: no secure keystore is available")

// KeyStoreConfig configures one secret backend.
type KeyStoreConfig struct {
	// Backend selects the backend. Empty is refused so a caller cannot accidentally get the
	// weaker file fallback in a context that expected an OS keystore.
	Backend SecretBackend
	// Directory is the protected directory of the file backend.
	Directory string
	// EnvPrefix is prepended to the entry name by the environment backend.
	EnvPrefix string
	// Store is an injected adapter. It is required for BackendExternal and accepted for
	// BackendMemory in tests.
	Store credclient.SecretStore
}

// KeyStore stores one secret per alias behind a fail-closed backend.
type KeyStore struct {
	backend SecretBackend
	store   credclient.SecretStore
}

// ResolveKeyStore builds the configured backend.
//
// A backend that cannot guarantee protection is an error, never a downgrade: the file backend
// refuses a group/world-accessible directory, the environment backend is read-only, and an
// external adapter must be supplied.
func ResolveKeyStore(config KeyStoreConfig) (KeyStore, error) {
	switch config.Backend {
	case BackendFile:
		directory := strings.TrimSpace(config.Directory)
		if directory == "" {
			return KeyStore{}, fmt.Errorf("%w: the file backend needs a directory", ErrKeyStoreUnavailable)
		}
		store, err := credclient.NewFileStore(directory)
		if err != nil {
			return KeyStore{}, fmt.Errorf("%w: %w", ErrKeyStoreUnavailable, err)
		}
		return KeyStore{backend: BackendFile, store: store}, nil
	case BackendEnv:
		prefix := strings.TrimSpace(config.EnvPrefix)
		if prefix == "" {
			prefix = "FLEETOPS_MCP_"
		}
		return KeyStore{backend: BackendEnv, store: credclient.EnvStore{Prefix: prefix}}, nil
	case BackendMemory:
		if config.Store == nil {
			return KeyStore{backend: BackendMemory, store: credclient.NewMemoryStore()}, nil
		}
		return KeyStore{backend: BackendMemory, store: config.Store}, nil
	case BackendExternal:
		if config.Store == nil {
			return KeyStore{}, fmt.Errorf("%w: no external adapter was supplied", ErrKeyStoreUnavailable)
		}
		return KeyStore{backend: BackendExternal, store: config.Store}, nil
	default:
		return KeyStore{}, fmt.Errorf("%w: unknown backend %q", ErrKeyStoreUnavailable, string(config.Backend))
	}
}

// Backend returns the selected backend.
func (k KeyStore) Backend() SecretBackend { return k.backend }

// Describe returns a non-secret description of the reference an entry names.
func (k KeyStore) Describe(alias string) string {
	return "keystore://fleetops/" + alias + "/" + string(k.backend)
}

// Load reads the secret of one alias.
func (k KeyStore) Load(ctx context.Context, alias string) (string, error) {
	if err := ValidateAlias(alias); err != nil {
		return "", err
	}
	value, err := k.store.Load(ctx, SecretName(alias))
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(value) == "" {
		return "", credclient.ErrSecretNotFound
	}
	return value, nil
}

// Save writes the secret of one alias. A backend that cannot persist refuses; the caller must then
// fail instead of writing a configuration whose secret does not exist.
func (k KeyStore) Save(ctx context.Context, alias, value string) error {
	if err := ValidateAlias(alias); err != nil {
		return err
	}
	if strings.TrimSpace(value) == "" {
		return errors.New("mcpclient: refusing to store an empty secret")
	}
	return k.store.Save(ctx, SecretName(alias), value)
}

// Delete removes the secret of one alias.
func (k KeyStore) Delete(ctx context.Context, alias string) error {
	if err := ValidateAlias(alias); err != nil {
		return err
	}
	err := k.store.Delete(ctx, SecretName(alias))
	if errors.Is(err, credclient.ErrSecretNotFound) {
		return nil
	}
	return err
}

// DefaultSecretDirectory is the protected directory of the file backend when the operator does not
// choose one. It is separate from the state file and from any client configuration.
func DefaultSecretDirectory(goos, home string) string {
	if goos == "windows" {
		return filepath.Join(home, "AppData", "Roaming", "FleetOps", "secrets")
	}
	if base := os.Getenv("XDG_CONFIG_HOME"); base != "" && goos != "darwin" {
		return filepath.Join(base, "fleetops", "secrets")
	}
	if goos == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "FleetOps", "secrets")
	}
	return filepath.Join(home, ".config", "fleetops", "secrets")
}
