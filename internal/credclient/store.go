package credclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// SecretStore is the client-side credential storage port.
//
// The first-choice adapter is an OS keystore. A headless deployment can use the protected-file
// store below, an environment variable for a read-only injection, or an external secret-manager
// adapter. A Skill file or ordinary client configuration must never be used.
type SecretStore interface {
	Load(ctx context.Context, name string) (string, error)
	Save(ctx context.Context, name, value string) error
	Delete(ctx context.Context, name string) error
}

// ErrSecretNotFound reports a missing entry without distinguishing it from a deleted one.
var ErrSecretNotFound = errors.New("the secret is not stored")

// ErrStoreReadOnly reports a store that cannot persist a value.
var ErrStoreReadOnly = errors.New("the secret store is read-only")

// FileStore stores secrets in a dedicated directory with mode 0700 and files with mode 0600.
//
// The directory is deliberately separate from ordinary configuration. Load refuses a file that
// is group- or world-accessible, a symlink, or a non-regular file; an operator who loosens the
// permissions gets a diagnostic instead of a silent credential exposure.
type FileStore struct {
	dir string
}

// NewFileStore creates the directory when needed and verifies its permissions.
func NewFileStore(directory string) (*FileStore, error) {
	directory = strings.TrimSpace(directory)
	if directory == "" {
		return nil, errors.New("credclient: a secret directory is required")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, fmt.Errorf("create secret directory: %w", err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		return nil, fmt.Errorf("stat secret directory: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("credclient: the secret path is not a directory")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("credclient: the secret directory must not be group- or world-accessible")
	}
	return &FileStore{dir: directory}, nil
}

// Load reads one protected secret file.
func (s *FileStore) Load(_ context.Context, name string) (string, error) {
	path, err := s.path(name)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrSecretNotFound
		}
		return "", fmt.Errorf("stat secret file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", errors.New("credclient: the secret path is not a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("credclient: the secret file must not be group- or world-accessible")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrSecretNotFound
		}
		return "", fmt.Errorf("read secret file: %w", err)
	}
	value := strings.TrimSpace(string(raw))
	if value == "" {
		return "", ErrSecretNotFound
	}
	return value, nil
}

// Save writes one secret atomically with mode 0600.
func (s *FileStore) Save(_ context.Context, name, value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("credclient: refusing to store an empty secret")
	}
	path, err := s.path(name)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(s.dir, ".secret-*")
	if err != nil {
		return fmt.Errorf("create secret file: %w", err)
	}
	temporaryName := temporary.Name()
	cleanup := func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryName)
	}
	if err := temporary.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("protect secret file: %w", err)
	}
	if _, err := temporary.WriteString(strings.TrimSpace(value) + "\n"); err != nil {
		cleanup()
		return fmt.Errorf("write secret file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync secret file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(temporaryName)
		return fmt.Errorf("close secret file: %w", err)
	}
	if err := os.Rename(temporaryName, path); err != nil {
		_ = os.Remove(temporaryName)
		return fmt.Errorf("install secret file: %w", err)
	}
	return nil
}

// Delete removes one secret file. A missing file is not an error.
func (s *FileStore) Delete(_ context.Context, name string) error {
	path, err := s.path(name)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete secret file: %w", err)
	}
	return nil
}

// path validates a logical name and resolves it inside the store directory.
func (s *FileStore) path(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 128 {
		return "", errors.New("credclient: a secret name is required")
	}
	for _, char := range name {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= 'A' && char <= 'Z':
		case char >= '0' && char <= '9':
		case char == '.', char == '_', char == '-':
		default:
			return "", errors.New("credclient: the secret name contains an unsupported character")
		}
	}
	if name == "." || name == ".." || strings.Contains(name, "..") {
		return "", errors.New("credclient: the secret name is not safe")
	}
	resolved := filepath.Join(s.dir, name)
	relative, err := filepath.Rel(s.dir, resolved)
	if err != nil || strings.HasPrefix(relative, "..") {
		return "", errors.New("credclient: the secret path escapes its directory")
	}
	return resolved, nil
}

// EnvStore reads one secret from an environment variable. It is intentionally read-only: an
// environment cannot be updated for a running process, so pretending to save would be a silent
// failure.
type EnvStore struct {
	Prefix string
}

// Load reads the variable named Prefix+name.
func (s EnvStore) Load(_ context.Context, name string) (string, error) {
	value := strings.TrimSpace(os.Getenv(s.Prefix + name))
	if value == "" {
		return "", ErrSecretNotFound
	}
	return value, nil
}

// Save implements SecretStore and always refuses.
func (EnvStore) Save(context.Context, string, string) error { return ErrStoreReadOnly }

// Delete implements SecretStore and always refuses.
func (EnvStore) Delete(context.Context, string) error { return ErrStoreReadOnly }

// MemoryStore is the deterministic test adapter. It is not a production storage choice.
type MemoryStore struct {
	mu       sync.Mutex
	values   map[string]string
	readOnly bool
}

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{values: make(map[string]string)}
}

// Load returns one stored value.
func (s *MemoryStore) Load(_ context.Context, name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, ok := s.values[name]
	if !ok || value == "" {
		return "", ErrSecretNotFound
	}
	return value, nil
}

// Save stores one value.
func (s *MemoryStore) Save(_ context.Context, name, value string) error {
	if s.readOnly {
		return ErrStoreReadOnly
	}
	if strings.TrimSpace(value) == "" {
		return errors.New("credclient: refusing to store an empty secret")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[name] = value
	return nil
}

// Delete removes one value.
func (s *MemoryStore) Delete(_ context.Context, name string) error {
	if s.readOnly {
		return ErrStoreReadOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.values, name)
	return nil
}
