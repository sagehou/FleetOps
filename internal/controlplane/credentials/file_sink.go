package credentials

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
)

// FileRotationSink delivers an automatically rotated OAuth client secret to a protected file.
//
// It is the headless default for a deployment whose client reads the same local secret store.
// The directory must be 0700 and every file is written atomically with mode 0600; the plaintext
// is never placed in a log or an audit record. A deployment that uses an external secret manager
// supplies its own RotationSink instead.
type FileRotationSink struct {
	dir string
}

// NewFileRotationSink creates and validates the delivery directory.
func NewFileRotationSink(directory string) (*FileRotationSink, error) {
	directory = strings.TrimSpace(directory)
	if directory == "" {
		return nil, errors.New("credentials: a rotation delivery directory is required")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, fmt.Errorf("create rotation delivery directory: %w", err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		return nil, fmt.Errorf("stat rotation delivery directory: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("credentials: the rotation delivery path is not a directory")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("credentials: the rotation delivery directory must not be group- or world-accessible")
	}
	return &FileRotationSink{dir: directory}, nil
}

// Deliver writes one new secret. The credential id is a UUID, so it cannot escape the directory.
func (s *FileRotationSink) Deliver(_ context.Context, credential domain.AgentCredential, secret string, _ domain.Timestamp) error {
	if strings.TrimSpace(secret) == "" {
		return errors.New("credentials: refusing to deliver an empty secret")
	}
	if len(credential.ID) != 36 {
		return errors.New("credentials: the credential id is not a UUID")
	}
	path := filepath.Join(s.dir, credential.ID+".secret")
	temporary, err := os.CreateTemp(s.dir, ".rotation-*")
	if err != nil {
		return fmt.Errorf("create rotation delivery file: %w", err)
	}
	name := temporary.Name()
	cleanup := func() {
		_ = temporary.Close()
		_ = os.Remove(name)
	}
	if err := temporary.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("protect rotation delivery file: %w", err)
	}
	if _, err := temporary.WriteString(secret + "\n"); err != nil {
		cleanup()
		return fmt.Errorf("write rotation delivery file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync rotation delivery file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("close rotation delivery file: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("install rotation delivery file: %w", err)
	}
	return nil
}
