// Package bootstrap writes the one-time setup token to the local data volume.
//
// The token is the only way to create the first owner, so it is generated with 256 bits of
// entropy, stored as a digest in the database and written to a 0600 file inside the data
// directory. It is never logged, never returned by an API and never written to ordinary
// configuration.
package bootstrap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
)

// ErrSetupComplete reports that the first owner already exists; a setup token is not issued.
var ErrSetupComplete = errors.New("the instance is already initialized")

// TokenIssuer is the part of the authentication service this package needs.
type TokenIssuer interface {
	SetupState(ctx context.Context) (domain.InstanceState, error)
	RotateSetupToken(ctx context.Context) (string, error)
}

// SetupTokenPath is the documented location inside the data volume.
func SetupTokenPath(dataDir string) string {
	return filepath.Join(dataDir, "bootstrap", "setup-token")
}

// EnsureSetupToken makes the token file agree with the database.
//
// When rotate is false and the existing file already matches the stored digest, nothing changes.
// Otherwise a fresh token is issued and written atomically with mode 0600. The plaintext is never
// returned to a caller that might log it: only the path is returned.
func EnsureSetupToken(ctx context.Context, issuer TokenIssuer, dataDir string, rotate bool) (string, error) {
	state, err := issuer.SetupState(ctx)
	if err != nil {
		return "", err
	}
	if !state.SetupRequired() {
		return "", ErrSetupComplete
	}
	path := SetupTokenPath(dataDir)
	if !rotate {
		if data, readErr := os.ReadFile(path); readErr == nil {
			existing := strings.TrimSpace(string(data))
			if existing != "" && digest(existing) == state.SetupTokenDigest {
				if info, statErr := os.Stat(path); statErr == nil && info.Mode().Perm()&0o077 == 0 {
					return path, nil
				}
			}
		}
	}
	token, err := issuer.RotateSetupToken(ctx)
	if err != nil {
		return "", err
	}
	if err := writeSecret(path, token); err != nil {
		return "", err
	}
	return path, nil
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// writeSecret writes the token atomically with 0600 permissions.
func writeSecret(path, value string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create bootstrap directory: %w", err)
	}
	temp, err := os.CreateTemp(dir, ".setup-token-*")
	if err != nil {
		return fmt.Errorf("create temporary setup token: %w", err)
	}
	tempName := temp.Name()
	defer func() { _ = os.Remove(tempName) }()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return fmt.Errorf("set setup token permissions: %w", err)
	}
	if _, err := temp.WriteString(value + "\n"); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write setup token: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("flush setup token: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close setup token: %w", err)
	}
	if err := os.Rename(tempName, path); err != nil {
		return fmt.Errorf("install setup token: %w", err)
	}
	return nil
}
