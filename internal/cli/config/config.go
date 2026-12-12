// Package config resolves the fleetopsctl connection settings.
//
// Precedence is explicit, because a silently ignored setting is a support incident:
//
//	command-line flag  >  environment variable  >  config file  >  built-in default
//
// The config file never holds a credential. A token in a config file would be copied by
// backups, pasted in bug reports and read by every process the user runs, so credentials
// live in the separate 0600 file owned by package creds. Only the environment variable is
// accepted as a non-interactive credential source, never a command-line flag: an argument
// is visible in `ps` to every user on the host.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// FileName is the config file name inside the config directory.
const FileName = "config.json"

// Settings are the persisted, non-secret client settings.
type Settings struct {
	// Server is the Control Plane base URL.
	Server string `json:"server,omitempty"`
	// Output is the default output format: `human` or `json`.
	Output string `json:"output,omitempty"`
	// Language is the default `--language` value.
	Language string `json:"language,omitempty"`
	// Timeout is the per-request timeout in seconds.
	Timeout int `json:"timeout_seconds,omitempty"`
}

// Environment variable names. They are documented in docs/CLI.md so scripts can rely on them; the
// token variable is deliberately the only non-interactive credential source beside stdin, and it
// is never a command-line flag.
const (
	EnvConfig      = "FLEETOPS_CONFIG"
	EnvCredentials = "FLEETOPS_CREDENTIALS"
	EnvServer      = "FLEETOPS_SERVER"
	EnvToken       = "FLEETOPS_TOKEN"
	EnvOutput      = "FLEETOPS_OUTPUT"
	EnvLanguage    = "FLEETOPS_LANGUAGE"
)

// The POSIX locale variables LC_ALL, LC_MESSAGES and LANG are read by the i18n resolver, not here:
// language negotiation belongs to the shared contract owned by Issue #57.

// Dir returns the configuration directory, creating nothing.
func Dir() (string, error) {
	if explicit := os.Getenv(EnvConfig); explicit != "" {
		return filepath.Dir(explicit), nil
	}
	if base := os.Getenv("XDG_CONFIG_HOME"); base != "" {
		return filepath.Join(base, "fleetops"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}

	return filepath.Join(home, ".config", "fleetops"), nil
}

// Path returns the config file path.
func Path() (string, error) {
	if explicit := os.Getenv(EnvConfig); explicit != "" {
		return explicit, nil
	}
	dir, err := Dir()
	if err != nil {
		return "", err
	}

	return filepath.Join(dir, FileName), nil
}

// CredentialsPath returns the credential file path.
func CredentialsPath() (string, error) {
	if explicit := os.Getenv(EnvCredentials); explicit != "" {
		return explicit, nil
	}
	dir, err := Dir()
	if err != nil {
		return "", err
	}

	return filepath.Join(dir, "credentials.json"), nil
}

// Load reads the config file. A missing file is not an error: every setting has a default
// or comes from the environment, so a fresh install works with no config at all.
func Load(path string) (Settings, error) {
	var settings Settings

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return settings, nil
		}

		return settings, fmt.Errorf("read config file: %w", err)
	}
	if len(data) == 0 {
		return settings, nil
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		return Settings{}, fmt.Errorf("parse config file %q: %w", path, err)
	}

	return settings, nil
}

// Save writes the config file with 0600 permissions.
//
// It is not a credential, but it names the server and the user's identity trail; keeping it
// private costs nothing and avoids leaking an internal hostname to other local users.
func Save(path string, settings Settings) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}

	payload, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	payload = append(payload, '\n')

	temp, err := os.CreateTemp(dir, ".config-*")
	if err != nil {
		return fmt.Errorf("create temporary config file: %w", err)
	}
	tempName := temp.Name()
	defer func() { _ = os.Remove(tempName) }()

	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()

		return fmt.Errorf("restrict temporary config file: %w", err)
	}
	if _, err := temp.Write(payload); err != nil {
		_ = temp.Close()

		return fmt.Errorf("write config: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close config: %w", err)
	}
	if err := os.Rename(tempName, path); err != nil {
		return fmt.Errorf("replace config file: %w", err)
	}

	return nil
}

// Resolved is the effective configuration after every source is applied.
type Resolved struct {
	Server      string
	Output      string
	Language    string
	TimeoutSecs int
	Token       string
}

// Overrides are the command-line values, empty when a flag was not given.
type Overrides struct {
	Server   string
	Output   string
	Language string
}

// Resolve applies flag > env > file > default.
//
// env is the process environment as KEY=VALUE entries rather than read from os.Getenv, so the
// precedence is testable and a command's inputs stay fully explicit.
func Resolve(settings Settings, overrides Overrides, env []string) Resolved {
	resolved := Resolved{
		Server:      firstNonEmpty(overrides.Server, LookupEnv(env, EnvServer), settings.Server),
		Output:      firstNonEmpty(overrides.Output, LookupEnv(env, EnvOutput), settings.Output, "human"),
		Language:    firstNonEmpty(overrides.Language, LookupEnv(env, EnvLanguage), settings.Language),
		TimeoutSecs: settings.Timeout,
		Token:       LookupEnv(env, EnvToken),
	}
	if resolved.TimeoutSecs <= 0 {
		resolved.TimeoutSecs = 30
	}

	return resolved
}

// LookupEnv reads one KEY=VALUE entry from an environment snapshot.
func LookupEnv(env []string, name string) string {
	prefix := name + "="
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			return strings.TrimPrefix(entry, prefix)
		}
	}

	return ""
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}

	return ""
}
