// Package creds stores the fleetopsctl credential on local disk.
//
// The store is deliberately the only component that knows where a credential lives and how
// it is written. Rules it enforces:
//
//   - the file is created with mode 0600 inside a 0700 directory;
//   - a file readable by anyone else is refused rather than silently loaded;
//   - writes are atomic, so an interrupted command cannot truncate a working credential;
//   - the value is opaque. Nothing here parses, validates or reinterprets a token, which is
//     what lets Issue #8 define the real credential mechanism without changing this package.
package creds

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// FileMode is the permission a credential file must have.
const FileMode fs.FileMode = 0o600

// DirMode is the permission the containing directory must have.
const DirMode fs.FileMode = 0o700

// schemaVersion versions the on-disk document so a future format change is explicit.
const schemaVersion = 1

// Errors returned by this package. They are distinct so callers can tell "not signed in"
// from "the file is unsafe" and never mistake one for the other.
var (
	// ErrNotFound reports that no credential is stored.
	ErrNotFound = errors.New("no stored credential")
	// ErrInsecurePermissions reports a credential file readable by group or others.
	ErrInsecurePermissions = errors.New("credential file permissions are too broad")
)

// Method names how a credential is presented to the API.
//
// ADR-0012 (#142/#317) confines human REST to the browser session cookie. The CLI imports that
// existing session cookie (and its CSRF token for mutations) through `fleetopsctl login`; it
// never presents a Bearer credential, and Agent/MCP credentials are not accepted here.
type Method string

// MethodSession is a browser session cookie presented as `Cookie: fleetops_session=<value>`
// with the matching `X-CSRF-Token` header for mutations.
const MethodSession Method = "browser_session"

// Secret is a credential value that never renders itself.
//
// It is a distinct type so a careless `%v`, `%+v`, `%s` or slog attribute cannot print the
// token: formatting uses redactedString, and only Reveal returns the value, which makes
// every place a secret can escape greppable in review.
type Secret string

// String implements fmt.Stringer and always redacts.
func (Secret) String() string { return redactedString }

// GoString implements fmt.GoStringer so `%#v` redacts too.
func (Secret) GoString() string { return "creds.Secret(" + redactedString + ")" }

// Format handles every fmt verb, including the ones that would bypass String.
//
// The verb is deliberately ignored: `%x`, `%q` and `%s` must all redact.
func (Secret) Format(state fmt.State, _ rune) {
	fmt.Fprint(state, redactedString)
}

// LogValue implements slog.LogValuer so structured logging redacts.
func (Secret) LogValue() slog.Value { return slog.StringValue(redactedString) }

// Reveal returns the raw value. Call only where the credential is actually presented.
func (s Secret) Reveal() string { return string(s) }

// MarshalJSON writes the real value. It is used only when persisting the file, never when
// rendering command output.
func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(string(s)) }

// UnmarshalJSON reads the stored value.
func (s *Secret) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*s = Secret(raw)

	return nil
}

const redactedString = "[redacted]"

// Credential is one stored credential.
type Credential struct {
	Version int    `json:"version"`
	Method  Method `json:"method"`
	Server  string `json:"server"`
	// Token is the opaque browser session cookie value for MethodSession.
	Token Secret `json:"token"`
	// CSRFToken is the session-bound CSRF token returned by GET /api/v1/auth/session.
	CSRFToken Secret    `json:"csrf_token,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Store reads and writes one credential file.
type Store struct {
	path string
}

// NewStore returns a store bound to path.
func NewStore(path string) Store { return Store{path: path} }

// Path reports the configured file path.
func (s Store) Path() string { return s.path }

// Load reads the stored credential.
//
// A missing file is ErrNotFound and an unsafe file is ErrInsecurePermissions; both are
// returned without a token ever being copied into an error message.
func (s Store) Load() (Credential, error) {
	var credential Credential

	info, err := os.Stat(s.path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return credential, ErrNotFound
		}

		return credential, fmt.Errorf("stat credential file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return credential, fmt.Errorf("credential path %q is not a regular file", s.path)
	}
	if err := checkPermissions(info.Mode()); err != nil {
		return credential, err
	}

	data, err := os.ReadFile(s.path)
	if err != nil {
		return credential, fmt.Errorf("read credential file: %w", err)
	}
	if err := json.Unmarshal(data, &credential); err != nil {
		return credential, fmt.Errorf("parse credential file: %w", err)
	}
	if credential.Version != schemaVersion {
		return credential, fmt.Errorf("unsupported credential file version %d", credential.Version)
	}
	if credential.Method != MethodSession || credential.Token == "" {
		return credential, errors.New("credential file is incomplete or uses an unsupported method")
	}

	return credential, nil
}

// Save writes the credential atomically with 0600 permissions.
func (s Store) Save(credential Credential) error {
	if credential.Method != MethodSession || credential.Token == "" {
		return errors.New("refusing to store an incomplete or unsupported credential")
	}
	credential.Version = schemaVersion

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, DirMode); err != nil {
		return fmt.Errorf("create credential directory: %w", err)
	}
	// MkdirAll leaves an existing directory's mode untouched, so tighten it explicitly.
	if err := os.Chmod(dir, DirMode); err != nil {
		return fmt.Errorf("restrict credential directory: %w", err)
	}

	payload, err := json.Marshal(credential)
	if err != nil {
		return fmt.Errorf("encode credential: %w", err)
	}

	temp, err := os.CreateTemp(dir, ".credentials-*")
	if err != nil {
		return fmt.Errorf("create temporary credential file: %w", err)
	}
	tempName := temp.Name()
	// Cleanup on every failure path; a successful rename makes this a no-op.
	defer func() { _ = os.Remove(tempName) }()

	if err := temp.Chmod(FileMode); err != nil {
		_ = temp.Close()

		return fmt.Errorf("restrict temporary credential file: %w", err)
	}
	if _, err := temp.Write(payload); err != nil {
		_ = temp.Close()

		return fmt.Errorf("write credential: %w", err)
	}
	// Flush to disk before the rename so a crash cannot leave an empty credential behind.
	if err := temp.Sync(); err != nil {
		_ = temp.Close()

		return fmt.Errorf("sync credential: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close credential: %w", err)
	}
	if err := os.Rename(tempName, s.path); err != nil {
		return fmt.Errorf("replace credential file: %w", err)
	}

	return nil
}

// Delete removes the stored credential. It is idempotent.
func (s Store) Delete() error {
	err := os.Remove(s.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove credential file: %w", err)
	}

	return nil
}

// checkPermissions rejects a file that group or others can read or write.
//
// The check is skipped on platforms without Unix permission bits, where the mode is
// synthetic; CI runs on Linux, so the negative path is exercised there.
func checkPermissions(mode fs.FileMode) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if mode.Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %#o, want %#o", ErrInsecurePermissions, mode.Perm(), FileMode)
	}

	return nil
}
