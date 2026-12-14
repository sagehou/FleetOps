package systemd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Protected drop-in configuration (Issue #54).
//
// A drop-in is a small file below `<unit>.d/`, never a replacement for the vendor unit. This
// implementation enforces four structural rules:
//
//  1. The caller supplies a validated unit name and drop-in file name, never a path. The path is
//     derived under one resolved root; every component below that root is checked with Lstat so a
//     symlink cannot redirect the write outside it.
//  2. The exact approved content is hashed before anything is written. A digest mismatch, an
//     oversized body, invalid UTF-8 or an embedded NUL is refused while no host file has changed.
//  3. The new content is staged in the same directory, verified through the injected verifier,
//     fsynced and only then renamed over the destination. systemd-analyze runs on a synthetic unit
//     file in a 0700 staging directory, so a failed verification leaves the real path untouched.
//  4. The previous version is moved to `.bak` and restored when daemon-reload or the health probe
//     fails. A successful apply keeps the `.bak` for an explicit rollback; a failure never leaves
//     the host on a partially applied file.
//
// The content is untrusted data. It is parsed by systemd-analyze, never by this package, and it is
// never interpreted as a command.

// DefaultDropinRoot is the systemd administrator configuration directory. Vendor units below
// /usr/lib/systemd/system are never written.
const DefaultDropinRoot = "/etc/systemd/system"

// DefaultAnalyzeBinary is the fixed verification binary.
const DefaultAnalyzeBinary = "systemd-analyze"

// Drop-in errors. They are sentinels so the helper and the executor can classify a refusal without
// reading detail text.
var (
	// ErrDropinDenied reports a unit, name or path outside the configured scope.
	ErrDropinDenied = errors.New("systemd drop-in is not allowed")
	// ErrDropinConflict reports that the current file does not match the approved prior digest.
	ErrDropinConflict = adapters.ErrDropinConflict
	// ErrDropinVerification reports that systemd-analyze refused the staged content.
	ErrDropinVerification = adapters.ErrDropinVerification
	// ErrDropinRolledBack reports a failure whose previous version was restored.
	ErrDropinRolledBack = adapters.ErrDropinRolledBack
	// ErrDropinUncertain reports a failure where the final state could not be proven.
	ErrDropinUncertain = adapters.ErrDropinUncertain
)

// DropinVerifier validates staged content before it replaces a live file.
type DropinVerifier interface {
	Verify(ctx context.Context, unit string, content []byte) error
}

// VerifyFunc adapts a function to DropinVerifier.
type VerifyFunc func(ctx context.Context, unit string, content []byte) error

// Verify implements DropinVerifier.
func (f VerifyFunc) Verify(ctx context.Context, unit string, content []byte) error {
	return f(ctx, unit, content)
}

// DropinAudit is one bounded audit record for an apply or rollback.
//
// It never carries content. Hashes identify the versions; the unit/name identify the target.
type DropinAudit struct {
	Unit         string
	Name         string
	Path         string
	BeforeSHA256 string
	AfterSHA256  string
	Outcome      string
	ReasonCode   string
}

// DropinConfig configures a DropinStore.
type DropinConfig struct {
	// Reader supplies the registered unit scope and the fixed system command runner. Required.
	Reader *Adapter
	// Root is the administrator unit directory. Empty uses DefaultDropinRoot. Tests override it
	// with a temporary directory; the resolved path is the only writable subtree.
	Root string
	// Verifier validates staged content. Required: a store that cannot verify content before
	// replacing a live file would make "verification failed, nothing written" unprovable.
	Verifier DropinVerifier
	// Health probes one unit after daemon-reload. Nil uses the reader's fixed `show` call and
	// requires a unit that was active before the change to still be active.
	Health func(ctx context.Context, unit string, wasActive bool) error
	// Recorder receives one bounded audit record per attempt. Nil discards.
	Recorder func(DropinAudit)
}

// DropinStore applies and reads protected drop-ins.
type DropinStore struct {
	reader    *Adapter
	lifecycle *Lifecycle
	root      string
	verifier  DropinVerifier
	health    func(ctx context.Context, unit string, wasActive bool) error
	record    func(DropinAudit)
}

var _ adapters.UnitDropin = (*DropinStore)(nil)

// NewDropinStore validates the configuration and resolves the writable root.
func NewDropinStore(config DropinConfig) (*DropinStore, error) {
	if config.Reader == nil {
		return nil, errors.New("systemd drop-in store requires the read-only adapter")
	}
	root := strings.TrimSpace(config.Root)
	if root == "" {
		root = DefaultDropinRoot
	}
	if !filepath.IsAbs(root) {
		return nil, errors.New("systemd drop-in root must be an absolute path")
	}
	resolved, err := resolveRoot(root)
	if err != nil {
		return nil, err
	}
	store := &DropinStore{
		reader:    config.Reader,
		lifecycle: &Lifecycle{reader: config.Reader},
		root:      resolved,
		verifier:  config.Verifier,
		health:    config.Health,
		record:    config.Recorder,
	}
	if store.verifier == nil {
		return nil, errors.New("systemd drop-in store requires a verifier")
	}
	if store.health == nil {
		store.health = store.probeHealth
	}
	return store, nil
}

// resolveRoot resolves the configured root once. A symlinked /etc/systemd/system is legal on some
// hosts; resolving it makes every later component check relative to the real directory. The root
// itself must be a directory, never a file.
func resolveRoot(root string) (string, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return "", fmt.Errorf("inspect the systemd drop-in root: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		resolved, resolveErr := filepath.EvalSymlinks(root)
		if resolveErr != nil {
			return "", fmt.Errorf("resolve the systemd drop-in root: %w", resolveErr)
		}
		root = resolved
		info, err = os.Lstat(root)
		if err != nil {
			return "", fmt.Errorf("inspect the resolved systemd drop-in root: %w", err)
		}
	}
	if !info.IsDir() {
		return "", errors.New("the systemd drop-in root is not a directory")
	}
	return filepath.Clean(root), nil
}

// ReadDropin reads one managed drop-in. It never follows a symlink and never reads outside the
// configured root.
func (s *DropinStore) ReadDropin(_ context.Context, ref adapters.UnitRef, name string) (adapters.DropinState, error) {
	unit, err := s.scopedUnit(ref)
	if err != nil {
		return adapters.DropinState{}, err
	}
	if err := domain.ValidateDropinName(name); err != nil {
		return adapters.DropinState{}, fmt.Errorf("%w: %w", ErrDropinDenied, err)
	}
	path, err := s.safePath(unit, name, false)
	if err != nil {
		return adapters.DropinState{}, err
	}
	content, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return adapters.DropinState{}, os.ErrNotExist
		}
		return adapters.DropinState{}, fmt.Errorf("read the systemd drop-in: %w", err)
	}
	if len(content) > domain.MaxDropinContentBytes {
		return adapters.DropinState{}, fmt.Errorf("%w: the drop-in exceeds %d bytes",
			ErrDropinDenied, domain.MaxDropinContentBytes)
	}
	sum := sha256.Sum256(content)
	return adapters.DropinState{
		Name:          name,
		Path:          unit + ".d/" + name,
		Content:       content,
		ContentSHA256: "sha256:" + hex.EncodeToString(sum[:]),
	}, nil
}

// ApplyDropin installs one exact approved drop-in.
func (s *DropinStore) ApplyDropin(ctx context.Context, ref adapters.UnitRef, spec adapters.DropinSpec) (adapters.DropinResult, error) {
	unit, err := s.scopedUnit(ref)
	if err != nil {
		return adapters.DropinResult{}, err
	}
	if domain.IsProtectedSystemdUnit(unit) {
		return adapters.DropinResult{}, fmt.Errorf("%w: unit %q is on the protected denylist",
			ErrDropinDenied, unit)
	}
	if err := domain.ValidateDropinName(spec.Name); err != nil {
		return adapters.DropinResult{}, fmt.Errorf("%w: %w", ErrDropinDenied, err)
	}
	if err := validateDropinContent(spec.Content); err != nil {
		return adapters.DropinResult{}, err
	}
	after := sha256Hex(spec.Content)
	if spec.Revision != after {
		return adapters.DropinResult{}, fmt.Errorf("%w: the content digest does not match the approved revision",
			ErrDropinDenied)
	}
	if err := ctx.Err(); err != nil {
		return adapters.DropinResult{}, err
	}

	dir := filepath.Join(s.root, unit+".d")
	_, dirStatErr := os.Lstat(dir)
	dirExisted := dirStatErr == nil
	path, err := s.safePath(unit, spec.Name, true)
	if err != nil {
		return adapters.DropinResult{}, err
	}
	succeeded := false
	defer func() {
		if !succeeded && !dirExisted {
			// Verification or conflict refusal must not leave even an empty management
			// directory behind. os.Remove refuses a non-empty directory, so a real file is
			// never discarded here.
			_ = os.Remove(dir)
		}
	}()
	before, existed, err := readExisting(path)
	if err != nil {
		return adapters.DropinResult{}, err
	}
	beforeDigest := "absent"
	if existed {
		beforeDigest = sha256Hex(before)
	}
	if expected := strings.TrimSpace(spec.Before); expected != "" && expected != "unknown" && expected != beforeDigest {
		return adapters.DropinResult{}, fmt.Errorf("%w: current digest is %s, the plan expected %s",
			ErrDropinConflict, beforeDigest, expected)
	}
	wasActive := false
	if state, stateErr := s.observeUnit(ctx, unit); stateErr == nil {
		wasActive = state == "active"
	}

	stageDir := filepath.Dir(path)
	temp, err := s.writeTemp(stageDir, spec.Name, spec.Content)
	if err != nil {
		return adapters.DropinResult{}, err
	}
	// Verification runs on the staged bytes before any live path is touched. A failure removes
	// the temp file and leaves the previous version exactly where it was.
	if err := s.verifier.Verify(ctx, unit, spec.Content); err != nil {
		_ = os.Remove(temp)
		s.audit(DropinAudit{Unit: unit, Name: spec.Name, Path: relativeDropin(unit, spec.Name),
			BeforeSHA256: beforeDigest, AfterSHA256: after, Outcome: "failed", ReasonCode: "verify_failed"})
		return adapters.DropinResult{}, fmt.Errorf("%w: %w", ErrDropinVerification, err)
	}
	if err := ctx.Err(); err != nil {
		_ = os.Remove(temp)
		return adapters.DropinResult{}, err
	}

	backup := path + ".bak"
	if existed {
		if err := s.prepareBackup(backup); err != nil {
			_ = os.Remove(temp)
			return adapters.DropinResult{}, err
		}
		if err := os.Rename(path, backup); err != nil {
			_ = os.Remove(temp)
			return adapters.DropinResult{}, fmt.Errorf("stage the previous systemd drop-in: %w", err)
		}
	}
	restore := func() error {
		_ = os.Remove(path)
		if existed {
			if renameErr := os.Rename(backup, path); renameErr != nil {
				return renameErr
			}
			return nil
		}
		_ = os.Remove(backup)
		return nil
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		_ = restore()
		return adapters.DropinResult{}, fmt.Errorf("replace the systemd drop-in: %w", err)
	}
	if err := syncDir(stageDir); err != nil {
		_ = restore()
		return adapters.DropinResult{}, fmt.Errorf("sync the systemd drop-in directory: %w", err)
	}
	// Read the installed file back before declaring success. The content is the exact approved
	// body, so a digest mismatch is a failed write, not a formatting difference.
	installed, readErr := os.ReadFile(path)
	if readErr != nil || sha256Hex(installed) != after {
		restoreErr := restore()
		outcome, reason := "rolled_back", "readback_failed"
		if restoreErr != nil {
			outcome, reason = "uncertain", "rollback_failed"
		}
		s.audit(DropinAudit{Unit: unit, Name: spec.Name, Path: relativeDropin(unit, spec.Name),
			BeforeSHA256: beforeDigest, AfterSHA256: after, Outcome: outcome, ReasonCode: reason})
		if restoreErr != nil {
			return adapters.DropinResult{}, fmt.Errorf("%w: the installed drop-in could not be read back and rollback failed: %w",
				ErrDropinUncertain, restoreErr)
		}
		if readErr != nil {
			return adapters.DropinResult{}, fmt.Errorf("%w: read back the installed drop-in: %w", ErrDropinRolledBack, readErr)
		}
		return adapters.DropinResult{}, fmt.Errorf("%w: the installed drop-in content does not match the approved revision",
			ErrDropinRolledBack)
	}

	if err := s.lifecycle.DaemonReload(ctx, adapters.UnitRef{Name: unit}); err != nil {
		restoreErr := restore()
		reason := "daemon_reload_failed"
		outcome := "rolled_back"
		if restoreErr != nil {
			reason = "rollback_failed"
			outcome = "uncertain"
		}
		s.audit(DropinAudit{Unit: unit, Name: spec.Name, Path: relativeDropin(unit, spec.Name),
			BeforeSHA256: beforeDigest, AfterSHA256: after, Outcome: outcome, ReasonCode: reason})
		if restoreErr != nil {
			return adapters.DropinResult{}, fmt.Errorf("%w: daemon-reload failed and restoring %s failed: %w",
				ErrDropinUncertain, spec.Name, restoreErr)
		}
		return adapters.DropinResult{}, fmt.Errorf("%w: daemon-reload failed: %w", ErrDropinRolledBack, err)
	}
	if err := s.health(ctx, unit, wasActive); err != nil {
		restoreErr := restore()
		reason := "health_failed"
		outcome := "rolled_back"
		if restoreErr != nil {
			reason = "rollback_failed"
			outcome = "uncertain"
		}
		s.audit(DropinAudit{Unit: unit, Name: spec.Name, Path: relativeDropin(unit, spec.Name),
			BeforeSHA256: beforeDigest, AfterSHA256: after, Outcome: outcome, ReasonCode: reason})
		if restoreErr != nil {
			return adapters.DropinResult{}, fmt.Errorf("%w: health probe failed and restoring %s failed: %w",
				ErrDropinUncertain, spec.Name, restoreErr)
		}
		return adapters.DropinResult{}, fmt.Errorf("%w: health probe failed: %w", ErrDropinRolledBack, err)
	}

	succeeded = true
	result := adapters.DropinResult{
		Name:           spec.Name,
		Path:           relativeDropin(unit, spec.Name),
		BeforeSHA256:   beforeDigest,
		AfterSHA256:    after,
		Backup:         existed,
		DaemonReloaded: true,
	}
	s.audit(DropinAudit{Unit: unit, Name: spec.Name, Path: result.Path,
		BeforeSHA256: beforeDigest, AfterSHA256: after, Outcome: "applied"})
	return result, nil
}

// scopedUnit validates the unit and checks it against the registered scope and the protected
// floor. The helper repeats this check; the Agent-side copy keeps an accidentally unregistered
// unit from reaching a privileged call.
func (s *DropinStore) scopedUnit(ref adapters.UnitRef) (string, error) {
	unit := strings.TrimSpace(ref.Name)
	if err := validateUnitName(unit); err != nil {
		return "", fmt.Errorf("%w: %w", ErrDropinDenied, err)
	}
	permitted := false
	for _, pattern := range s.reader.patterns {
		if matched, err := filepath.Match(pattern, unit); err == nil && matched {
			permitted = true
			break
		}
	}
	if !permitted {
		return "", fmt.Errorf("%w: unit %q is outside the registered scope", ErrDropinDenied, unit)
	}
	if domain.IsProtectedSystemdUnit(unit) {
		return "", fmt.Errorf("%w: unit %q is protected", ErrDropinDenied, unit)
	}
	return unit, nil
}

// safePath derives and checks the only writable path for one unit/name.
//
// Every existing component below the resolved root is checked with Lstat: a symlink is refused
// rather than followed. `createDir` creates the unit's `.d` directory only after the root itself
// has been checked.
func (s *DropinStore) safePath(unit, name string, createDir bool) (string, error) {
	dir := filepath.Join(s.root, unit+".d")
	if err := s.checkDirectory(dir, createDir); err != nil {
		return "", err
	}
	path := filepath.Join(dir, name)
	if err := ensureWithin(s.root, path); err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: the drop-in path is a symlink", ErrDropinDenied)
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("%w: the drop-in path is not a regular file", ErrDropinDenied)
		}
	case errors.Is(err, os.ErrNotExist):
		// Expected for a first write and for a read that reports not-exist.
	default:
		return "", fmt.Errorf("inspect the systemd drop-in path: %w", err)
	}
	return path, nil
}

// checkDirectory verifies that dir is a directory below the root, optionally creating it.
func (s *DropinStore) checkDirectory(dir string, create bool) error {
	if err := ensureWithin(s.root, dir); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("%w: %s is not a real directory", ErrDropinDenied, filepath.Base(dir))
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect the systemd drop-in directory: %w", err)
	}
	if !create {
		return os.ErrNotExist
	}
	// Mkdir (not MkdirAll) under an already-resolved root: the unit directory is exactly one
	// level, so an attacker cannot make us create an intermediate path through a symlink.
	if err := os.Mkdir(dir, 0o755); err != nil {
		return fmt.Errorf("create the systemd drop-in directory: %w", err)
	}
	return syncDir(s.root)
}

// writeTemp writes the exact content into a new 0600 file in the destination directory.
func (s *DropinStore) writeTemp(dir, name string, content []byte) (string, error) {
	suffix, err := randomSuffix()
	if err != nil {
		return "", fmt.Errorf("generate a temporary drop-in name: %w", err)
	}
	temp := filepath.Join(dir, "."+name+".tmp-"+suffix)
	file, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("create the temporary systemd drop-in: %w", err)
	}
	remove := true
	defer func() {
		if remove {
			_ = file.Close()
			_ = os.Remove(temp)
		}
	}()
	if _, err := file.Write(content); err != nil {
		return "", fmt.Errorf("write the temporary systemd drop-in: %w", err)
	}
	if err := file.Sync(); err != nil {
		return "", fmt.Errorf("sync the temporary systemd drop-in: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("close the temporary systemd drop-in: %w", err)
	}
	// systemd reads drop-ins as root; the temporary file only needs to be there until the
	// rename. Keep it owner-readable and let the final file inherit the directory's convention.
	if err := os.Chmod(temp, 0o644); err != nil {
		return "", fmt.Errorf("set the temporary systemd drop-in mode: %w", err)
	}
	remove = false
	return temp, nil
}

// prepareBackup refuses a symlinked or non-regular `.bak` before it is replaced.
func (s *DropinStore) prepareBackup(backup string) error {
	info, err := os.Lstat(backup)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect the systemd drop-in backup: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: the backup path is not a regular file", ErrDropinDenied)
	}
	return nil
}

// observeUnit reads the current ActiveState through the adapter's fixed `show` call.
func (s *DropinStore) observeUnit(ctx context.Context, unit string) (string, error) {
	output, err := s.reader.run(ctx, []string{"show", "--no-pager", "--timestamp=us+utc",
		"--property=Id,ActiveState,SubState,LoadState", "--", unit})
	if err != nil {
		return "", err
	}
	units, err := parseShowOutput(output)
	if err != nil {
		return "", err
	}
	for _, state := range units {
		if state.Name == unit {
			return state.ActiveState, nil
		}
	}
	return "", errors.New("the unit did not answer show")
}

// probeHealth is the default post-change probe: a unit that was active must still be active, and
// a unit must never be left failed.
func (s *DropinStore) probeHealth(ctx context.Context, unit string, wasActive bool) error {
	state, err := s.observeUnit(ctx, unit)
	if err != nil {
		return err
	}
	if state == "failed" {
		return errors.New("the unit is failed after the drop-in")
	}
	if wasActive && state != "active" {
		return fmt.Errorf("the unit was active before the drop-in and is %q after it", state)
	}
	return nil
}

// audit emits one bounded record; it never includes content.
func (s *DropinStore) audit(event DropinAudit) {
	if s.record != nil {
		s.record(event)
	}
}

// relativeDropin renders the unit-relative path shown in audit and task results.
func relativeDropin(unit, name string) string {
	return unit + ".d/" + name
}

// validateDropinContent bounds and shape-checks the exact body before it is written.
func validateDropinContent(content []byte) error {
	if len(content) == 0 {
		return fmt.Errorf("%w: a drop-in must not be empty", ErrDropinDenied)
	}
	if len(content) > domain.MaxDropinContentBytes {
		return fmt.Errorf("%w: a drop-in may be at most %d bytes", ErrDropinDenied, domain.MaxDropinContentBytes)
	}
	if !utf8.Valid(content) {
		return fmt.Errorf("%w: a drop-in must be valid UTF-8", ErrDropinDenied)
	}
	if strings.IndexByte(string(content), 0) >= 0 {
		return fmt.Errorf("%w: a drop-in must not contain NUL", ErrDropinDenied)
	}
	return nil
}

// readExisting reads the current content and distinguishes absent from empty.
func readExisting(path string) ([]byte, bool, error) {
	content, err := os.ReadFile(path)
	if err == nil {
		if len(content) > domain.MaxDropinContentBytes {
			return nil, true, fmt.Errorf("%w: the current drop-in exceeds %d bytes",
				ErrDropinConflict, domain.MaxDropinContentBytes)
		}
		return content, true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return nil, false, fmt.Errorf("read the current systemd drop-in: %w", err)
}

// ensureWithin proves path is below root after cleaning, without resolving symlinks.
func ensureWithin(root, path string) error {
	rel, err := filepath.Rel(root, filepath.Clean(path))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("%w: the path escapes the drop-in root", ErrDropinDenied)
	}
	return nil
}

// syncDir fsyncs a directory so a rename is durable before the caller relies on it.
func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

// sha256Hex renders the canonical digest form used by plans, tasks and audit.
func sha256Hex(content []byte) string {
	sum := sha256.Sum256(content)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// randomSuffix returns 12 random bytes as lowercase hex.
func randomSuffix() (string, error) {
	buf := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// AnalyzeVerifier validates one drop-in by asking systemd-analyze to parse a synthetic unit file.
//
// The runner owns the fixed binary, exactly as the production systemctl runner does: argv starts
// with the subcommand, and the runner prefixes `systemd-analyze` (see execrun.Runner). The argv
// passed here is `verify --man=no -- <staged-unit>`. The staged file lives in a 0700 temporary
// directory, not on the systemd search path, and is removed before returning. Systemd-analyze's
// own stderr is bounded and only used as an error detail.
type AnalyzeVerifier struct {
	// Runner executes the fixed argv. It is expected to prefix the configured binary, so the
	// verifier passes only the subcommand.
	Runner Runner
}

// Verify implements DropinVerifier.
func (v *AnalyzeVerifier) Verify(ctx context.Context, unit string, content []byte) error {
	if v.Runner == nil {
		return errors.New("systemd-analyze verifier requires a runner")
	}
	dir, err := os.MkdirTemp("", "fleetops-dropin-verify-")
	if err != nil {
		return fmt.Errorf("create the verification directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("secure the verification directory: %w", err)
	}
	path := filepath.Join(dir, unit)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return fmt.Errorf("stage the verification unit: %w", err)
	}
	if _, err := v.Runner.Run(ctx, []string{"verify", "--man=no", "--", path}); err != nil {
		return fmt.Errorf("systemd-analyze verify: %w", err)
	}
	return nil
}
