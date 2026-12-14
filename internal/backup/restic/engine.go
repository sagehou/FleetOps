// Package restic is a narrow adapter around the restic backup engine.
//
// It deliberately does not become a backup repository manager: it consumes a repository
// location and Secret files provisioned by the existing backup service and executes a closed set
// of commands with fixed argv. There is no shell, no caller-supplied flag list and no implicit
// fallback from a configured off-host backend to a local directory.
package restic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// snapshotFileName is the deterministic name inside every restic snapshot. The source is the
	// verified SQLite snapshot produced by Issue #28, not the live WAL database.
	snapshotFileName = "fleetops.sqlite"
	// snapshotPrefix is the Issue #28 snapshot naming contract. Backing up an arbitrary SQLite
	// file would turn the adapter into a general-purpose exfiltration path.
	snapshotPrefix = "fleetops-backup-"
	// checksumTagPrefix names the idempotency tag attached to every uploaded snapshot.
	checksumTagPrefix = "fleetops-checksum-"
	// maxPasswordFileBytes and maxCredentialsFileBytes bound secret-file reads.
	maxPasswordFileBytes    = 1 << 20
	maxCredentialsFileBytes = 64 << 10
	// maxDetailBytes bounds the redacted detail stored in the status document.
	maxDetailBytes = 512
)

// VerifyFunc proves that a restored file is a readable SQLite snapshot with a consistent
// migration ledger. The maintenance package supplies the real implementation through
// NewResticEngine; tests supply a real SQLite verifier or a fixture.
type VerifyFunc func(ctx context.Context, snapshotPath, workspace string) (Verification, error)

// Verification is the post-restore proof returned by VerifyFunc.
type Verification struct {
	SchemaVersion int64
	Tables        int
	Indexes       int
	ForeignKeys   int
	Rows          map[string]int64
	Migrated      bool
	DurationMS    int64
}

// Config builds a restic Engine. It contains paths and backend identifiers only; secret values
// live in the files named by PasswordFile and S3.CredentialsFile.
type Config struct {
	// Binary is the restic executable. Empty uses "restic". The base name must be restic so a
	// configuration typo cannot turn the adapter into a generic process launcher.
	Binary string
	// Backend is the validated repository target.
	Backend BackendConfig
	// PasswordFile is the Secret file holding the repository password. It is passed to
	// restic by path and is never placed in argv as a value, in the environment or in a log.
	PasswordFile string
	// CacheDirectory is restic's cache. Empty leaves restic's own default in place.
	CacheDirectory string
	// RestoreRoot is the private parent directory for isolated restore drills. It is required.
	RestoreRoot string
	// Hostname is the restic snapshot host value. Empty uses "fleetops-controlplane".
	Hostname string
	// Executor runs commands. The zero value uses OSExecutor.
	Executor Executor
	// Verify is required for BackupAndVerify. A caller may use Backup alone without it, but the
	// production path always sets it.
	Verify VerifyFunc
	// Logger receives operational warnings. A nil logger discards them.
	Logger *slog.Logger
	// Now supplies instants for the status caller. A nil value uses time.Now.
	Now func() time.Time
	// MaxOutputBytes bounds stdout/stderr capture. Zero uses DefaultMaxOutputBytes.
	MaxOutputBytes int
}

// Engine is a configured restic adapter.
type Engine struct {
	backend         Backend
	binary          string
	passwordFile    string
	cacheDirectory  string
	restoreRoot     string
	hostname        string
	executor        Executor
	verify          VerifyFunc
	logger          *slog.Logger
	now             func() time.Time
	maxOutputBytes  int
	secretFragments []string
}

// InitResult reports one repository initialization attempt.
type InitResult struct {
	Initialized        bool
	AlreadyInitialized bool
	Duration           time.Duration
	Backend            string
	Repository         string
}

// CheckResult reports one repository check.
type CheckResult struct {
	Duration   time.Duration
	Backend    string
	Repository string
}

// Snapshot is the subset of restic's snapshot metadata this adapter exposes.
type Snapshot struct {
	ID       string
	Time     string
	Hostname string
	Paths    []string
	Tags     []string
}

// BackupResult reports one uploaded (or idempotently reused) snapshot.
type BackupResult struct {
	SnapshotID      string
	SHA256          string
	RestoredSHA256  string
	SizeBytes       int64
	Reused          bool
	Verified        bool
	RestoreVerified bool
	SchemaVersion   int64
	RestoreTables   int
	Duration        time.Duration
	Backend         string
	Repository      string
}

// RestoreResult reports one restore into a previously empty target.
type RestoreResult struct {
	SnapshotID   string
	Target       string
	SnapshotPath string
	SHA256       string
	SizeBytes    int64
	Duration     time.Duration
}

type snapshotSource struct {
	path   string
	size   int64
	digest string
}

// New validates the configuration, reads the Secret files for redaction and returns a stopped
// Engine. It creates the private cache and restore directories with mode 0700.
func New(config Config) (*Engine, error) {
	binary := strings.TrimSpace(config.Binary)
	if binary == "" {
		binary = "restic"
	}
	if strings.ContainsAny(binary, "\x00\r\n") {
		return nil, configError("restic binary contains control characters")
	}
	base := strings.ToLower(filepath.Base(binary))
	if base != "restic" && base != "restic.exe" {
		return nil, configError("restic binary %q must have the base name restic", binary)
	}
	backend, err := NewBackend(config.Backend)
	if err != nil {
		return nil, configError("invalid restic backend: %v", err)
	}
	passwordFile, password, err := resolveSecretFile(config.PasswordFile, "restic password file", maxPasswordFileBytes, true)
	if err != nil {
		return nil, err
	}
	secrets := []string{password}
	if backend.Kind() == BackendS3 {
		_, credentials, credentialsErr := resolveSecretFile(
			config.Backend.S3.CredentialsFile, "s3 credentials file", maxCredentialsFileBytes, false)
		if credentialsErr != nil {
			return nil, credentialsErr
		}
		credentialSecrets, parseErr := parseCredentials([]byte(credentials))
		if parseErr != nil {
			return nil, configError("s3 credentials file: %v", parseErr)
		}
		secrets = append(secrets, credentialSecrets...)
	}
	cacheDirectory, err := optionalDirectory(config.CacheDirectory, "restic cache directory")
	if err != nil {
		return nil, err
	}
	restoreRoot, err := requiredDirectory(config.RestoreRoot, "restic restore root")
	if err != nil {
		return nil, err
	}
	hostname := strings.TrimSpace(config.Hostname)
	if hostname == "" {
		hostname = "fleetops-controlplane"
	}
	if strings.ContainsAny(hostname, "\x00\r\n\t ") {
		return nil, configError("restic hostname must not contain whitespace or control characters")
	}
	executor := config.Executor
	if executor == nil {
		executor = OSExecutor{}
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	maxOutput := config.MaxOutputBytes
	if maxOutput <= 0 {
		maxOutput = DefaultMaxOutputBytes
	}
	if maxOutput > 16*DefaultMaxOutputBytes {
		maxOutput = 16 * DefaultMaxOutputBytes
	}
	return &Engine{
		backend:         backend,
		binary:          binary,
		passwordFile:    passwordFile,
		cacheDirectory:  cacheDirectory,
		restoreRoot:     restoreRoot,
		hostname:        hostname,
		executor:        executor,
		verify:          config.Verify,
		logger:          logger,
		now:             now,
		maxOutputBytes:  maxOutput,
		secretFragments: uniqueNonEmpty(secrets),
	}, nil
}

// Init initializes the configured repository. An already-initialized repository is reported as
// success with AlreadyInitialized, which makes a retried task safe.
func (e *Engine) Init(ctx context.Context) (InitResult, error) {
	started := e.now()
	execution, err := e.runRaw(ctx, "init", []string{"init"}, nil)
	result := InitResult{
		Duration:   e.now().Sub(started),
		Backend:    string(e.backend.Kind()),
		Repository: e.backend.Describe(),
	}
	if err != nil {
		return result, err
	}
	if execution.ExitCode == 0 {
		result.Initialized = true
		return result, nil
	}
	text := strings.ToLower(string(execution.Stdout) + "\n" + string(execution.Stderr))
	if containsAny(text, "already initialized", "config already initialized") {
		result.AlreadyInitialized = true
		return result, nil
	}
	return result, e.failure("init", execution, nil)
}

// Backup uploads one verified SQLite snapshot. It first looks for an existing snapshot carrying
// the same content tag, so a retried task does not create a duplicate restore point.
func (e *Engine) Backup(ctx context.Context, sourcePath string) (BackupResult, error) {
	started := e.now()
	source, err := inspectSnapshot(sourcePath)
	if err != nil {
		return BackupResult{}, err
	}
	result := BackupResult{
		SHA256:     source.digest,
		SizeBytes:  source.size,
		Backend:    string(e.backend.Kind()),
		Repository: e.backend.Describe(),
	}
	snapshots, err := e.Snapshots(ctx)
	if err != nil {
		result.Duration = e.now().Sub(started)
		return result, err
	}
	tag := checksumTag(source.digest)
	if existing := findSnapshotByTag(snapshots, tag); existing != nil {
		result.SnapshotID = existing.ID
		result.Reused = true
		result.Verified = true
		result.Duration = e.now().Sub(started)
		return result, nil
	}
	file, err := os.Open(source.path)
	if err != nil {
		result.Duration = e.now().Sub(started)
		return result, &Error{Op: "backup", Code: CodeVerificationFailed, Detail: "open snapshot: " + err.Error(), Err: err}
	}
	defer func() { _ = file.Close() }()
	execution, err := e.run(ctx, "backup", []string{
		"backup",
		"--json",
		"--stdin",
		"--stdin-filename", snapshotFileName,
		"--host", e.hostname,
		"--tag", "fleetops",
		"--tag", "control-plane",
		"--tag", tag,
	}, file)
	result.Duration = e.now().Sub(started)
	if err != nil {
		return result, err
	}
	snapshotID, parseErr := parseBackupSnapshotID(execution.Stdout)
	if parseErr != nil {
		return result, e.malformed("backup", parseErr, execution)
	}
	result.SnapshotID = snapshotID
	result.Verified = true
	return result, nil
}

// Snapshots lists repository snapshots through the fixed `snapshots --json` command.
func (e *Engine) Snapshots(ctx context.Context) ([]Snapshot, error) {
	execution, err := e.run(ctx, "snapshots", []string{"snapshots", "--json"}, nil)
	if err != nil {
		return nil, err
	}
	snapshots, parseErr := parseSnapshots(execution.Stdout)
	if parseErr != nil {
		return nil, e.malformed("snapshots", parseErr, execution)
	}
	return snapshots, nil
}

// Restore restores one snapshot into a target that must not exist or must be empty. It never
// clears or overwrites a non-empty directory, so a mistaken target cannot destroy production data.
func (e *Engine) Restore(ctx context.Context, snapshotID, target string) (RestoreResult, error) {
	started := e.now()
	id := strings.TrimSpace(snapshotID)
	if !validSnapshotID(id) {
		return RestoreResult{}, &Error{
			Op:     "restore",
			Code:   CodeSnapshotMissing,
			Detail: "snapshot id is not a hexadecimal restic id",
		}
	}
	absoluteTarget, err := ensureRestoreTarget(target)
	if err != nil {
		return RestoreResult{}, err
	}
	result := RestoreResult{SnapshotID: id, Target: absoluteTarget}
	if _, err := e.run(ctx, "restore", []string{"restore", id, "--target", absoluteTarget}, nil); err != nil {
		result.Duration = e.now().Sub(started)
		return result, err
	}
	restored, err := findRestoredSnapshot(absoluteTarget)
	if err != nil {
		result.Duration = e.now().Sub(started)
		return result, &Error{Op: "restore", Code: CodeVerificationFailed, Detail: err.Error(), Err: err}
	}
	digest, err := fileDigest(restored)
	if err != nil {
		result.Duration = e.now().Sub(started)
		return result, &Error{Op: "restore", Code: CodeVerificationFailed, Detail: "read restored snapshot: " + err.Error(), Err: err}
	}
	info, err := os.Stat(restored)
	if err != nil {
		result.Duration = e.now().Sub(started)
		return result, &Error{Op: "restore", Code: CodeVerificationFailed, Detail: "stat restored snapshot: " + err.Error(), Err: err}
	}
	result.SnapshotPath = restored
	result.SHA256 = digest
	result.SizeBytes = info.Size()
	result.Duration = e.now().Sub(started)
	return result, nil
}

// Check runs a repository consistency check. It does not restore data; the post-backup drill does.
func (e *Engine) Check(ctx context.Context) (CheckResult, error) {
	started := e.now()
	if _, err := e.run(ctx, "check", []string{"check"}, nil); err != nil {
		return CheckResult{
			Duration:   e.now().Sub(started),
			Backend:    string(e.backend.Kind()),
			Repository: e.backend.Describe(),
		}, err
	}
	return CheckResult{
		Duration:   e.now().Sub(started),
		Backend:    string(e.backend.Kind()),
		Repository: e.backend.Describe(),
	}, nil
}

// BackupAndVerify uploads a snapshot, restores it into a private temporary directory, compares
// the restored bytes with the source digest and runs the configured SQLite verification. A backup
// that cannot be restored is not reported as a verified restore point.
func (e *Engine) BackupAndVerify(ctx context.Context, sourcePath string) (BackupResult, error) {
	started := e.now()
	result, err := e.Backup(ctx, sourcePath)
	if err != nil {
		return result, err
	}
	if e.verify == nil {
		return result, &Error{
			Op:     "verify",
			Code:   CodeVerificationUnavailable,
			Detail: "no snapshot verifier is configured; refusing to call the backup verified",
		}
	}
	runDirectory, err := os.MkdirTemp(e.restoreRoot, "run-")
	if err != nil {
		return result, &Error{Op: "verify", Code: CodeVerificationFailed, Detail: "create restore workspace: " + err.Error(), Err: err}
	}
	defer func() {
		if removeErr := os.RemoveAll(runDirectory); removeErr != nil {
			e.logger.Warn("restic restore workspace cleanup failed", slog.String("error", removeErr.Error()))
		}
	}()
	filesDirectory := filepath.Join(runDirectory, "files")
	restored, err := e.Restore(ctx, result.SnapshotID, filesDirectory)
	if err != nil {
		result.Duration = e.now().Sub(started)
		return result, err
	}
	result.RestoredSHA256 = restored.SHA256
	if restored.SHA256 != result.SHA256 {
		result.Duration = e.now().Sub(started)
		return result, &Error{
			Op:     "verify",
			Code:   CodeVerificationFailed,
			Detail: fmt.Sprintf("restored checksum %s does not match source %s", restored.SHA256, result.SHA256),
		}
	}
	verifyWorkspace := filepath.Join(runDirectory, "verify")
	verification, err := e.verify(ctx, restored.SnapshotPath, verifyWorkspace)
	if err != nil {
		result.Duration = e.now().Sub(started)
		return result, &Error{
			Op:     "verify",
			Code:   CodeVerificationFailed,
			Detail: e.redact(err.Error()),
			Err:    err,
		}
	}
	if verification.SchemaVersion <= 0 || verification.Tables <= 0 {
		result.Duration = e.now().Sub(started)
		return result, &Error{
			Op:     "verify",
			Code:   CodeVerificationFailed,
			Detail: "restored database reported no schema version or tables",
		}
	}
	result.RestoreVerified = true
	result.SchemaVersion = verification.SchemaVersion
	result.RestoreTables = verification.Tables
	result.Duration = e.now().Sub(started)
	return result, nil
}

// runRaw executes one command and classifies start/cancellation failures.
func (e *Engine) runRaw(ctx context.Context, op string, args []string, stdin io.Reader) (Execution, error) {
	execution, err := e.executor.Execute(ctx, Command{
		Name:      e.binary,
		Args:      append(e.baseArgs(), args...),
		Env:       e.environment(),
		Stdin:     stdin,
		OutputCap: e.maxOutputBytes,
	})
	if err != nil {
		return execution, e.failure(op, execution, err)
	}
	return execution, nil
}

// run executes one command and requires a zero exit status.
func (e *Engine) run(ctx context.Context, op string, args []string, stdin io.Reader) (Execution, error) {
	execution, err := e.runRaw(ctx, op, args, stdin)
	if err != nil {
		return execution, err
	}
	if execution.ExitCode != 0 {
		return execution, e.failure(op, execution, nil)
	}
	return execution, nil
}

// baseArgs is the fixed global prefix for every operation.
func (e *Engine) baseArgs() []string {
	args := []string{
		"--repo", e.backend.Repository(),
		"--password-file", e.passwordFile,
	}
	for _, option := range e.backend.Options() {
		args = append(args, "-o", option)
	}
	return args
}

// environment is a minimal allowlist. It never inherits RESTIC_PASSWORD, AWS_ACCESS_KEY_ID,
// AWS_SECRET_ACCESS_KEY or AWS_SESSION_TOKEN from the Control Plane process.
func (e *Engine) environment() []string {
	base := make([]string, 0, 8)
	if pathValue := os.Getenv("PATH"); pathValue != "" {
		base = append(base, "PATH="+pathValue)
	} else {
		base = append(base, "PATH=/usr/local/bin:/usr/bin:/bin")
	}
	if home := os.Getenv("HOME"); home != "" {
		base = append(base, "HOME="+home)
	}
	if temporary := os.Getenv("TMPDIR"); temporary != "" {
		base = append(base, "TMPDIR="+temporary)
	}
	if e.backend.Kind() == BackendSSH {
		if agent := os.Getenv("SSH_AUTH_SOCK"); agent != "" {
			base = append(base, "SSH_AUTH_SOCK="+agent)
		}
	}
	base = append(base, "LANG=C", "LC_ALL=C")
	if e.cacheDirectory != "" {
		base = append(base, "RESTIC_CACHE_DIR="+e.cacheDirectory)
	}
	return mergeEnvironment(base, e.backend.Environment())
}

// failure converts a process result into a stable, redacted error.
func (e *Engine) failure(op string, execution Execution, cause error) error {
	code := classifyFailure(e.backend.Kind(), op, execution, cause)
	detail := ""
	if execution.ExitCode != 0 || cause == nil {
		detail = strings.TrimSpace(string(execution.Stderr))
		if detail == "" {
			detail = strings.TrimSpace(string(execution.Stdout))
		}
	}
	if detail == "" && cause != nil {
		detail = cause.Error()
	}
	return &Error{
		Op:       op,
		Code:     code,
		Detail:   boundDetail(e.redact(detail)),
		ExitCode: execution.ExitCode,
		Err:      cause,
	}
}

func (e *Engine) malformed(op string, cause error, execution Execution) error {
	return &Error{
		Op:       op,
		Code:     CodeCommandFailed,
		Detail:   boundDetail(e.redact("unexpected restic output: " + cause.Error())),
		ExitCode: execution.ExitCode,
		Err:      cause,
	}
}

// redact removes every known Secret value from text before it can reach a status document or log.
func (e *Engine) redact(text string) string {
	if text == "" {
		return ""
	}
	for _, fragment := range e.secretFragments {
		text = strings.ReplaceAll(text, fragment, "[redacted]")
	}
	return text
}

func inspectSnapshot(sourcePath string) (snapshotSource, error) {
	absolute, err := cleanAbsolutePath(sourcePath, "snapshot path")
	if err != nil {
		return snapshotSource{}, &Error{Op: "backup", Code: CodeVerificationFailed, Detail: err.Error(), Err: err}
	}
	if !strings.HasPrefix(filepath.Base(absolute), snapshotPrefix) || !strings.EqualFold(filepath.Ext(absolute), ".sqlite") {
		return snapshotSource{}, &Error{
			Op:     "backup",
			Code:   CodeVerificationFailed,
			Detail: "backup source must be an Issue #28 fleetops-backup-*.sqlite snapshot",
		}
	}
	info, err := os.Lstat(absolute)
	if err != nil {
		return snapshotSource{}, &Error{Op: "backup", Code: CodeVerificationFailed, Detail: "stat snapshot: " + err.Error(), Err: err}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return snapshotSource{}, &Error{Op: "backup", Code: CodeVerificationFailed, Detail: "snapshot must not be a symlink"}
	}
	if !info.Mode().IsRegular() {
		return snapshotSource{}, &Error{Op: "backup", Code: CodeVerificationFailed, Detail: "snapshot is not a regular file"}
	}
	if info.Size() <= 0 {
		return snapshotSource{}, &Error{Op: "backup", Code: CodeVerificationFailed, Detail: "snapshot is empty"}
	}
	file, err := os.Open(absolute)
	if err != nil {
		return snapshotSource{}, &Error{Op: "backup", Code: CodeVerificationFailed, Detail: "open snapshot: " + err.Error(), Err: err}
	}
	header := make([]byte, 16)
	_, readErr := io.ReadFull(file, header)
	closeErr := file.Close()
	if readErr != nil {
		return snapshotSource{}, &Error{Op: "backup", Code: CodeVerificationFailed, Detail: "read snapshot header: " + readErr.Error(), Err: readErr}
	}
	if closeErr != nil {
		return snapshotSource{}, &Error{Op: "backup", Code: CodeVerificationFailed, Detail: "close snapshot: " + closeErr.Error(), Err: closeErr}
	}
	if string(header) != "SQLite format 3\x00" {
		return snapshotSource{}, &Error{Op: "backup", Code: CodeVerificationFailed, Detail: "snapshot is not a SQLite database"}
	}
	digest, err := fileDigest(absolute)
	if err != nil {
		return snapshotSource{}, &Error{Op: "backup", Code: CodeVerificationFailed, Detail: err.Error(), Err: err}
	}
	return snapshotSource{path: absolute, size: info.Size(), digest: digest}, nil
}

func parseSnapshots(raw []byte) ([]Snapshot, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "[]" {
		return []Snapshot{}, nil
	}
	var wire []struct {
		ID       string   `json:"id"`
		Time     string   `json:"time"`
		Hostname string   `json:"hostname"`
		Paths    []string `json:"paths"`
		Tags     []string `json:"tags"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, err
	}
	snapshots := make([]Snapshot, 0, len(wire))
	for _, item := range wire {
		if !validSnapshotID(item.ID) {
			return nil, fmt.Errorf("snapshot id %q is not hexadecimal", item.ID)
		}
		snapshots = append(snapshots, Snapshot{
			ID:       item.ID,
			Time:     item.Time,
			Hostname: item.Hostname,
			Paths:    append([]string(nil), item.Paths...),
			Tags:     append([]string(nil), item.Tags...),
		})
	}
	return snapshots, nil
}

func parseBackupSnapshotID(raw []byte) (string, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var message struct {
			SnapshotID string `json:"snapshot_id"`
		}
		if err := json.Unmarshal([]byte(line), &message); err != nil {
			continue
		}
		if !validSnapshotID(message.SnapshotID) {
			continue
		}
		return message.SnapshotID, nil
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", errors.New("restic backup output contained no snapshot id")
}

func findSnapshotByTag(snapshots []Snapshot, tag string) *Snapshot {
	for index := range snapshots {
		for _, candidate := range snapshots[index].Tags {
			if candidate == tag {
				return &snapshots[index]
			}
		}
	}
	return nil
}

func checksumTag(digest string) string {
	return checksumTagPrefix + strings.ToLower(digest)
}

func validSnapshotID(value string) bool {
	if len(value) < 8 || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if (character >= '0' && character <= '9') ||
			(character >= 'a' && character <= 'f') ||
			(character >= 'A' && character <= 'F') {
			continue
		}
		return false
	}
	return true
}

func ensureRestoreTarget(raw string) (string, error) {
	absolute, err := cleanAbsolutePath(raw, "restore target")
	if err != nil {
		return "", &Error{Op: "restore", Code: CodeTargetNotSafe, Detail: err.Error(), Err: err}
	}
	if absolute == string(filepath.Separator) {
		return "", &Error{Op: "restore", Code: CodeTargetNotSafe, Detail: "restore target must not be a filesystem root"}
	}
	info, err := os.Lstat(absolute)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 {
			return "", &Error{Op: "restore", Code: CodeTargetNotSafe, Detail: "restore target must not be a symlink"}
		}
		if !info.IsDir() {
			return "", &Error{Op: "restore", Code: CodeTargetNotSafe, Detail: "restore target is not a directory"}
		}
		entries, readErr := os.ReadDir(absolute)
		if readErr != nil {
			return "", &Error{Op: "restore", Code: CodeTargetNotSafe, Detail: "read restore target: " + readErr.Error(), Err: readErr}
		}
		if len(entries) > 0 {
			return "", &Error{Op: "restore", Code: CodeTargetNotEmpty, Detail: "restore target already contains entries; refusing to overwrite"}
		}
	case errors.Is(err, os.ErrNotExist):
		// Created below.
	default:
		return "", &Error{Op: "restore", Code: CodeTargetNotSafe, Detail: "stat restore target: " + err.Error(), Err: err}
	}
	if err := os.MkdirAll(absolute, 0o700); err != nil {
		code := CodeTargetNotSafe
		if os.IsPermission(err) {
			code = CodePermissionDenied
		}
		return "", &Error{Op: "restore", Code: code, Detail: "create restore target: " + err.Error(), Err: err}
	}
	return absolute, nil
}

func findRestoredSnapshot(target string) (string, error) {
	var matches []string
	err := filepath.WalkDir(target, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if entry.Name() == snapshotFileName {
			matches = append(matches, current)
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("walk restored tree: %w", err)
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("restored tree does not contain %s", snapshotFileName)
	case 1:
		return matches[0], nil
	default:
		return "", fmt.Errorf("restored tree contains %d %s files", len(matches), snapshotFileName)
	}
}

func fileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", fmt.Errorf("digest %s: %w", path, err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func resolveSecretFile(raw, label string, maxBytes int64, trimNewlines bool) (string, string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", "", configError("%s is required", label)
	}
	if strings.ContainsAny(value, "\x00\r\n") {
		return "", "", configError("%s path contains control characters", label)
	}
	absolute, err := filepath.Abs(value)
	if err != nil {
		return "", "", configError("resolve %s: %v", label, err)
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return "", "", configError("%s %s is not readable: %v", label, absolute, err)
	}
	if info.IsDir() {
		return "", "", configError("%s %s is a directory", label, absolute)
	}
	if info.Size() == 0 {
		return "", "", configError("%s %s is empty", label, absolute)
	}
	if info.Size() > maxBytes {
		return "", "", configError("%s %s is larger than %d bytes", label, absolute, maxBytes)
	}
	data, err := os.ReadFile(absolute)
	if err != nil {
		return "", "", configError("read %s: %v", label, err)
	}
	text := string(data)
	if trimNewlines {
		text = strings.TrimRight(text, "\r\n")
	}
	if strings.TrimSpace(text) == "" {
		return "", "", configError("%s %s is empty", label, absolute)
	}
	if strings.ContainsRune(text, '\x00') {
		return "", "", configError("%s contains a NUL byte", label)
	}
	return absolute, text, nil
}

func parseCredentials(data []byte) ([]string, error) {
	scanner := bufio.NewScanner(bytes.NewReader([]byte(data)))
	scanner.Buffer(make([]byte, 64*1024), maxCredentialsFileBytes)
	secrets := make([]string, 0, 3)
	haveAccessKey := false
	haveSecretKey := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if value == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "aws_access_key_id":
			haveAccessKey = true
			secrets = append(secrets, value)
		case "aws_secret_access_key":
			haveSecretKey = true
			secrets = append(secrets, value)
		case "aws_session_token":
			secrets = append(secrets, value)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if !haveAccessKey || !haveSecretKey {
		return nil, errors.New("shared credentials file needs aws_access_key_id and aws_secret_access_key")
	}
	return secrets, nil
}

func optionalDirectory(raw, label string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", nil
	}
	return requiredDirectory(value, label)
}

func requiredDirectory(raw, label string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", configError("%s is required", label)
	}
	if strings.ContainsAny(value, "\x00\r\n") {
		return "", configError("%s path contains control characters", label)
	}
	absolute, err := filepath.Abs(value)
	if err != nil {
		return "", configError("resolve %s: %v", label, err)
	}
	absolute = filepath.Clean(absolute)
	if absolute == string(filepath.Separator) {
		return "", configError("%s must not be a filesystem root", label)
	}
	info, err := os.Lstat(absolute)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 {
			return "", configError("%s must not be a symlink", label)
		}
		if !info.IsDir() {
			return "", configError("%s is not a directory", label)
		}
	case errors.Is(err, os.ErrNotExist):
		// Created below.
	default:
		return "", configError("stat %s: %v", label, err)
	}
	if err := os.MkdirAll(absolute, 0o700); err != nil {
		return "", configError("create %s: %v", label, err)
	}
	return absolute, nil
}

func boundDetail(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	if len(text) <= maxDetailBytes {
		return text
	}
	runes := []rune(text)
	if len(runes) <= maxDetailBytes {
		return text
	}
	return string(runes[:maxDetailBytes]) + "…"
}

func uniqueNonEmpty(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}
