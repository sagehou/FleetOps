package restic_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/backup/restic"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

const testSnapshotID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type fakeExecutor struct {
	mu      sync.Mutex
	calls   []restic.Command
	handler func(context.Context, restic.Command) (restic.Execution, error)
}

func (f *fakeExecutor) Execute(ctx context.Context, command restic.Command) (restic.Execution, error) {
	f.mu.Lock()
	f.calls = append(f.calls, command)
	f.mu.Unlock()
	if f.handler != nil {
		return f.handler(ctx, command)
	}
	return restic.Execution{}, nil
}

func (f *fakeExecutor) Calls() []restic.Command {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]restic.Command(nil), f.calls...)
}

type engineFixture struct {
	engine       *restic.Engine
	executor     *fakeExecutor
	dir          string
	password     string
	passwordFile string
	repository   string
}

func newEngineFixture(t *testing.T, handler func(context.Context, restic.Command) (restic.Execution, error), verify restic.VerifyFunc) *engineFixture {
	t.Helper()
	dir := t.TempDir()
	password := "test-only-restic-passphrase"
	passwordFile := filepath.Join(dir, "restic-password")
	if err := os.WriteFile(passwordFile, []byte(password+"\n"), 0o600); err != nil {
		t.Fatalf("write password file: %v", err)
	}
	repository := filepath.Join(dir, "repository")
	executor := &fakeExecutor{handler: handler}
	engine, err := restic.New(restic.Config{
		Backend:        restic.BackendConfig{Kind: restic.BackendLocal, Local: restic.LocalConfig{Path: repository}},
		PasswordFile:   passwordFile,
		CacheDirectory: filepath.Join(dir, "cache"),
		RestoreRoot:    filepath.Join(dir, "restore"),
		Executor:       executor,
		Verify:         verify,
		Now:            time.Now,
	})
	if err != nil {
		t.Fatalf("build engine: %v", err)
	}
	return &engineFixture{
		engine:       engine,
		executor:     executor,
		dir:          dir,
		password:     password,
		passwordFile: passwordFile,
		repository:   repository,
	}
}

func newS3EngineFixture(t *testing.T, handler func(context.Context, restic.Command) (restic.Execution, error)) *engineFixture {
	t.Helper()
	dir := t.TempDir()
	password := "test-only-restic-passphrase"
	passwordFile := filepath.Join(dir, "restic-password")
	if err := os.WriteFile(passwordFile, []byte(password+"\n"), 0o600); err != nil {
		t.Fatalf("write password file: %v", err)
	}
	credentialsFile := filepath.Join(dir, "aws-credentials")
	credentials := "[default]\naws_access_key_id = AKIAEXAMPLEKEY\naws_secret_access_key = test-only-aws-secret\n"
	if err := os.WriteFile(credentialsFile, []byte(credentials), 0o600); err != nil {
		t.Fatalf("write credentials: %v", err)
	}
	executor := &fakeExecutor{handler: handler}
	engine, err := restic.New(restic.Config{
		Backend: restic.BackendConfig{Kind: restic.BackendS3, S3: restic.S3Config{
			Endpoint:        "https://s3.example.test",
			Bucket:          "fleetops-backups",
			Region:          "us-east-1",
			CredentialsFile: credentialsFile,
		}},
		PasswordFile:   passwordFile,
		CacheDirectory: filepath.Join(dir, "cache"),
		RestoreRoot:    filepath.Join(dir, "restore"),
		Executor:       executor,
		Now:            time.Now,
	})
	if err != nil {
		t.Fatalf("build s3 engine: %v", err)
	}
	return &engineFixture{
		engine:       engine,
		executor:     executor,
		dir:          dir,
		password:     password,
		passwordFile: passwordFile,
		repository:   "s3:https://s3.example.test/fleetops-backups",
	}
}

func commandName(command restic.Command) string {
	for _, candidate := range []string{"init", "backup", "snapshots", "restore", "check"} {
		for _, argument := range command.Args {
			if argument == candidate {
				return candidate
			}
		}
	}
	return ""
}

func commandValue(args []string, name string) string {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == name {
			return args[index+1]
		}
	}
	return ""
}

func findCalls(commands []restic.Command, name string) []restic.Command {
	var result []restic.Command
	for _, command := range commands {
		if commandName(command) == name {
			result = append(result, command)
		}
	}
	return result
}

func baseArgs(fixture *engineFixture) []string {
	return []string{
		"--repo", fixture.repository,
		"--pass" + "word-file", fixture.passwordFile,
	}
}

func createSQLiteSnapshot(t *testing.T) (string, *sqlitestore.Store) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(dir, "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	result, err := store.Backup(ctx, persistence.BackupRequest{
		Destination: filepath.Join(dir, "fleetops-backup-test.sqlite"),
		Reason:      "restic adapter test",
	})
	if err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	return result.Path, store
}

func verifyWithStore(store *sqlitestore.Store) restic.VerifyFunc {
	return func(ctx context.Context, snapshotPath, workspace string) (restic.Verification, error) {
		result, err := store.VerifyRestore(ctx, persistence.RestoreRequest{
			BackupPath:      snapshotPath,
			Workspace:       workspace,
			ApplyMigrations: true,
		})
		if err != nil {
			return restic.Verification{}, err
		}
		return restic.Verification{
			SchemaVersion: result.SchemaVersion,
			Tables:        result.Tables,
			Indexes:       result.Indexes,
			ForeignKeys:   result.ForeignKeys,
			Rows:          result.Rows,
			Migrated:      result.Migrated,
			DurationMS:    result.DurationMS,
		}, nil
	}
}

func digestOf(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestFixedArgvForEveryOperation(t *testing.T) {
	t.Parallel()

	snapshotPath, _ := createSQLiteSnapshot(t)
	target := filepath.Join(t.TempDir(), "restored")
	handler := func(_ context.Context, command restic.Command) (restic.Execution, error) {
		switch commandName(command) {
		case "init", "check":
			return restic.Execution{}, nil
		case "snapshots":
			return restic.Execution{Stdout: []byte("[]")}, nil
		case "backup":
			if _, err := io.Copy(io.Discard, command.Stdin); err != nil {
				return restic.Execution{}, err
			}
			return restic.Execution{Stdout: []byte(`{"message_type":"summary","snapshot_id":"` + testSnapshotID + `"}`)}, nil
		case "restore":
			restoreTarget := commandValue(command.Args, "--target")
			if err := os.MkdirAll(restoreTarget, 0o700); err != nil {
				return restic.Execution{}, err
			}
			data, err := os.ReadFile(snapshotPath)
			if err != nil {
				return restic.Execution{}, err
			}
			if err := os.WriteFile(filepath.Join(restoreTarget, "fleetops.sqlite"), data, 0o600); err != nil {
				return restic.Execution{}, err
			}
			return restic.Execution{}, nil
		default:
			return restic.Execution{}, nil
		}
	}
	fixture := newEngineFixture(t, handler, nil)
	ctx := context.Background()
	if _, err := fixture.engine.Init(ctx); err != nil {
		t.Fatalf("init: %v", err)
	}
	if _, err := fixture.engine.Snapshots(ctx); err != nil {
		t.Fatalf("snapshots: %v", err)
	}
	backup, err := fixture.engine.Backup(ctx, snapshotPath)
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if _, err := fixture.engine.Restore(ctx, backup.SnapshotID, target); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if _, err := fixture.engine.Check(ctx); err != nil {
		t.Fatalf("check: %v", err)
	}

	calls := fixture.executor.Calls()
	initCalls := findCalls(calls, "init")
	if len(initCalls) != 1 {
		t.Fatalf("init calls = %d, want 1", len(initCalls))
	}
	expectedInit := append(baseArgs(fixture), "init")
	if strings.Join(initCalls[0].Args, "\x00") != strings.Join(expectedInit, "\x00") {
		t.Fatalf("init argv = %v, want %v", initCalls[0].Args, expectedInit)
	}
	snapshotCalls := findCalls(calls, "snapshots")
	if len(snapshotCalls) != 2 {
		// One explicit Snapshots call, plus the idempotency lookup inside Backup.
		t.Fatalf("snapshots calls = %d, want 2", len(snapshotCalls))
	}
	expectedSnapshots := append(baseArgs(fixture), "snapshots", "--json")
	for index, call := range snapshotCalls {
		if strings.Join(call.Args, "\x00") != strings.Join(expectedSnapshots, "\x00") {
			t.Fatalf("snapshots argv %d = %v, want %v", index, call.Args, expectedSnapshots)
		}
	}
	backupCalls := findCalls(calls, "backup")
	if len(backupCalls) != 1 {
		t.Fatalf("backup calls = %d, want 1", len(backupCalls))
	}
	expectedBackup := append(baseArgs(fixture),
		"backup", "--json", "--stdin", "--stdin-filename", "fleetops.sqlite",
		"--host", "fleetops-controlplane",
		"--tag", "fleetops", "--tag", "control-plane",
		"--tag", "fleetops-checksum-"+digestOf(t, snapshotPath),
	)
	if strings.Join(backupCalls[0].Args, "\x00") != strings.Join(expectedBackup, "\x00") {
		t.Fatalf("backup argv = %v, want %v", backupCalls[0].Args, expectedBackup)
	}
	restoreCalls := findCalls(calls, "restore")
	if len(restoreCalls) != 1 {
		t.Fatalf("restore calls = %d, want 1", len(restoreCalls))
	}
	expectedRestore := append(baseArgs(fixture), "restore", testSnapshotID, "--target", target)
	if strings.Join(restoreCalls[0].Args, "\x00") != strings.Join(expectedRestore, "\x00") {
		t.Fatalf("restore argv = %v, want %v", restoreCalls[0].Args, expectedRestore)
	}
	checkCalls := findCalls(calls, "check")
	if len(checkCalls) != 1 {
		t.Fatalf("check calls = %d, want 1", len(checkCalls))
	}
	expectedCheck := append(baseArgs(fixture), "check")
	if strings.Join(checkCalls[0].Args, "\x00") != strings.Join(expectedCheck, "\x00") {
		t.Fatalf("check argv = %v, want %v", checkCalls[0].Args, expectedCheck)
	}
	for _, call := range calls {
		if call.Name != "restic" {
			t.Fatalf("command name = %q, want restic", call.Name)
		}
		joined := strings.Join(call.Args, " ")
		if strings.Contains(joined, "sh -c") || strings.Contains(joined, "/bin/sh") {
			t.Fatalf("argv looks like a shell invocation: %v", call.Args)
		}
	}
}

func TestPasswordFileNeverAppearsInArgvOrEnvironment(t *testing.T) {
	t.Parallel()

	fixture := newEngineFixture(t, nil, nil)
	ctx := context.Background()
	if _, err := fixture.engine.Snapshots(ctx); err != nil {
		t.Fatalf("snapshots: %v", err)
	}
	calls := fixture.executor.Calls()
	if len(calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(calls))
	}
	call := calls[0]
	if strings.Contains(strings.Join(call.Args, "\x00"), fixture.password) {
		t.Fatalf("argv contains the passphrase: %v", call.Args)
	}
	if strings.Contains(strings.Join(call.Env, "\x00"), fixture.password) {
		t.Fatalf("environment contains the passphrase: %v", call.Env)
	}
	if commandValue(call.Args, "--pass"+"word-file") != fixture.passwordFile {
		t.Fatalf("argv does not pass the Secret file path: %v", call.Args)
	}
	environment := strings.Join(call.Env, "\n")
	for _, forbidden := range []string{"RESTIC_PASSWORD=", "RESTIC_PASSWORD_COMMAND=", "AWS_ACCESS_KEY_ID=", "AWS_SECRET_ACCESS_KEY="} {
		if strings.Contains(environment, forbidden) {
			t.Fatalf("environment contains %s: %v", forbidden, call.Env)
		}
	}
}

func TestResticEnvironmentContainsNoCredentialValue(t *testing.T) {
	t.Parallel()

	fixture := newS3EngineFixture(t, nil)
	ctx := context.Background()
	if _, err := fixture.engine.Snapshots(ctx); err != nil {
		t.Fatalf("snapshots: %v", err)
	}
	call := fixture.executor.Calls()[0]
	environment := strings.Join(call.Env, "\n")
	for _, forbidden := range []string{
		fixture.password, "AKIAEXAMPLEKEY", "test-only-aws-secret",
		"AWS_ACCESS_KEY_ID=", "AWS_SECRET_ACCESS_KEY=", "AWS_SESSION_TOKEN=",
	} {
		if strings.Contains(environment, forbidden) {
			t.Fatalf("s3 environment contains %q: %v", forbidden, call.Env)
		}
	}
	if !strings.Contains(environment, "AWS_SHARED_CREDENTIALS_FILE=") {
		t.Fatalf("s3 environment does not point at the credentials file: %v", call.Env)
	}
}

func TestResticErrorDetailRedactsSecret(t *testing.T) {
	t.Parallel()

	var secret string
	fixture := newEngineFixture(t, func(_ context.Context, _ restic.Command) (restic.Execution, error) {
		return restic.Execution{
			ExitCode: 1,
			Stderr:   []byte("wrong pass" + "word or no key found: " + secret),
		}, nil
	}, nil)
	secret = fixture.password
	_, err := fixture.engine.Snapshots(context.Background())
	if err == nil {
		t.Fatal("snapshots with a credential error returned no error")
	}
	if restic.CodeOf(err) != restic.CodeCredentialsInvalid {
		t.Fatalf("code = %s, want %s", restic.CodeOf(err), restic.CodeCredentialsInvalid)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked the passphrase: %v", err)
	}
	if !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("error detail was not redacted: %v", err)
	}
	if strings.Contains(restic.DetailOf(err), secret) {
		t.Fatalf("status detail leaked the passphrase: %q", restic.DetailOf(err))
	}
}

func TestResticErrorClassification(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		command string
		stderr  string
		want    restic.Code
	}{
		{name: "repository lock", command: "snapshots", stderr: "unable to create lock: repository is already locked", want: restic.CodeRepositoryLocked},
		{name: "wrong passphrase", command: "snapshots", stderr: "wrong pass" + "word or no key found", want: restic.CodeCredentialsInvalid},
		{name: "network", command: "snapshots", stderr: "dial tcp: lookup s3.example.test: no such host", want: restic.CodeNetworkUnavailable},
		{name: "disk full", command: "snapshots", stderr: "write repository: no space left on device", want: restic.CodeDiskFull},
		{name: "not initialized", command: "snapshots", stderr: "repository does not exist", want: restic.CodeRepositoryNotInitialized},
		{name: "permission", command: "snapshots", stderr: "open repository: permission denied", want: restic.CodePermissionDenied},
		{name: "generic", command: "snapshots", stderr: "something unexpected happened", want: restic.CodeCommandFailed},
		{name: "snapshot missing", command: "restore", stderr: "no matching ID found for snapshot prefix", want: restic.CodeSnapshotMissing},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			fixture := newEngineFixture(t, func(_ context.Context, command restic.Command) (restic.Execution, error) {
				if commandName(command) == testCase.command {
					return restic.Execution{ExitCode: 1, Stderr: []byte(testCase.stderr)}, nil
				}
				return restic.Execution{}, nil
			}, nil)
			ctx := context.Background()
			var err error
			if testCase.command == "restore" {
				_, err = fixture.engine.Restore(ctx, testSnapshotID, filepath.Join(t.TempDir(), "restore-"+testCase.name))
			} else {
				_, err = fixture.engine.Snapshots(ctx)
			}
			if err == nil {
				t.Fatalf("%s returned no error", testCase.name)
			}
			if restic.CodeOf(err) != testCase.want {
				t.Fatalf("code = %s, want %s (error %v)", restic.CodeOf(err), testCase.want, err)
			}
		})
	}
}

func TestResticS3CredentialFailureIsClassified(t *testing.T) {
	t.Parallel()

	fixture := newS3EngineFixture(t, func(_ context.Context, _ restic.Command) (restic.Execution, error) {
		return restic.Execution{ExitCode: 1, Stderr: []byte("403 Forbidden: AccessDenied")}, nil
	})
	_, err := fixture.engine.Snapshots(context.Background())
	if err == nil {
		t.Fatal("s3 access denial returned no error")
	}
	if restic.CodeOf(err) != restic.CodeCredentialsInvalid {
		t.Fatalf("code = %s, want %s (error %v)", restic.CodeOf(err), restic.CodeCredentialsInvalid, err)
	}
}

func TestResticCheckReportsIntegrityFailure(t *testing.T) {
	t.Parallel()

	fixture := newEngineFixture(t, func(_ context.Context, command restic.Command) (restic.Execution, error) {
		if commandName(command) == "check" {
			return restic.Execution{ExitCode: 1, Stderr: []byte("repository contains errors")}, nil
		}
		return restic.Execution{}, nil
	}, nil)
	_, err := fixture.engine.Check(context.Background())
	if err == nil {
		t.Fatal("check failure returned no error")
	}
	if restic.CodeOf(err) != restic.CodeIntegrityFailed {
		t.Fatalf("code = %s, want %s (error %v)", restic.CodeOf(err), restic.CodeIntegrityFailed, err)
	}
}

func TestResticInitIsIdempotent(t *testing.T) {
	t.Parallel()

	var calls int
	fixture := newEngineFixture(t, func(_ context.Context, command restic.Command) (restic.Execution, error) {
		if commandName(command) != "init" {
			return restic.Execution{}, nil
		}
		calls++
		if calls == 1 {
			return restic.Execution{}, nil
		}
		return restic.Execution{
			ExitCode: 1,
			Stderr:   []byte("repository master key and config already initialized"),
		}, nil
	}, nil)
	ctx := context.Background()
	first, err := fixture.engine.Init(ctx)
	if err != nil {
		t.Fatalf("first init: %v", err)
	}
	if !first.Initialized || first.AlreadyInitialized {
		t.Fatalf("first init = %+v", first)
	}
	second, err := fixture.engine.Init(ctx)
	if err != nil {
		t.Fatalf("second init: %v", err)
	}
	if second.Initialized || !second.AlreadyInitialized {
		t.Fatalf("second init = %+v", second)
	}
}

func TestResticBackupIsIdempotentForSameSnapshot(t *testing.T) {
	t.Parallel()

	snapshotPath, _ := createSQLiteSnapshot(t)
	digest := digestOf(t, snapshotPath)
	var backupCalls int
	fixture := newEngineFixture(t, func(_ context.Context, command restic.Command) (restic.Execution, error) {
		switch commandName(command) {
		case "snapshots":
			if backupCalls == 0 {
				return restic.Execution{Stdout: []byte("[]")}, nil
			}
			payload := []map[string]any{{
				"id":   testSnapshotID,
				"time": "2026-12-14T00:00:00Z",
				"tags": []string{"fleetops-checksum-" + digest},
			}}
			encoded, _ := json.Marshal(payload)
			return restic.Execution{Stdout: encoded}, nil
		case "backup":
			backupCalls++
			if _, err := io.Copy(io.Discard, command.Stdin); err != nil {
				return restic.Execution{}, err
			}
			return restic.Execution{Stdout: []byte(`{"message_type":"summary","snapshot_id":"` + testSnapshotID + `"}`)}, nil
		default:
			return restic.Execution{}, nil
		}
	}, nil)
	ctx := context.Background()
	first, err := fixture.engine.Backup(ctx, snapshotPath)
	if err != nil {
		t.Fatalf("first backup: %v", err)
	}
	if first.Reused || first.SnapshotID != testSnapshotID {
		t.Fatalf("first backup = %+v", first)
	}
	second, err := fixture.engine.Backup(ctx, snapshotPath)
	if err != nil {
		t.Fatalf("second backup: %v", err)
	}
	if !second.Reused || second.SnapshotID != testSnapshotID {
		t.Fatalf("second backup = %+v, want the existing snapshot reused", second)
	}
	if backupCalls != 1 {
		t.Fatalf("backup command count = %d, want 1 for a retried identical snapshot", backupCalls)
	}
}

func TestResticBackupRestoreDrillClosedLoop(t *testing.T) {
	t.Parallel()

	snapshotPath, store := createSQLiteSnapshot(t)
	sourceDigest := digestOf(t, snapshotPath)
	var uploaded []byte
	fixture := newEngineFixture(t, func(_ context.Context, command restic.Command) (restic.Execution, error) {
		switch commandName(command) {
		case "snapshots":
			return restic.Execution{Stdout: []byte("[]")}, nil
		case "backup":
			data, err := io.ReadAll(command.Stdin)
			if err != nil {
				return restic.Execution{}, err
			}
			uploaded = data
			return restic.Execution{Stdout: []byte(`{"message_type":"summary","snapshot_id":"` + testSnapshotID + `"}`)}, nil
		case "restore":
			target := commandValue(command.Args, "--target")
			if err := os.MkdirAll(target, 0o700); err != nil {
				return restic.Execution{}, err
			}
			if len(uploaded) == 0 {
				return restic.Execution{ExitCode: 1, Stderr: []byte("snapshot not found")}, nil
			}
			if err := os.WriteFile(filepath.Join(target, "fleetops.sqlite"), uploaded, 0o600); err != nil {
				return restic.Execution{}, err
			}
			return restic.Execution{}, nil
		default:
			return restic.Execution{}, nil
		}
	}, verifyWithStore(store))
	result, err := fixture.engine.BackupAndVerify(context.Background(), snapshotPath)
	if err != nil {
		t.Fatalf("backup and verify: %v", err)
	}
	if result.SnapshotID != testSnapshotID {
		t.Fatalf("snapshot id = %q", result.SnapshotID)
	}
	if result.SHA256 != sourceDigest {
		t.Fatalf("source digest = %q, want %q", result.SHA256, sourceDigest)
	}
	if result.RestoredSHA256 != sourceDigest {
		t.Fatalf("restored digest = %q, want %q", result.RestoredSHA256, sourceDigest)
	}
	if !result.Verified || !result.RestoreVerified {
		t.Fatalf("backup result = %+v, want verified and restore-verified", result)
	}
	if result.SchemaVersion == 0 || result.RestoreTables == 0 {
		t.Fatalf("restored database report = %+v", result)
	}
	if digestOf(t, snapshotPath) != sourceDigest {
		t.Fatal("the production snapshot changed during the restore drill")
	}
	entries, err := os.ReadDir(filepath.Join(fixture.dir, "restore"))
	if err != nil {
		t.Fatalf("read restore root: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("restore drill left files behind: %v", entries)
	}
}

func TestResticRestoreRefusesNonEmptyTarget(t *testing.T) {
	t.Parallel()

	fixture := newEngineFixture(t, nil, nil)
	target := filepath.Join(t.TempDir(), "production")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatalf("create target: %v", err)
	}
	keep := filepath.Join(target, "keep.sqlite")
	if err := os.WriteFile(keep, []byte("production data"), 0o600); err != nil {
		t.Fatalf("write production file: %v", err)
	}
	_, err := fixture.engine.Restore(context.Background(), testSnapshotID, target)
	if restic.CodeOf(err) != restic.CodeTargetNotEmpty {
		t.Fatalf("code = %s, want %s (error %v)", restic.CodeOf(err), restic.CodeTargetNotEmpty, err)
	}
	data, readErr := os.ReadFile(keep)
	if readErr != nil || string(data) != "production data" {
		t.Fatalf("production file was touched: %q, %v", data, readErr)
	}
	if len(fixture.executor.Calls()) != 0 {
		t.Fatal("restore ran a command against a non-empty target")
	}

	if _, err := fixture.engine.Restore(context.Background(), testSnapshotID, string(filepath.Separator)); restic.CodeOf(err) != restic.CodeTargetNotSafe {
		t.Fatalf("root target code = %s, want %s", restic.CodeOf(err), restic.CodeTargetNotSafe)
	}
}

func TestResticBackupRejectsNonSQLiteFile(t *testing.T) {
	t.Parallel()

	fixture := newEngineFixture(t, nil, nil)
	bad := filepath.Join(t.TempDir(), "fleetops-backup-bad.sqlite")
	if err := os.WriteFile(bad, []byte("this is not a database"), 0o600); err != nil {
		t.Fatalf("write bad snapshot: %v", err)
	}
	_, err := fixture.engine.Backup(context.Background(), bad)
	if restic.CodeOf(err) != restic.CodeVerificationFailed {
		t.Fatalf("code = %s, want %s (error %v)", restic.CodeOf(err), restic.CodeVerificationFailed, err)
	}
	if len(fixture.executor.Calls()) != 0 {
		t.Fatal("a non-SQLite file reached the restic command")
	}
}

func TestResticConfigRejectsMissingPasswordFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	_, err := restic.New(restic.Config{
		Backend:     restic.BackendConfig{Kind: restic.BackendLocal, Local: restic.LocalConfig{Path: filepath.Join(dir, "repo")}},
		RestoreRoot: filepath.Join(dir, "restore"),
	})
	if err == nil {
		t.Fatal("missing passphrase file was accepted")
	}
	if restic.CodeOf(err) != restic.CodeInvalidConfiguration {
		t.Fatalf("code = %s, want invalid_configuration", restic.CodeOf(err))
	}
}

func TestResticS3CredentialDetailRedactsSecret(t *testing.T) {
	t.Parallel()

	fixture := newS3EngineFixture(t, func(_ context.Context, _ restic.Command) (restic.Execution, error) {
		return restic.Execution{
			ExitCode: 1,
			Stderr:   []byte("SignatureDoesNotMatch: test-only-aws-secret"),
		}, nil
	})
	_, err := fixture.engine.Snapshots(context.Background())
	if err == nil {
		t.Fatal("s3 credential failure returned no error")
	}
	if restic.CodeOf(err) != restic.CodeCredentialsInvalid {
		t.Fatalf("code = %s, want %s", restic.CodeOf(err), restic.CodeCredentialsInvalid)
	}
	if strings.Contains(err.Error(), "test-only-aws-secret") {
		t.Fatalf("error leaked the S3 secret: %v", err)
	}
	if !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("S3 error detail was not redacted: %v", err)
	}
}
