package maintenance_test

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/backup/restic"
	"github.com/sagehou/FleetOps/internal/controlplane/maintenance"
)

type fakeResticEngine struct {
	result       restic.BackupResult
	err          error
	called       bool
	snapshotPath string
}

func (f *fakeResticEngine) Init(context.Context) (restic.InitResult, error) {
	return restic.InitResult{}, nil
}

func (f *fakeResticEngine) Backup(context.Context, string) (restic.BackupResult, error) {
	return f.result, f.err
}

func (f *fakeResticEngine) BackupAndVerify(_ context.Context, snapshotPath string) (restic.BackupResult, error) {
	f.called = true
	f.snapshotPath = snapshotPath
	return f.result, f.err
}

func (f *fakeResticEngine) Snapshots(context.Context) ([]restic.Snapshot, error) {
	return nil, nil
}

func (f *fakeResticEngine) Restore(context.Context, string, string) (restic.RestoreResult, error) {
	return restic.RestoreResult{}, nil
}

func (f *fakeResticEngine) Check(context.Context) (restic.CheckResult, error) {
	return restic.CheckResult{}, nil
}

func newResticService(t *testing.T, fixture *fixture, engine maintenance.ResticEngine) *maintenance.Service {
	t.Helper()
	service, err := maintenance.New(maintenance.Config{
		Store:            fixture.store,
		Restic:           engine,
		BackupDirectory:  filepath.Join(fixture.dir, "backups"),
		RestoreWorkspace: filepath.Join(fixture.dir, "restore", "backup"),
		StatePath:        fixture.state,
		BackupRetain:     2,
		Clock:            fixture.clock,
		Logger:           testLogger(),
	})
	if err != nil {
		t.Fatalf("build restic maintenance service: %v", err)
	}
	return service
}

func TestMaintenanceResticBackupRecordsSnapshot(t *testing.T) {
	ctx := context.Background()
	fixture := newFixture(t, maintenance.RetentionPolicy{})
	snapshotID := strings.Repeat("b", 64)
	digest := strings.Repeat("c", 64)
	fake := &fakeResticEngine{result: restic.BackupResult{
		SnapshotID:      snapshotID,
		SHA256:          digest,
		RestoredSHA256:  digest,
		SizeBytes:       4096,
		Verified:        true,
		RestoreVerified: true,
		SchemaVersion:   28,
		RestoreTables:   20,
		Backend:         "s3",
		Repository:      "s3:https://s3.example.test/fleetops-backups",
	}}
	service := newResticService(t, fixture, fake)
	run, err := service.RunBackup(ctx)
	if err != nil {
		t.Fatalf("backup with restic: %v", err)
	}
	if !fake.called || fake.snapshotPath != run.Path {
		t.Fatalf("restic source = %q, want the local snapshot %q", fake.snapshotPath, run.Path)
	}
	if run.Status != maintenance.RunSucceeded || !run.RestoreVerified {
		t.Fatalf("run = %+v, want a successful restore-verified backup", run)
	}
	if run.Restic == nil {
		t.Fatal("run has no restic report")
	}
	if run.Restic.SnapshotID != snapshotID || run.Restic.SHA256 != digest {
		t.Fatalf("restic report = %+v", run.Restic)
	}
	if !run.Restic.Verified || !run.Restic.RestoreVerified {
		t.Fatalf("restic report is not verified: %+v", run.Restic)
	}
	if run.Restic.SchemaVersion != 28 || run.Restic.RestoreTables != 20 {
		t.Fatalf("restic restore report = %+v", run.Restic)
	}
	state, err := maintenance.LoadState(fixture.state)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if state.Backup.LastRun.Restic == nil || state.Backup.LastRun.Restic.SnapshotID != snapshotID {
		t.Fatalf("stored restic report = %+v", state.Backup.LastRun.Restic)
	}
	if state.Backup.LastSuccessful == nil || state.Backup.LastSuccessful.Restic == nil {
		t.Fatalf("last successful run lost the restic report: %+v", state.Backup.LastSuccessful)
	}
}

func TestMaintenanceResticFailureKeepsLocalRestorePoint(t *testing.T) {
	ctx := context.Background()
	fixture := newFixture(t, maintenance.RetentionPolicy{})
	first, err := fixture.service.RunBackup(ctx)
	if err != nil {
		t.Fatalf("first local backup: %v", err)
	}
	fake := &fakeResticEngine{err: &restic.Error{
		Op:     "backup",
		Code:   restic.CodeRepositoryLocked,
		Detail: "unable to create lock: repository is already locked",
	}}
	service := newResticService(t, fixture, fake)
	run, err := service.RunBackup(ctx)
	if err == nil {
		t.Fatal("a failed off-host copy returned no error")
	}
	if run.Status != maintenance.RunFailed {
		t.Fatalf("run status = %q, want failed", run.Status)
	}
	if run.ErrorCode != string(restic.CodeRepositoryLocked) {
		t.Fatalf("run error code = %q, want %s", run.ErrorCode, restic.CodeRepositoryLocked)
	}
	if run.Restic == nil || run.Restic.Status != maintenance.RunFailed || run.Restic.ErrorCode != string(restic.CodeRepositoryLocked) {
		t.Fatalf("restic report = %+v", run.Restic)
	}
	if !run.Verified || !run.RestoreVerified {
		t.Fatalf("the local snapshot lost its verification: %+v", run)
	}
	if _, statErr := os.Stat(first.Path); statErr != nil {
		t.Fatalf("previous local restore point disappeared: %v", statErr)
	}
	if _, statErr := os.Stat(run.Path); statErr != nil {
		t.Fatalf("the new local snapshot was not kept for diagnosis: %v", statErr)
	}
	state, err := maintenance.LoadState(fixture.state)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if state.Backup.LastRun.ErrorCode != string(restic.CodeRepositoryLocked) {
		t.Fatalf("stored last run = %+v", state.Backup.LastRun)
	}
	if state.Backup.LastSuccessful == nil || state.Backup.LastSuccessful.ID != first.ID {
		t.Fatalf("last successful restore point = %+v, want %s", state.Backup.LastSuccessful, first.ID)
	}
}

func TestMaintenanceResticFailureCodes(t *testing.T) {
	cases := []struct {
		name string
		code restic.Code
	}{
		{name: "repository lock", code: restic.CodeRepositoryLocked},
		{name: "credentials", code: restic.CodeCredentialsInvalid},
		{name: "network", code: restic.CodeNetworkUnavailable},
		{name: "disk full", code: restic.CodeDiskFull},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newFixture(t, maintenance.RetentionPolicy{})
			fake := &fakeResticEngine{err: &restic.Error{
				Op:     "backup",
				Code:   testCase.code,
				Detail: "classified failure",
			}}
			service := newResticService(t, fixture, fake)
			run, err := service.RunBackup(context.Background())
			if err == nil {
				t.Fatalf("%s: failed off-host copy returned no error", testCase.name)
			}
			if run.Status != maintenance.RunFailed {
				t.Fatalf("%s: status = %q, want failed", testCase.name, run.Status)
			}
			if run.ErrorCode != string(testCase.code) {
				t.Fatalf("%s: error code = %q, want %s", testCase.name, run.ErrorCode, testCase.code)
			}
			if run.Restic == nil || run.Restic.ErrorCode != string(testCase.code) {
				t.Fatalf("%s: restic report = %+v", testCase.name, run.Restic)
			}
			if run.Path == "" {
				t.Fatalf("%s: failed run did not record the local snapshot path", testCase.name)
			}
			if _, statErr := os.Stat(run.Path); statErr != nil {
				t.Fatalf("%s: local snapshot missing after off-host failure: %v", testCase.name, statErr)
			}
		})
	}
}

type fakeResticExecutor struct {
	handler func(context.Context, restic.Command) (restic.Execution, error)
}

func (f fakeResticExecutor) Execute(ctx context.Context, command restic.Command) (restic.Execution, error) {
	return f.handler(ctx, command)
}

func resticCommandName(command restic.Command) string {
	for _, candidate := range []string{"snapshots", "backup", "restore"} {
		for _, argument := range command.Args {
			if argument == candidate {
				return candidate
			}
		}
	}
	return ""
}

func resticArgument(args []string, name string) string {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == name {
			return args[index+1]
		}
	}
	return ""
}

func TestMaintenanceResticVerifierAcceptsRealSnapshot(t *testing.T) {
	ctx := context.Background()
	fixture := newFixture(t, maintenance.RetentionPolicy{})
	local, err := fixture.service.RunBackup(ctx)
	if err != nil {
		t.Fatalf("create local snapshot: %v", err)
	}
	passwordFile := filepath.Join(fixture.dir, "restic-passphrase")
	if err := os.WriteFile(passwordFile, []byte("test-only-restic-passphrase\n"), 0o600); err != nil {
		t.Fatalf("write passphrase file: %v", err)
	}
	var uploaded []byte
	executor := fakeResticExecutor{handler: func(_ context.Context, command restic.Command) (restic.Execution, error) {
		switch resticCommandName(command) {
		case "snapshots":
			return restic.Execution{Stdout: []byte("[]")}, nil
		case "backup":
			data, readErr := io.ReadAll(command.Stdin)
			if readErr != nil {
				return restic.Execution{}, readErr
			}
			uploaded = data
			return restic.Execution{Stdout: []byte(`{"message_type":"summary","snapshot_id":"` + strings.Repeat("d", 64) + `"}`)}, nil
		case "restore":
			target := resticArgument(command.Args, "--target")
			if err := os.MkdirAll(target, 0o700); err != nil {
				return restic.Execution{}, err
			}
			if err := os.WriteFile(filepath.Join(target, "fleetops.sqlite"), uploaded, 0o600); err != nil {
				return restic.Execution{}, err
			}
			return restic.Execution{}, nil
		default:
			return restic.Execution{}, nil
		}
	}}
	engine, err := maintenance.NewResticEngine(fixture.store, restic.Config{
		Backend:        restic.BackendConfig{Kind: restic.BackendLocal, Local: restic.LocalConfig{Path: filepath.Join(fixture.dir, "restic-repository")}},
		PasswordFile:   passwordFile,
		CacheDirectory: filepath.Join(fixture.dir, "restic-cache"),
		RestoreRoot:    filepath.Join(fixture.dir, "restic-restore"),
		Executor:       executor,
	})
	if err != nil {
		t.Fatalf("build restic engine with the production verifier: %v", err)
	}
	result, err := engine.BackupAndVerify(ctx, local.Path)
	if err != nil {
		t.Fatalf("backup with the production SQLite verifier: %v", err)
	}
	if !result.RestoreVerified || result.SchemaVersion == 0 || result.RestoreTables == 0 {
		t.Fatalf("production verifier result = %+v", result)
	}
}
