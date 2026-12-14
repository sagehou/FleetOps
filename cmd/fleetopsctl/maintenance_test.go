package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/controlplane/maintenance"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// prepareCLIDatabase creates a migrated database in the layout the local commands derive.
func prepareCLIDatabase(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(dir, "fleetops.db"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	return dir
}

func TestCLIMaintenanceStatus(t *testing.T) {
	dir := prepareCLIDatabase(t)
	var out, errOut bytes.Buffer
	if err := run([]string{"--data-dir", dir, "maintenance", "status"}, os.Stdin, &out, &errOut); err != nil {
		t.Fatalf("maintenance status: %v (%s)", err, errOut.String())
	}
	var status maintenance.Status
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &status); err != nil {
		t.Fatalf("status is not JSON: %v\n%s", err, out.String())
	}
	if status.Database.SchemaVersion == 0 || status.Database.SizeBytes == 0 {
		t.Fatalf("status has no database footprint: %+v", status.Database)
	}
	if status.Database.HealthState != "ok" {
		t.Fatalf("health state = %q", status.Database.HealthState)
	}
	if status.Backup.LastRun.Status != "" {
		t.Fatalf("fresh status fabricated a backup: %+v", status.Backup)
	}
}

func TestCLIMaintenanceCheckpoint(t *testing.T) {
	dir := prepareCLIDatabase(t)
	var out, errOut bytes.Buffer
	if err := run([]string{"--data-dir", dir, "maintenance", "checkpoint", "--mode", "truncate"}, os.Stdin, &out, &errOut); err != nil {
		t.Fatalf("maintenance checkpoint: %v (%s)", err, errOut.String())
	}
	var outcome maintenance.CheckpointOutcome
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &outcome); err != nil {
		t.Fatalf("checkpoint is not JSON: %v", err)
	}
	if outcome.Status != maintenance.RunSucceeded || outcome.Mode != "TRUNCATE" {
		t.Fatalf("checkpoint outcome = %+v", outcome)
	}
	if _, err := os.Stat(filepath.Join(dir, "fleetops.db-wal")); err == nil {
		t.Fatalf("TRUNCATE left a WAL sidecar")
	}
}

func TestCLIMaintenanceIntegrityCheck(t *testing.T) {
	dir := prepareCLIDatabase(t)
	var out, errOut bytes.Buffer
	if err := run([]string{"--data-dir", dir, "maintenance", "integrity-check"}, os.Stdin, &out, &errOut); err != nil {
		t.Fatalf("maintenance integrity-check: %v (%s)", err, errOut.String())
	}
	var outcome maintenance.IntegrityOutcome
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &outcome); err != nil {
		t.Fatalf("integrity output is not JSON: %v", err)
	}
	if !outcome.OK || outcome.Status != maintenance.RunSucceeded {
		t.Fatalf("integrity outcome = %+v", outcome)
	}
}

func TestCLIMaintenanceVacuum(t *testing.T) {
	dir := prepareCLIDatabase(t)
	var out, errOut bytes.Buffer
	if err := run([]string{"--data-dir", dir, "maintenance", "vacuum"}, os.Stdin, &out, &errOut); err != nil {
		t.Fatalf("maintenance vacuum: %v (%s)", err, errOut.String())
	}
	var outcome maintenance.VacuumOutcome
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &outcome); err != nil {
		t.Fatalf("vacuum output is not JSON: %v", err)
	}
	if outcome.Status != maintenance.RunSucceeded || outcome.AfterBytes == 0 {
		t.Fatalf("vacuum outcome = %+v", outcome)
	}
}

func TestCLIMaintenanceBackupAndVerifyRestore(t *testing.T) {
	dir := prepareCLIDatabase(t)
	var out, errOut bytes.Buffer
	if err := run([]string{"--data-dir", dir, "maintenance", "backup"}, os.Stdin, &out, &errOut); err != nil {
		t.Fatalf("maintenance backup: %v (%s)", err, errOut.String())
	}
	var backup maintenance.BackupRun
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &backup); err != nil {
		t.Fatalf("backup output is not JSON: %v", err)
	}
	if backup.Status != maintenance.RunSucceeded || !backup.Verified || !backup.RestoreVerified {
		t.Fatalf("backup = %+v", backup)
	}
	out.Reset()
	errOut.Reset()
	if err := run([]string{"--data-dir", dir, "maintenance", "verify-restore", "--backup", backup.Path}, os.Stdin, &out, &errOut); err != nil {
		t.Fatalf("maintenance verify-restore: %v (%s)", err, errOut.String())
	}
	var report restoreReport
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &report); err != nil {
		t.Fatalf("restore output is not JSON: %v", err)
	}
	if report.Status != "succeeded" || report.SchemaVersion != backup.SchemaVersion || report.Rows["audit_chain_state"] != 1 {
		t.Fatalf("restore report = %+v", report)
	}
}

// TestCLIMaintenanceVerifyRestoreDetectsCorruption injects a realistic mid-file corruption into a
// verified snapshot and proves the local restore check fails instead of reporting a restore point.
func TestCLIMaintenanceVerifyRestoreDetectsCorruption(t *testing.T) {
	dir := prepareCLIDatabase(t)
	var out, errOut bytes.Buffer
	if err := run([]string{"--data-dir", dir, "maintenance", "backup"}, os.Stdin, &out, &errOut); err != nil {
		t.Fatalf("maintenance backup: %v (%s)", err, errOut.String())
	}
	var backup maintenance.BackupRun
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &backup); err != nil {
		t.Fatalf("backup output is not JSON: %v", err)
	}
	info, err := os.Stat(backup.Path)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if info.Size() < 8192 {
		t.Skipf("backup is too small (%d bytes) to corrupt meaningfully", info.Size())
	}
	file, err := os.OpenFile(backup.Path, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open backup for corruption: %v", err)
	}
	garbage := []byte(strings.Repeat("\xde\xad\xbe\xef", 1024))
	if _, err := file.WriteAt(garbage, info.Size()/2); err != nil {
		_ = file.Close()
		t.Fatalf("corrupt backup: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close corrupted backup: %v", err)
	}

	out.Reset()
	errOut.Reset()
	if err := run([]string{"--data-dir", dir, "maintenance", "verify-restore", "--backup", backup.Path}, os.Stdin, &out, &errOut); err == nil {
		t.Fatal("verify-restore accepted a corrupted snapshot")
	}
	var report restoreReport
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &report); err != nil {
		t.Fatalf("restore report is not JSON: %v", err)
	}
	if report.Status != "failed" {
		t.Fatalf("corrupt restore report = %+v", report)
	}
}

// TestCLIMaintenanceRunsWithoutServerConfiguration proves the local command path does not depend on
// API configuration or a credential; its boundary is the data directory, as documented.
func TestCLIMaintenanceRunsWithoutServerConfiguration(t *testing.T) {
	dir := prepareCLIDatabase(t)
	t.Setenv("FLEETOPS_SERVER", "http://127.0.0.1:1")
	t.Setenv("HOME", t.TempDir())
	var out, errOut bytes.Buffer
	if err := run([]string{"--data-dir", dir, "maintenance", "status"}, os.Stdin, &out, &errOut); err != nil {
		t.Fatalf("local status depended on API configuration: %v (%s)", err, errOut.String())
	}
	var status maintenance.Status
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &status); err != nil {
		t.Fatalf("status is not JSON: %v", err)
	}
	if status.Database.SchemaVersion == 0 {
		t.Fatalf("status did not read the local database: %+v", status.Database)
	}
}

// TestCLIMaintenanceIntegrityCheckDetectsCorruption proves the operator check surfaces corruption
// as a failed command with the stable corrupt code instead of a green report.
func TestCLIMaintenanceIntegrityCheckDetectsCorruption(t *testing.T) {
	dir := prepareCLIDatabase(t)
	database := filepath.Join(dir, "fleetops.db")
	info, err := os.Stat(database)
	if err != nil {
		t.Fatalf("stat database: %v", err)
	}
	if info.Size() < 8192 {
		t.Skipf("database is too small (%d bytes) to corrupt meaningfully", info.Size())
	}
	file, err := os.OpenFile(database, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open database for corruption: %v", err)
	}
	garbage := []byte(strings.Repeat("\xde\xad\xbe\xef", 1024))
	if _, err := file.WriteAt(garbage, info.Size()/2); err != nil {
		_ = file.Close()
		t.Fatalf("corrupt database: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close corrupted database: %v", err)
	}
	var out, errOut bytes.Buffer
	if err := run([]string{"--data-dir", dir, "maintenance", "integrity-check"}, os.Stdin, &out, &errOut); err == nil {
		t.Fatal("integrity-check accepted a corrupted database")
	}
	var outcome maintenance.IntegrityOutcome
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &outcome); err != nil {
		t.Fatalf("integrity output is not JSON: %v", err)
	}
	if outcome.Status != maintenance.RunFailed || outcome.ErrorCode != "corrupt" {
		t.Fatalf("corrupt integrity outcome = %+v", outcome)
	}
}

// TestCLIMaintenanceDoesNotAppendAudit pins the documented local semantics: an offline command is
// authorized by the filesystem boundary and does not write into the hash-chained audit log, which
// requires the Control Plane signing path.
func TestCLIMaintenanceDoesNotAppendAudit(t *testing.T) {
	dir := prepareCLIDatabase(t)
	open := func() *sqlitestore.Store {
		t.Helper()
		store, err := sqlitestore.New(context.Background(), sqlitestore.Config{
			Path:             filepath.Join(dir, "fleetops.db"),
			BackupDirectory:  filepath.Join(dir, "backups"),
			RestoreWorkspace: filepath.Join(dir, "restore"),
		})
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		return store
	}
	before := open()
	var beforeCount int
	if err := before.Database().Reader().QueryRowContext(context.Background(), `SELECT count(*) FROM audit_events`).Scan(&beforeCount); err != nil {
		t.Fatalf("count audit before: %v", err)
	}
	if err := before.Close(); err != nil {
		t.Fatalf("close before: %v", err)
	}
	var out, errOut bytes.Buffer
	if err := run([]string{"--data-dir", dir, "maintenance", "status"}, os.Stdin, &out, &errOut); err != nil {
		t.Fatalf("maintenance status: %v (%s)", err, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if err := run([]string{"--data-dir", dir, "maintenance", "checkpoint", "--mode", "truncate"}, os.Stdin, &out, &errOut); err != nil {
		t.Fatalf("maintenance checkpoint: %v (%s)", err, errOut.String())
	}
	after := open()
	defer func() { _ = after.Close() }()
	var afterCount int
	if err := after.Database().Reader().QueryRowContext(context.Background(), `SELECT count(*) FROM audit_events`).Scan(&afterCount); err != nil {
		t.Fatalf("count audit after: %v", err)
	}
	if afterCount != beforeCount {
		t.Fatalf("local maintenance appended audit events: before=%d after=%d", beforeCount, afterCount)
	}
}

// TestCLIMaintenanceVerifyThenBackup is the path the workspace collision broke: verify a
// snapshot first, then produce the next backup. The two operations must use independent
// subdirectories so neither sees the other's restore as a foreign file.
func TestCLIMaintenanceVerifyThenBackup(t *testing.T) {
	dir := prepareCLIDatabase(t)
	var out, errOut bytes.Buffer
	if err := run([]string{"--data-dir", dir, "maintenance", "backup"}, os.Stdin, &out, &errOut); err != nil {
		t.Fatalf("first backup: %v (%s)", err, errOut.String())
	}
	var first maintenance.BackupRun
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &first); err != nil {
		t.Fatalf("first backup output is not JSON: %v", err)
	}
	out.Reset()
	errOut.Reset()
	if err := run([]string{"--data-dir", dir, "maintenance", "verify-restore", "--backup", first.Path}, os.Stdin, &out, &errOut); err != nil {
		t.Fatalf("verify-restore before backup: %v (%s)", err, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if err := run([]string{"--data-dir", dir, "maintenance", "backup"}, os.Stdin, &out, &errOut); err != nil {
		t.Fatalf("backup after verify-restore: %v (%s)", err, errOut.String())
	}
	var second maintenance.BackupRun
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &second); err != nil {
		t.Fatalf("second backup output is not JSON: %v", err)
	}
	if second.Status != maintenance.RunSucceeded || !second.RestoreVerified {
		t.Fatalf("second backup = %+v", second)
	}
}

func TestCLIMaintenanceStatusRejectsMissingDatabase(t *testing.T) {
	var out, errOut bytes.Buffer
	err := run([]string{"--data-dir", t.TempDir(), "maintenance", "status"}, os.Stdin, &out, &errOut)
	if err == nil {
		t.Fatal("status on a missing database must fail")
	}
}

func TestLocalCommandRecognisesMaintenance(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"maintenance", "status"}, true},
		{[]string{"--data-dir", "/var/lib/fleetops", "maintenance", "checkpoint", "--mode", "full"}, true},
		{[]string{"--server", "https://fleetops.example", "nodes", "list"}, false},
	}
	for _, testCase := range cases {
		if got := isLocalCommand(testCase.args); got != testCase.want {
			t.Errorf("isLocalCommand(%v) = %v, want %v", testCase.args, got, testCase.want)
		}
	}
}
