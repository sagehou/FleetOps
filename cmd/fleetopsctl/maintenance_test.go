package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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
