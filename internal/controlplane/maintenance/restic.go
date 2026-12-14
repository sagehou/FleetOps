package maintenance

import (
	"context"
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/backup/restic"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// ResticEngine is the narrow off-host copy surface the maintenance scheduler consumes. The real
// implementation is *restic.Engine; tests use a fake.
type ResticEngine interface {
	Init(ctx context.Context) (restic.InitResult, error)
	Backup(ctx context.Context, snapshotPath string) (restic.BackupResult, error)
	BackupAndVerify(ctx context.Context, snapshotPath string) (restic.BackupResult, error)
	Snapshots(ctx context.Context) ([]restic.Snapshot, error)
	Restore(ctx context.Context, snapshotID, target string) (restic.RestoreResult, error)
	Check(ctx context.Context) (restic.CheckResult, error)
}

// NewResticEngine builds the production adapter with a SQLite verifier backed by the same store
// that produced the snapshot. The verifier remains isolated: it restores into a fresh workspace
// and never opens or replaces the live database.
func NewResticEngine(store persistence.Store, config restic.Config) (*restic.Engine, error) {
	if store == nil {
		return nil, errors.New("maintenance: a store is required to verify restic snapshots")
	}
	config.Verify = func(ctx context.Context, snapshotPath, workspace string) (restic.Verification, error) {
		return verifyResticSnapshot(ctx, store, snapshotPath, workspace)
	}
	return restic.New(config)
}

// verifyResticSnapshot proves the restored copy is readable and its migration ledger is consistent
// with the live build. It intentionally reuses the #28 restore path rather than opening the
// restored file with a second ad-hoc SQLite policy.
func verifyResticSnapshot(ctx context.Context, store persistence.Store, snapshotPath, workspace string) (restic.Verification, error) {
	applied, latest, err := store.SchemaVersion(ctx)
	if err != nil {
		return restic.Verification{}, fmt.Errorf("read live schema version: %w", err)
	}
	restored, err := store.VerifyRestore(ctx, persistence.RestoreRequest{
		BackupPath:      snapshotPath,
		Workspace:       workspace,
		ApplyMigrations: true,
	})
	if err != nil {
		return restic.Verification{}, fmt.Errorf("verify restored restic snapshot: %w", err)
	}
	if restored.SchemaVersion < applied || restored.SchemaVersion > latest {
		return restic.Verification{}, fmt.Errorf(
			"restored migration ledger is %d, live ledger is %d and this build knows up to %d",
			restored.SchemaVersion, applied, latest)
	}
	if restored.SchemaVersion != applied && !restored.Migrated {
		return restic.Verification{}, fmt.Errorf(
			"restored ledger %d differs from snapshot ledger %d without a migration",
			restored.SchemaVersion, applied)
	}
	if restored.Tables < 1 || restored.Indexes < 1 || restored.ForeignKeys < 1 {
		return restic.Verification{}, fmt.Errorf(
			"restored schema is incomplete: tables=%d indexes=%d foreign_keys=%d",
			restored.Tables, restored.Indexes, restored.ForeignKeys)
	}
	if restored.Rows == nil {
		return restic.Verification{}, errors.New("restored database reported no row counts")
	}
	for _, table := range []string{"users", "nodes", "audit_events", "audit_chain_state"} {
		if _, ok := restored.Rows[table]; !ok {
			return restic.Verification{}, fmt.Errorf("restored database is missing table %s", table)
		}
	}
	if restored.Rows["audit_chain_state"] != 1 {
		return restic.Verification{}, fmt.Errorf(
			"restored audit chain state has %d rows, want 1", restored.Rows["audit_chain_state"])
	}
	return restic.Verification{
		SchemaVersion: restored.SchemaVersion,
		Tables:        restored.Tables,
		Indexes:       restored.Indexes,
		ForeignKeys:   restored.ForeignKeys,
		Rows:          restored.Rows,
		Migrated:      restored.Migrated,
		DurationMS:    restored.DurationMS,
	}, nil
}

// resticRunFrom converts an engine result into the JSON document the maintenance status stores.
// The mapping contains no Secret value: the engine returns only identifiers, digests and counts.
func resticRunFrom(result restic.BackupResult) ResticRun {
	return ResticRun{
		Status:          RunSucceeded,
		Backend:         result.Backend,
		Repository:      result.Repository,
		SnapshotID:      result.SnapshotID,
		SHA256:          result.SHA256,
		RestoredSHA256:  result.RestoredSHA256,
		SizeBytes:       result.SizeBytes,
		Reused:          result.Reused,
		Verified:        result.Verified,
		RestoreVerified: result.RestoreVerified,
		SchemaVersion:   result.SchemaVersion,
		RestoreTables:   result.RestoreTables,
		DurationMS:      result.Duration.Milliseconds(),
	}
}
