package maintenance

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/backup/restic"
	"github.com/sagehou/FleetOps/internal/persistence"
)

const (
	// backupPrefix marks the snapshots this scheduler owns. Removing a backup this process did
	// not create is never allowed, so a migration snapshot or an operator's copy survives pruning.
	backupPrefix = "fleetops-backup-"
	// backupSuffix is the single-file snapshot extension produced by VACUUM INTO.
	backupSuffix = ".sqlite"
	// manifestSuffix is the sidecar written by internal/storage/sqlitebackup.
	manifestSuffix = ".manifest.json"
)

// RunBackup produces one verified snapshot and, unless disabled, restores it into the isolated
// workspace to prove the migration ledger and key tables survived.
func (s *Service) RunBackup(ctx context.Context) (BackupRun, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(s.backupDir) == "" {
		return BackupRun{}, errors.New("maintenance: backup directory is not configured")
	}
	if !s.skipRestore && strings.TrimSpace(s.restoreDir) == "" {
		return BackupRun{}, errors.New("maintenance: restore workspace is not configured")
	}

	s.bakMu.Lock()
	defer s.bakMu.Unlock()

	runID, err := s.newID()
	if err != nil {
		return BackupRun{}, fmt.Errorf("maintenance: generate backup id: %w", err)
	}
	started := s.now().UTC()
	if started.IsZero() {
		return BackupRun{}, errors.New("maintenance: backup instant is required")
	}
	run := BackupRun{
		ID:        runID,
		Status:    RunRunning,
		CreatedAt: formatInstant(started),
	}
	if err := s.mutateState(func(state *State) {
		if state.Backup.LastRun.Status == RunRunning {
			interrupted := state.Backup.LastRun
			interrupted.Status = RunInterrupted
			interrupted.FinishedAt = formatInstant(started)
			interrupted.ErrorCode = "interrupted"
			interrupted.Detail = "previous backup did not finish; no restore point was recorded"
			state.Backup.PreviousRun = &interrupted
		}
		state.Backup.LastRun = run
	}); err != nil {
		return run, err
	}

	destination := filepath.Join(s.backupDir,
		fmt.Sprintf("%s%s%s", backupPrefix, started.Format("20060102T150405.000000000Z"), backupSuffix))
	result, backupErr := s.store.Backup(ctx, persistence.BackupRequest{
		Destination: destination,
		Reason:      "scheduled Control Plane backup",
	})
	if backupErr != nil {
		return s.failBackup(run, "", started, backupErr)
	}
	run.Path = result.Path
	run.SHA256 = result.SHA256
	run.SizeBytes = result.SizeBytes
	run.SchemaVersion = result.SchemaVersion
	run.Verified = result.Verified

	if err := s.verifySnapshot(ctx, &run, result.SchemaVersion); err != nil {
		switch {
		case ctx.Err() != nil:
			// A cancelled verification is not a corrupt snapshot: keep the file for an operator
			// to verify later and record the attempt as interrupted.
		case errors.Is(err, persistence.ErrRestoreWorkspaceNotOwned):
			// The snapshot passed its own verification. The restore workspace held foreign
			// entries, so the check refused to clear it; keep the new snapshot for a later
			// verification instead of deleting a valid restore point.
		default:
			// A snapshot that cannot be restored must not sit in the backup directory looking
			// like a restore point. The previous good snapshots are untouched.
			removeSnapshot(result.Path)
		}
		return s.failBackup(run, result.Path, started, err)
	}

	if s.restic != nil {
		resticStarted := s.now()
		resticResult, resticErr := s.restic.BackupAndVerify(ctx, result.Path)
		resticRun := resticRunFrom(resticResult)
		resticRun.DurationMS = s.now().Sub(resticStarted).Milliseconds()
		if resticErr == nil && (!resticResult.Verified || !resticResult.RestoreVerified) {
			resticErr = &restic.Error{
				Op:     "verify",
				Code:   restic.CodeVerificationFailed,
				Detail: "off-host copy was not uploaded and restored with verification",
			}
		}
		if resticErr != nil {
			resticRun.Status = RunFailed
			if errors.Is(ctx.Err(), context.Canceled) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				resticRun.Status = RunInterrupted
			}
			resticRun.ErrorCode = string(restic.CodeOf(resticErr))
			if resticRun.ErrorCode == "" {
				resticRun.ErrorCode = string(restic.CodeCommandFailed)
			}
			resticRun.Detail = restic.DetailOf(resticErr)
			run.Restic = &resticRun
			return s.failResticBackup(run, result.Path, started, resticErr)
		}
		if resticResult.Reused {
			resticRun.Detail = "reused the existing snapshot with the same content digest"
		}
		run.Restic = &resticRun
	}

	run.Status = RunSucceeded
	run.FinishedAt = formatInstant(s.now())
	run.DurationMS = s.now().Sub(started).Milliseconds()
	pruned, pruneErr := pruneBackups(s.backupDir, s.backupKeep, result.Path)
	run.Pruned = pruned
	if pruneErr != nil {
		// Pruning is housekeeping; the backup itself is valid. The failure is visible in the
		// status document and does not roll back a restore point.
		run.Detail = "prune: " + pruneErr.Error()
	}

	stateErr := s.mutateState(func(state *State) {
		state.Backup.LastRun = run
		state.Backup.BackupDirectory = s.backupDir
		state.Backup.Retain = s.backupKeep
		success := run
		state.Backup.LastSuccessful = &success
		retained := make([]BackupRun, 0, len(state.Backup.Retained)+1)
		retained = append(retained, run)
		retained = append(retained, state.Backup.Retained...)
		if limit := maxRetainedRuns(s.backupKeep); len(retained) > limit {
			retained = retained[:limit]
		}
		state.Backup.Retained = retained
	})
	if stateErr != nil {
		return run, fmt.Errorf("maintenance: record backup result: %w", stateErr)
	}
	return run, nil
}

// verifySnapshot proves the snapshot is current and restorable.
func (s *Service) verifySnapshot(ctx context.Context, run *BackupRun, snapshotVersion int64) error {
	applied, latest, err := s.store.SchemaVersion(ctx)
	if err != nil {
		return fmt.Errorf("read live schema version: %w", err)
	}
	if snapshotVersion != applied {
		return fmt.Errorf("%w: backup schema version %d does not match the live ledger %d",
			persistence.ErrBackupFailed, snapshotVersion, applied)
	}
	if snapshotVersion > latest {
		return fmt.Errorf("%w: backup schema version %d is newer than this build's %d",
			persistence.ErrBackupFailed, snapshotVersion, latest)
	}
	run.RestoreVerified = false
	if s.skipRestore {
		return nil
	}
	restore, restoreErr := s.store.VerifyRestore(ctx, persistence.RestoreRequest{
		BackupPath:      run.Path,
		Workspace:       s.restoreDir,
		ApplyMigrations: true,
	})
	if restoreErr != nil {
		return fmt.Errorf("%w: %w", persistence.ErrRestoreVerificationFailed, restoreErr)
	}
	if restore.SchemaVersion < applied || restore.SchemaVersion > latest {
		return fmt.Errorf("%w: restored ledger is %d, live ledger is %d",
			persistence.ErrRestoreVerificationFailed, restore.SchemaVersion, applied)
	}
	if restore.SchemaVersion != applied && !restore.Migrated {
		return fmt.Errorf("%w: restored ledger %d differs from the snapshot ledger %d without a migration",
			persistence.ErrRestoreVerificationFailed, restore.SchemaVersion, applied)
	}
	if restore.Tables < 1 || restore.Indexes < 1 || restore.ForeignKeys < 1 {
		return fmt.Errorf("%w: restored schema is incomplete: tables=%d indexes=%d foreign_keys=%d",
			persistence.ErrRestoreVerificationFailed, restore.Tables, restore.Indexes, restore.ForeignKeys)
	}
	if restore.Rows == nil {
		return fmt.Errorf("%w: restored database reported no row counts", persistence.ErrRestoreVerificationFailed)
	}
	for _, table := range []string{"users", "nodes", "audit_events", "audit_chain_state"} {
		if _, ok := restore.Rows[table]; !ok {
			return fmt.Errorf("%w: restored database is missing table %s", persistence.ErrRestoreVerificationFailed, table)
		}
	}
	if restore.Rows["audit_chain_state"] != 1 {
		return fmt.Errorf("%w: restored audit chain state has %d rows, want 1",
			persistence.ErrRestoreVerificationFailed, restore.Rows["audit_chain_state"])
	}
	run.RestoreVerified = true
	run.RestoreSchemaVersion = restore.SchemaVersion
	run.RestoreTables = restore.Tables
	run.RestoreDurationMS = restore.DurationMS
	if restore.Migrated {
		run.Detail = "restored copy was migrated forward to the live ledger"
	}
	return nil
}

// failBackup records a failed attempt without deleting any older snapshot.
func (s *Service) failBackup(run BackupRun, path string, started time.Time, cause error) (BackupRun, error) {
	run.FinishedAt = formatInstant(s.now())
	run.DurationMS = s.now().Sub(started).Milliseconds()
	run.ErrorCode = errorCode(cause)
	run.Detail = cause.Error()
	switch {
	case errors.Is(cause, context.Canceled), errors.Is(cause, context.DeadlineExceeded):
		run.Status = RunInterrupted
	default:
		run.Status = RunFailed
	}
	if path != "" {
		run.Path = path
	}
	stateErr := s.mutateState(func(state *State) {
		// A failed attempt must not replace the directory and retain count of the last good
		// restore point: the status reader still needs to find those files.
		state.Backup.LastRun = run
	})
	if stateErr != nil {
		return run, errors.Join(cause, fmt.Errorf("record failed backup: %w", stateErr))
	}
	return run, cause
}

// failResticBackup records a failed off-host copy without discarding the local restore point.
//
// The local snapshot passed its own verification and is kept for diagnosis and for a later retry;
// only the run status and the nested restic report are failed. Older restore points and the last
// successful record are untouched.
func (s *Service) failResticBackup(run BackupRun, path string, started time.Time, cause error) (BackupRun, error) {
	run.FinishedAt = formatInstant(s.now())
	run.DurationMS = s.now().Sub(started).Milliseconds()
	if path != "" {
		run.Path = path
	}
	run.ErrorCode = string(restic.CodeOf(cause))
	if run.ErrorCode == "" {
		run.ErrorCode = string(restic.CodeCommandFailed)
	}
	run.Detail = "restic: " + restic.DetailOf(cause)
	switch {
	case errors.Is(cause, context.Canceled), errors.Is(cause, context.DeadlineExceeded):
		run.Status = RunInterrupted
	default:
		run.Status = RunFailed
	}
	if run.Restic != nil {
		run.Restic.Status = run.Status
		run.Restic.ErrorCode = run.ErrorCode
		run.Restic.Detail = restic.DetailOf(cause)
	}
	stateErr := s.mutateState(func(state *State) {
		// The failed attempt must not replace the directory and retain count of the last good
		// restore point: the status reader still needs to find those files.
		state.Backup.LastRun = run
	})
	if stateErr != nil {
		return run, errors.Join(cause, fmt.Errorf("record failed restic backup: %w", stateErr))
	}
	return run, cause
}

// removeSnapshot removes a snapshot and its manifest after a failed verification.
func removeSnapshot(path string) {
	if path == "" {
		return
	}
	_ = os.Remove(path)
	_ = os.Remove(path + manifestSuffix)
}

// pruneBackups keeps the newest retain snapshots this scheduler created.
//
// It never touches pre-migration snapshots or a file an operator copied in: only names matching
// fleetops-backup-*.sqlite are candidates. The snapshot just created is protected even if the
// directory contains a future-dated file from a clock skew.
func pruneBackups(directory string, retain int, keep string) (int, error) {
	if retain < 1 {
		return 0, nil
	}
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read backup directory: %w", err)
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, backupPrefix) || !strings.HasSuffix(name, backupSuffix) {
			continue
		}
		names = append(names, name)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))

	survivors := make(map[string]bool, retain+1)
	for index := 0; index < len(names) && index < retain; index++ {
		survivors[names[index]] = true
	}
	if keep != "" {
		survivors[filepath.Base(keep)] = true
	}
	// A future-dated stale file could push the new snapshot out of the first retain slots. Drop
	// the oldest survivor instead, so the set stays bounded and the fresh restore point stays.
	for len(survivors) > retain {
		oldest := ""
		for index := len(names) - 1; index >= 0; index-- {
			name := names[index]
			if survivors[name] && name != filepath.Base(keep) {
				oldest = name
				break
			}
		}
		if oldest == "" {
			break
		}
		delete(survivors, oldest)
	}

	removed := 0
	for _, name := range names {
		if survivors[name] {
			continue
		}
		path := filepath.Join(directory, name)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, fmt.Errorf("remove old backup %s: %w", name, err)
		}
		_ = os.Remove(path + manifestSuffix)
		removed++
	}
	return removed, nil
}

// maxRetainedRuns bounds the status history so the JSON document cannot grow forever.
func maxRetainedRuns(retain int) int {
	limit := retain * 2
	if limit < 20 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	return limit
}
