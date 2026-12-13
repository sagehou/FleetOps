package maintenance

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/sagehou/FleetOps/internal/persistence"
)

// DatabaseStatus is the read-only storage footprint and health in a status document.
type DatabaseStatus struct {
	SizeBytes     int64  `json:"size_bytes"`
	WALSizeBytes  int64  `json:"wal_size_bytes"`
	SHMSizeBytes  int64  `json:"shm_size_bytes"`
	PageCount     int64  `json:"page_count"`
	PageSize      int64  `json:"page_size"`
	FreePages     int64  `json:"free_pages"`
	SchemaVersion int64  `json:"schema_version"`
	LatestVersion int64  `json:"latest_version"`
	JournalMode   string `json:"journal_mode,omitempty"`
	HealthState   string `json:"health_state,omitempty"`
	BusyRetries   uint64 `json:"busy_retries"`
	BusyFailures  uint64 `json:"busy_failures"`
	HealthError   string `json:"health_error_code,omitempty"`
	SchemaError   string `json:"schema_error_code,omitempty"`
}

// Status is what `fleetopsctl maintenance status` prints.
//
// It deliberately contains no row data and no secret: sizes, counters, the last run summaries and
// the last backup digests are enough to answer "is maintenance working, and where is my restore
// point" without opening the tables.
type Status struct {
	StateUpdatedAt string          `json:"state_updated_at,omitempty"`
	StateError     string          `json:"state_error_code,omitempty"`
	Database       DatabaseStatus  `json:"database"`
	Retention      RetentionReport `json:"retention"`
	Backup         BackupReport    `json:"backup"`
	// BackupFiles is the number of scheduler-owned snapshots currently on disk. The history in
	// Backup.Retained can be longer because it records attempts whose files were already pruned.
	BackupFiles int `json:"backup_files"`
}

// Inspect reads the database footprint and the last maintenance status without changing either.
//
// A health or schema error is reported in the document rather than returned: an operator asking
// for status still needs the sizes and the last backup result when the schema is behind or a
// pragma is wrong. Only a failure to read the footprint itself is an error.
func Inspect(ctx context.Context, store persistence.Store, statePath string) (Status, error) {
	if store == nil {
		return Status{}, errors.New("maintenance: store is required")
	}
	state, stateErr := LoadState(statePath)
	size, err := store.Size(ctx)
	if err != nil {
		return Status{}, err
	}
	status := Status{
		StateUpdatedAt: state.UpdatedAt,
		Retention:      state.Retention,
		Backup:         state.Backup,
		Database: DatabaseStatus{
			SizeBytes:    size.SizeBytes,
			WALSizeBytes: size.WALSizeBytes,
			SHMSizeBytes: size.SHMSizeBytes,
			PageCount:    size.PageCount,
			PageSize:     size.PageSize,
			FreePages:    size.FreePages,
		},
	}
	if stateErr != nil {
		status.StateError = errorCode(stateErr)
	}
	status.BackupFiles = countBackupFiles(state.Backup.BackupDirectory)
	if applied, latest, schemaErr := store.SchemaVersion(ctx); schemaErr != nil {
		status.Database.SchemaError = errorCode(schemaErr)
	} else {
		status.Database.SchemaVersion = applied
		status.Database.LatestVersion = latest
	}
	health, healthErr := store.Health(ctx)
	if healthErr != nil {
		status.Database.HealthError = errorCode(healthErr)
	} else {
		status.Database.HealthState = string(health.State)
		status.Database.JournalMode = health.JournalMode
		status.Database.BusyRetries = health.BusyRetries
		status.Database.BusyFailures = health.BusyFailures
		status.Database.SchemaVersion = health.SchemaVersion
		status.Database.LatestVersion = health.LatestVersion
	}
	return status, nil
}

// countBackupFiles counts only the snapshots this scheduler owns, matching the pruning rule.
func countBackupFiles(directory string) int {
	if strings.TrimSpace(directory) == "" {
		return 0
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return 0
	}
	count := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, backupPrefix) && filepath.Ext(name) == backupSuffix {
			count++
		}
	}
	return count
}
