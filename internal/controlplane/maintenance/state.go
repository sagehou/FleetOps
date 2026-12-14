package maintenance

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// stateFileVersion is the schema of the maintenance status document. A newer version is refused
// instead of being silently rewritten: an operator downgrade must not lose a restore record.
//
// Version 2 adds the nested backup.restic report (Issue #50). Version 1 documents remain readable;
// saving writes the current version.
const stateFileVersion = 2

// Run statuses. They are stable machine values, not localized display text.
const (
	RunRunning     = "running"
	RunSucceeded   = "succeeded"
	RunFailed      = "failed"
	RunInterrupted = "interrupted"
)

// Run kind values.
const (
	KindRetention = "retention"
	KindBackup    = "backup"
)

// RunReport is the summary of one retention sweep or backup attempt.
type RunReport struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Status      string `json:"status"`
	StartedAt   string `json:"started_at"`
	FinishedAt  string `json:"finished_at,omitempty"`
	DurationMS  int64  `json:"duration_ms"`
	DeletedRows int64  `json:"deleted_rows,omitempty"`
	ErrorCode   string `json:"error_code,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

// CategoryReport is the result of one retention category in the latest run.
type CategoryReport struct {
	Category    string `json:"category"`
	Status      string `json:"status"`
	Cutoff      string `json:"cutoff,omitempty"`
	Batches     int    `json:"batches"`
	DeletedRows int64  `json:"deleted_rows"`
	DurationMS  int64  `json:"duration_ms"`
	// Backlog reports that the per-run batch bound was reached while more rows were still
	// eligible. It is not a failure: the next tick continues from the same cutoff.
	Backlog   bool   `json:"backlog,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
}

// AuditRetentionReport is the audit-chain contribution to a retention run.
//
// Audit deletion is not a table delete: it removes complete checkpointed segments and records an
// explainable boundary. The counters here let an operator see that work happened without reading
// the audit service's internal log.
type AuditRetentionReport struct {
	DeletedEvents   int64  `json:"deleted_events"`
	Segments        int    `json:"segments"`
	ThroughSequence int64  `json:"through_sequence,omitempty"`
	DurationMS      int64  `json:"duration_ms"`
	ErrorCode       string `json:"error_code,omitempty"`
}

// CheckpointReport records the WAL checkpoint taken after a retention run.
type CheckpointReport struct {
	Mode               string `json:"mode"`
	BusyFrames         int    `json:"busy_frames"`
	LogFrames          int    `json:"log_frames"`
	CheckpointedFrames int    `json:"checkpointed_frames"`
	DurationMS         int64  `json:"duration_ms"`
	ErrorCode          string `json:"error_code,omitempty"`
}

// DeferredRetention is a configured category whose cleanup is owned by another Issue.
type DeferredRetention struct {
	Window string `json:"window"`
	Owner  string `json:"owner"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// ExportCleanupReport is the Issue #47 contribution to one retention run.
type ExportCleanupReport struct {
	Status           string `json:"status"`
	Expired          int    `json:"expired,omitempty"`
	Interrupted      int    `json:"interrupted,omitempty"`
	ArtifactsDeleted int    `json:"artifacts_deleted,omitempty"`
	StagingDeleted   int    `json:"staging_deleted,omitempty"`
	CleanupRetried   int    `json:"cleanup_retried,omitempty"`
	CleanupFailed    int    `json:"cleanup_failed,omitempty"`
	OrphansDeleted   int    `json:"orphans_deleted,omitempty"`
	DurationMS       int64  `json:"duration_ms"`
	ErrorCode        string `json:"error_code,omitempty"`
}

// RetentionReport is the durable summary of the latest retention work.
type RetentionReport struct {
	LastRun RunReport `json:"last_run"`
	// PreviousRun preserves the interrupted record a restart found. Without it, replacing
	// LastRun with the new running record would erase the evidence that the previous tick never
	// finished.
	PreviousRun *RunReport                `json:"previous_run,omitempty"`
	Categories  map[string]CategoryReport `json:"categories,omitempty"`
	Audit       AuditRetentionReport      `json:"audit,omitempty"`
	Checkpoint  CheckpointReport          `json:"checkpoint,omitempty"`
	// Deferred lists evidence-lifecycle windows that are configured but not cleaned by this
	// package. The explicit status keeps a switch from looking like a no-op.
	Deferred map[string]DeferredRetention `json:"deferred,omitempty"`
	// Exports is the Issue #47 cleanup contribution. A failed export cleanup is reported here and
	// does not stop the category sweeps that already ran.
	Exports *ExportCleanupReport `json:"exports,omitempty"`
}

// ResticRun describes the off-host copy of one #28 snapshot.
//
// It is nested under the backup attempt because the restic unit is the verified SQLite snapshot,
// not the live database. A failed off-host copy therefore leaves the local restore point visible
// and records a distinct stable code instead of pretending the whole backup never happened.
type ResticRun struct {
	Status          string `json:"status"`
	Backend         string `json:"backend,omitempty"`
	Repository      string `json:"repository,omitempty"`
	SnapshotID      string `json:"snapshot_id,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
	RestoredSHA256  string `json:"restored_sha256,omitempty"`
	SizeBytes       int64  `json:"size_bytes,omitempty"`
	Reused          bool   `json:"reused,omitempty"`
	Verified        bool   `json:"verified"`
	RestoreVerified bool   `json:"restore_verified"`
	SchemaVersion   int64  `json:"schema_version,omitempty"`
	RestoreTables   int    `json:"restore_tables,omitempty"`
	DurationMS      int64  `json:"duration_ms"`
	ErrorCode       string `json:"error_code,omitempty"`
	Detail          string `json:"detail,omitempty"`
}

// BackupRun describes one backup attempt and, when it succeeded, the verified restore point.
type BackupRun struct {
	ID                   string     `json:"id"`
	Status               string     `json:"status"`
	CreatedAt            string     `json:"created_at"`
	FinishedAt           string     `json:"finished_at,omitempty"`
	DurationMS           int64      `json:"duration_ms"`
	Path                 string     `json:"path,omitempty"`
	SHA256               string     `json:"sha256,omitempty"`
	SizeBytes            int64      `json:"size_bytes,omitempty"`
	SchemaVersion        int64      `json:"schema_version,omitempty"`
	Verified             bool       `json:"verified"`
	RestoreVerified      bool       `json:"restore_verified"`
	RestoreSchemaVersion int64      `json:"restore_schema_version,omitempty"`
	RestoreTables        int        `json:"restore_tables,omitempty"`
	RestoreDurationMS    int64      `json:"restore_duration_ms,omitempty"`
	Pruned               int        `json:"pruned,omitempty"`
	ErrorCode            string     `json:"error_code,omitempty"`
	Detail               string     `json:"detail,omitempty"`
	Restic               *ResticRun `json:"restic,omitempty"`
}

// BackupReport is the durable backup history and the latest attempt.
type BackupReport struct {
	LastRun BackupRun `json:"last_run"`
	// PreviousRun preserves a stale running backup record for the same reason as RetentionReport.
	PreviousRun     *BackupRun  `json:"previous_run,omitempty"`
	LastSuccessful  *BackupRun  `json:"last_successful,omitempty"`
	Retained        []BackupRun `json:"retained,omitempty"`
	BackupDirectory string      `json:"backup_directory,omitempty"`
	Retain          int         `json:"retain,omitempty"`
}

// State is the on-disk maintenance status document.
type State struct {
	Version   int             `json:"version"`
	UpdatedAt string          `json:"updated_at,omitempty"`
	Retention RetentionReport `json:"retention"`
	Backup    BackupReport    `json:"backup"`
}

// exportReportPtr stores a report only when the export cleaner actually ran.
func exportReportPtr(report ExportCleanupReport) *ExportCleanupReport {
	if report.Status == "" {
		return nil
	}
	clone := report
	return &clone
}

// LoadState reads the status document, returning an empty state when it does not exist.
func LoadState(path string) (State, error) {
	var state State
	if path == "" {
		return state, errors.New("maintenance state path is required")
	}
	encoded, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return State{Version: stateFileVersion}, nil
	}
	if err != nil {
		return State{}, fmt.Errorf("read maintenance state %s: %w", path, err)
	}
	if err := json.Unmarshal(encoded, &state); err != nil {
		return State{}, fmt.Errorf("decode maintenance state %s: %w", path, err)
	}
	if state.Version > stateFileVersion {
		return State{}, fmt.Errorf("maintenance state %s has unsupported version %d", path, state.Version)
	}
	if state.Retention.Categories == nil {
		state.Retention.Categories = make(map[string]CategoryReport)
	}
	return state, nil
}

// SaveState writes the status document atomically with mode 0600.
//
// A partially written JSON document would make the next status read fail exactly when an operator
// needs it, so the payload goes to a temporary file in the same directory and is renamed into
// place. The rename is atomic on a local filesystem; the project already refuses a database on a
// network filesystem.
func SaveState(path string, state State) error {
	if path == "" {
		return errors.New("maintenance state path is required")
	}
	state.Version = stateFileVersion
	state.UpdatedAt = formatInstant(time.Now())
	if state.Retention.Categories == nil {
		state.Retention.Categories = make(map[string]CategoryReport)
	}
	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode maintenance state: %w", err)
	}
	encoded = append(encoded, '\n')
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create maintenance state directory: %w", err)
	}
	temp, err := os.CreateTemp(directory, ".maintenance-state-*")
	if err != nil {
		return fmt.Errorf("create maintenance state temporary file: %w", err)
	}
	tempName := temp.Name()
	defer func() {
		_ = temp.Close()
		_ = os.Remove(tempName)
	}()
	if err := temp.Chmod(0o600); err != nil {
		return fmt.Errorf("protect maintenance state: %w", err)
	}
	if _, err := temp.Write(encoded); err != nil {
		return fmt.Errorf("write maintenance state: %w", err)
	}
	if err := temp.Sync(); err != nil {
		return fmt.Errorf("sync maintenance state: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close maintenance state: %w", err)
	}
	if err := os.Rename(tempName, path); err != nil {
		return fmt.Errorf("replace maintenance state: %w", err)
	}
	return nil
}

// formatInstant renders an instant in the status document.
func formatInstant(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}
