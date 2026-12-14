package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sagehou/FleetOps/internal/controlplane/maintenance"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// runMaintenance implements the local operator commands that need the database file rather than
// the REST API.
//
// These commands are local by design: they work when the Control Plane is down, they do not invent
// a second administrative HTTP surface, and their authorization is the filesystem permission on
// the data directory. The server must already run as the same non-root service user; a backup,
// checkpoint or vacuum issued by another user can fail on file mode or hold a competing writer,
// which is reported rather than hidden.
func runMaintenance(args []string, dataDir string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(localUsage)
	}
	command := args[0]
	fs := flag.NewFlagSet("maintenance "+command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	checkpointMode := fs.String("mode", "passive", "checkpoint mode: passive, full, restart or truncate")
	backupPath := fs.String("backup", "", "snapshot to restore-verify")
	retain := fs.Int("retain", 0, "restore points to keep (0 uses the default)")
	skipRestoreVerify := fs.Bool("skip-restore-verify", false, "skip the isolated restore check")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("--data-dir is required")
	}
	ctx := context.Background()
	paths, err := localMaintenancePaths(dataDir)
	if err != nil {
		return err
	}

	switch command {
	case "status":
		store, err := openLocalStore(ctx, paths)
		if err != nil {
			return err
		}
		status, inspectErr := maintenance.Inspect(ctx, store, paths.state)
		closeErr := store.Close()
		if inspectErr != nil {
			return inspectErr
		}
		if err := writeMaintenanceJSON(stdout, status); err != nil {
			return err
		}
		return closeErr

	case "checkpoint":
		mode, err := parseCheckpointMode(*checkpointMode)
		if err != nil {
			return err
		}
		store, err := openLocalStore(ctx, paths)
		if err != nil {
			return err
		}
		outcome, checkpointErr := maintenance.CheckpointNow(ctx, store, mode)
		closeErr := store.Close()
		if encodeErr := writeMaintenanceJSON(stdout, outcome); encodeErr != nil {
			return encodeErr
		}
		return errors.Join(checkpointErr, closeErr)

	case "integrity-check":
		store, err := openLocalStore(ctx, paths)
		if err != nil {
			// A database corrupt enough to fail the open still gets the machine-readable
			// outcome: silence would make a script treat a corrupt file as an empty success.
			if encodeErr := writeMaintenanceJSON(stdout, maintenance.IntegrityCheckFailure(err)); encodeErr != nil {
				return encodeErr
			}
			return err
		}
		outcome, integrityErr := maintenance.IntegrityCheckNow(ctx, store)
		closeErr := store.Close()
		if encodeErr := writeMaintenanceJSON(stdout, outcome); encodeErr != nil {
			return encodeErr
		}
		return errors.Join(integrityErr, closeErr)

	case "vacuum":
		store, err := openLocalStore(ctx, paths)
		if err != nil {
			return err
		}
		outcome, vacuumErr := maintenance.VacuumNow(ctx, store)
		closeErr := store.Close()
		if encodeErr := writeMaintenanceJSON(stdout, outcome); encodeErr != nil {
			return encodeErr
		}
		return errors.Join(vacuumErr, closeErr)

	case "backup":
		store, err := openLocalStore(ctx, paths)
		if err != nil {
			return err
		}
		service, err := maintenance.New(maintenance.Config{
			Store:                   store,
			BackupDirectory:         paths.backups,
			RestoreWorkspace:        paths.backupRestore,
			StatePath:               paths.state,
			Policy:                  maintenance.RetentionPolicy{},
			BackupRetain:            *retain,
			SkipRestoreVerification: *skipRestoreVerify,
		})
		if err != nil {
			_ = store.Close()
			return err
		}
		run, backupErr := service.RunBackup(ctx)
		closeErr := store.Close()
		if encodeErr := writeMaintenanceJSON(stdout, run); encodeErr != nil {
			return encodeErr
		}
		return errors.Join(backupErr, closeErr)

	case "verify-restore":
		if strings.TrimSpace(*backupPath) == "" {
			return errors.New("--backup is required")
		}
		store, err := openLocalStore(ctx, paths)
		if err != nil {
			return err
		}
		result, restoreErr := store.VerifyRestore(ctx, persistence.RestoreRequest{
			BackupPath:      *backupPath,
			Workspace:       paths.verify,
			ApplyMigrations: true,
		})
		closeErr := store.Close()
		report := restoreReport{
			Operation:     "verify-restore",
			Status:        "succeeded",
			BackupPath:    *backupPath,
			SHA256:        result.SHA256,
			SizeBytes:     result.SizeBytes,
			SchemaVersion: result.SchemaVersion,
			Tables:        result.Tables,
			Indexes:       result.Indexes,
			ForeignKeys:   result.ForeignKeys,
			Rows:          result.Rows,
			Migrated:      result.Migrated,
			DurationMS:    result.DurationMS,
		}
		if restoreErr != nil {
			report.Status = "failed"
		}
		if encodeErr := writeMaintenanceJSON(stdout, report); encodeErr != nil {
			return encodeErr
		}
		return errors.Join(restoreErr, closeErr)
	default:
		return fmt.Errorf("unknown maintenance command %q\n%s", command, localUsage)
	}
}

// localPaths are the derived files for one data directory.
type localPaths struct {
	database      string
	backups       string
	restore       string
	verify        string
	backupRestore string
	storeRestore  string
	state         string
}

// localMaintenancePaths derives paths from the same layout fleetops-controlplane uses.
func localMaintenancePaths(dataDir string) (localPaths, error) {
	absolute, err := filepath.Abs(dataDir)
	if err != nil {
		return localPaths{}, fmt.Errorf("resolve data directory: %w", err)
	}
	restore := filepath.Join(absolute, "restore")
	return localPaths{
		database:      filepath.Join(absolute, "fleetops.db"),
		backups:       filepath.Join(absolute, "backups"),
		restore:       restore,
		verify:        filepath.Join(restore, "verify"),
		backupRestore: filepath.Join(restore, "backup"),
		storeRestore:  filepath.Join(restore, "store"),
		state:         filepath.Join(absolute, "maintenance", "status.json"),
	}, nil
}

// openLocalStore opens an existing database without creating or migrating it.
func openLocalStore(ctx context.Context, paths localPaths) (*sqlitestore.Store, error) {
	if _, err := os.Stat(paths.database); err != nil {
		return nil, fmt.Errorf("open control plane database %s: %w", paths.database, err)
	}
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             paths.database,
		BackupDirectory:  paths.backups,
		RestoreWorkspace: paths.storeRestore,
	})
	if err != nil {
		return nil, fmt.Errorf("open control plane database: %w", err)
	}
	return store, nil
}

// parseCheckpointMode maps the CLI spelling onto the storage vocabulary.
func parseCheckpointMode(raw string) (persistence.CheckpointMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "passive":
		return persistence.CheckpointPassive, nil
	case "full":
		return persistence.CheckpointFull, nil
	case "restart":
		return persistence.CheckpointRestart, nil
	case "truncate":
		return persistence.CheckpointTruncate, nil
	default:
		return "", fmt.Errorf("unknown checkpoint mode %q", raw)
	}
}

// restoreReport is the machine-readable output of verify-restore.
type restoreReport struct {
	Operation     string           `json:"operation"`
	Status        string           `json:"status"`
	BackupPath    string           `json:"backup_path"`
	SHA256        string           `json:"sha256,omitempty"`
	SizeBytes     int64            `json:"size_bytes,omitempty"`
	SchemaVersion int64            `json:"schema_version,omitempty"`
	Tables        int              `json:"tables,omitempty"`
	Indexes       int              `json:"indexes,omitempty"`
	ForeignKeys   int              `json:"foreign_keys,omitempty"`
	Rows          map[string]int64 `json:"rows,omitempty"`
	Migrated      bool             `json:"migrated"`
	DurationMS    int64            `json:"duration_ms"`
}

// writeMaintenanceJSON writes one indented JSON document. The output is machine-readable in every
// locale, so a script does not depend on the operator's language.
func writeMaintenanceJSON(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}
