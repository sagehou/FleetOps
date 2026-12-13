// Package sqlitebackup produces and verifies consistent SQLite snapshots.
//
// # Why VACUUM INTO rather than a file copy
//
// Copying the database file while the process is running produces a file that may contain a
// torn page or a WAL that was never checkpointed. SQLite's supported answers are the online backup
// API and `VACUUM INTO`, and both produce a transactionally consistent snapshot of a live database
// without stopping writes. This package deliberately uses `VACUUM INTO`, not the
// `sqlite3_backup_*` C API: it also compacts, writes a
// rollback-journal (single-file) database with no accompanying -wal, and needs no second open
// handle on the destination, so the result is one self-contained file that is trivial to hash,
// ship and restore. The destination is created by SQLite itself, which is why a stale destination
// file must be removed before the backup rather than overwritten.
//
// # Why every snapshot is verified
//
// A backup that has never been restored is an assumption. Backup therefore runs the same
// verification a restore does - integrity_check, foreign_key_check, a schema-version read and a
// row count for every table - against the produced file, and fails the backup if any of it does
// not pass. The caller gets a snapshot that has already been proven readable; a corrupt or
// truncated file never reaches the backup directory with a success status.
//
// # Why restore verification is isolated
//
// VerifyRestore restores into a caller-supplied workspace directory and opens it as a separate
// database. The live database is never opened for write and never replaced, so verification can
// run on a schedule on a production instance without any risk of an accidental overwrite.
package sqlitebackup

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/persistence/migrate"
	"github.com/sagehou/FleetOps/internal/storage/sqliteconn"
)

// Errors returned by this package. They wrap the storage sentinels where the cause is a SQLite
// condition, so an operator can distinguish "the disk is full" from "the file is corrupt".
var (
	// ErrDestinationExists reports a backup path that already exists. Overwriting a snapshot
	// destroys the restore point it represents, so it is refused rather than assumed harmless.
	ErrDestinationExists = errors.New("backup destination already exists")
	// ErrBackupMissing reports a restore request whose snapshot path does not exist.
	ErrBackupMissing = errors.New("backup file does not exist")
	// ErrVerificationFailed reports a snapshot that did not restore to a consistent database.
	ErrVerificationFailed = errors.New("backup verification failed")
	// ErrWorkspaceNotOwned reports a workspace path that is unsafe to clear.
	ErrWorkspaceNotOwned = errors.New("restore workspace is not safe to clear")
)

// Result describes one verified backup.
type Result struct {
	// Path is the absolute snapshot path.
	Path string
	// SHA256 is the digest of the snapshot bytes, computed after SQLite closed the file.
	SHA256 string
	// SizeBytes is the snapshot size.
	SizeBytes int64
	// SchemaVersion is the newest applied migration in the snapshot.
	SchemaVersion int64
	// SQLiteVersion is the library version that wrote the snapshot.
	SQLiteVersion string
	// Tables is the number of user tables in the snapshot.
	Tables int
	// Duration is how long producing and verifying took.
	Duration time.Duration
}

// Verification describes one isolated restore.
type Verification struct {
	// WorkspacePath is the directory the snapshot was restored into.
	WorkspacePath string
	// SchemaVersion is the newest applied migration in the restored copy.
	SchemaVersion int64
	// Tables, Indexes and ForeignKeys are structural counts.
	Tables      int
	Indexes     int
	ForeignKeys int
	// Rows is the row count per table. It is the useful part of a restore report: integrity_check
	// proves the file is coherent, and the row counts prove the data is still there.
	Rows map[string]int64
	// Migrated reports whether pending migrations were applied to the restored copy, which proves
	// the snapshot is forward compatible.
	Migrated bool
	// Duration is how long verifying took.
	Duration time.Duration
}

// Options configures a backup.
type Options struct {
	// Reason is written to a sidecar manifest next to the snapshot, so a restore point can explain
	// itself months later without consulting application logs. It is operator-facing text, never a
	// secret, and it never influences the snapshot bytes or their digest.
	Reason string
	// SkipVerification produces the snapshot without the verification pass. It exists only for a
	// caller that verifies separately; the zero value verifies.
	SkipVerification bool
}

// Create writes one consistent snapshot of the live database to destination and verifies it.
//
// destination must not exist. Its parent directory is created with mode 0700, because a snapshot
// contains audit and identity data.
func Create(ctx context.Context, db *sqliteconn.Database, destination string, options Options) (Result, error) {
	started := time.Now()
	if db == nil {
		return Result{}, errors.New("database handle is required")
	}
	absolute, err := resolveDestination(destination)
	if err != nil {
		return Result{}, err
	}
	if _, statErr := os.Stat(absolute); statErr == nil {
		return Result{}, fmt.Errorf("%w: %s", ErrDestinationExists, absolute)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return Result{}, fmt.Errorf("stat backup destination %s: %w", absolute, statErr)
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
		return Result{}, fmt.Errorf("create backup directory for %s: %w", absolute, err)
	}

	result := Result{Path: absolute}

	// VACUUM INTO must run outside a transaction: SQLite rejects it with "cannot VACUUM from within
	// a transaction", and the statement is already atomic. It takes a read transaction of its own
	// for the duration, so the snapshot is a consistent point in time while concurrent writers
	// continue and their newer commits are simply not included.
	//
	// The destination is written as a quoted literal rather than a bound parameter: VACUUM INTO
	// takes a filename expression, and a literal keeps the statement independent of driver-specific
	// parameter handling. quoteLiteral escapes the only character that matters.
	if _, err := db.Writer().ExecContext(ctx, "VACUUM INTO "+quoteLiteral(absolute)); err != nil {
		// A failed backup must not leave a partial file that a later restore would trust.
		_ = os.Remove(absolute)
		_ = os.Remove(absolute + "-journal")
		return Result{}, fmt.Errorf("backup %s: %w", absolute, sqliteconn.Classify(err))
	}
	if err := normalizeSnapshot(absolute); err != nil {
		_ = os.Remove(absolute)
		return Result{}, err
	}

	info, err := os.Stat(absolute)
	if err != nil {
		return Result{}, fmt.Errorf("stat produced snapshot %s: %w", absolute, err)
	}
	result.SizeBytes = info.Size()
	if result.SizeBytes == 0 {
		return Result{}, fmt.Errorf("%w: snapshot %s is empty", ErrVerificationFailed, absolute)
	}
	digest, err := fileDigest(absolute)
	if err != nil {
		return Result{}, err
	}
	result.SHA256 = digest

	if !options.SkipVerification {
		verification, verifyErr := verifySnapshot(ctx, absolute, "")
		if verifyErr != nil {
			_ = os.Remove(absolute)
			return Result{}, verifyErr
		}
		result.SchemaVersion = verification.SchemaVersion
		result.Tables = verification.Tables
	}
	if version, versionErr := db.Version(ctx); versionErr == nil {
		result.SQLiteVersion = version
	}
	result.Duration = time.Since(started)
	if err := writeManifest(absolute, options.Reason, result); err != nil {
		// The snapshot is valid; a missing manifest is a reporting gap, not a corrupt restore point,
		// so it is reported without deleting the snapshot.
		return result, err
	}
	return result, nil
}

// manifest is the sidecar written next to a snapshot.
//
// It deliberately contains no row data and no credentials: a backup manifest is metadata an operator
// reads, and the whole point of the backup is that the data stays inside the snapshot.
type manifest struct {
	Reason        string `json:"reason"`
	CreatedAt     string `json:"created_at"`
	SHA256        string `json:"sha256"`
	SizeBytes     int64  `json:"size_bytes"`
	SchemaVersion int64  `json:"schema_version"`
	SQLiteVersion string `json:"sqlite_version"`
	Tables        int    `json:"tables"`
}

// manifestSuffix is appended to the snapshot path.
const manifestSuffix = ".manifest.json"

// writeManifest records why the snapshot exists and what it contains.
func writeManifest(snapshotPath, reason string, result Result) error {
	document := manifest{
		Reason:        reason,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		SHA256:        result.SHA256,
		SizeBytes:     result.SizeBytes,
		SchemaVersion: result.SchemaVersion,
		SQLiteVersion: result.SQLiteVersion,
		Tables:        result.Tables,
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return fmt.Errorf("encode backup manifest: %w", err)
	}
	encoded = append(encoded, '\n')
	path := snapshotPath + manifestSuffix
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		return fmt.Errorf("write backup manifest %s: %w", path, err)
	}
	return nil
}

// quoteLiteral renders a string as a single-quoted SQL literal.
//
// VACUUM INTO takes a filename expression rather than a bound parameter, so the path is embedded.
// Doubling single quotes is the only escaping SQLite string literals need; the path has already
// been absolutised, so it cannot be a relative path that resolves differently later.
func quoteLiteral(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

// normalizeSnapshot makes the produced file self-contained and documented.
//
// VACUUM INTO writes a rollback-journal database, so the snapshot has no -wal sidecar and can be
// hashed, shipped and restored as one file. This pass asserts that property instead of assuming
// it: a -wal file next to the snapshot would mean part of the data is outside the hashed bytes.
func normalizeSnapshot(snapshotPath string) error {
	if _, err := os.Stat(snapshotPath + "-wal"); err == nil {
		return fmt.Errorf("%w: snapshot %s has a write-ahead log; the file is not self-contained",
			ErrVerificationFailed, snapshotPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat snapshot wal %s: %w", snapshotPath, err)
	}
	// The journal mode is read from the file header rather than through PRAGMA journal_mode.
	// On a read-only handle SQLite returns the current mode without converting, so PRAGMA would
	// work; reading the header byte is used anyway because it asserts the property that actually
	// matters - bytes 18 and 19 of page 1 - instead of trusting the pragma's reporting rules.
	header, err := readHeader(snapshotPath)
	if err != nil {
		return err
	}
	// 1 means a rollback journal, 2 means WAL. A WAL-mode file would need its -wal sidecar to be
	// complete, which is exactly what a snapshot must not require.
	if header.writeVersion != 1 || header.readVersion != 1 {
		return fmt.Errorf("%w: snapshot %s is in WAL mode (write=%d read=%d), want a self-contained rollback-journal file",
			ErrVerificationFailed, snapshotPath, header.writeVersion, header.readVersion)
	}
	return nil
}

// fileHeader is the subset of the SQLite header this package inspects.
type fileHeader struct {
	writeVersion byte
	readVersion  byte
}

// readHeader reads the journal-mode bytes from page 1.
func readHeader(path string) (fileHeader, error) {
	file, err := os.Open(path)
	if err != nil {
		return fileHeader{}, fmt.Errorf("open snapshot header %s: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	buffer := make([]byte, 100)
	if _, err := io.ReadFull(file, buffer); err != nil {
		return fileHeader{}, fmt.Errorf("%w: read snapshot header %s: %w", ErrVerificationFailed, path, err)
	}
	if string(buffer[:16]) != "SQLite format 3\x00" {
		return fileHeader{}, fmt.Errorf("%w: %s is not a SQLite database", ErrVerificationFailed, path)
	}
	return fileHeader{writeVersion: buffer[18], readVersion: buffer[19]}, nil
}

// resolveDestination validates and absolutises a destination path.
func resolveDestination(destination string) (string, error) {
	trimmed := strings.TrimSpace(destination)
	if trimmed == "" {
		return "", errors.New("backup destination is required")
	}
	absolute, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("resolve backup destination %q: %w", destination, err)
	}
	if filepath.Dir(absolute) == absolute {
		return "", fmt.Errorf("%w: %s is a filesystem root", ErrVerificationFailed, absolute)
	}
	return absolute, nil
}

// fileDigest hashes a file without buffering it in memory.
func fileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s for hashing: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// Digest reports the SHA-256 of a file, so a restore can be compared against the backup record.
func Digest(path string) (string, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil {
		return "", fmt.Errorf("resolve path %q: %w", path, err)
	}
	return fileDigest(absolute)
}

// verifySnapshot checks a closed snapshot file and reports its structure.
//
// When workspace is empty the snapshot is opened where it lies, read-only. That is what lets a
// backup verify itself without copying the file a second time.
func verifySnapshot(ctx context.Context, snapshotPath, workspace string) (Verification, error) {
	started := time.Now()
	target := snapshotPath
	if workspace != "" {
		restored, err := restoreInto(ctx, snapshotPath, workspace)
		if err != nil {
			return Verification{}, err
		}
		target = restored
	}
	db, err := sqliteconn.OpenReadOnly(ctx, target)
	if err != nil {
		return Verification{}, fmt.Errorf("%w: open snapshot %s: %w", ErrVerificationFailed, target, err)
	}
	defer func() { _ = db.Close() }()

	verification, err := verifyHandle(ctx, db)
	if err != nil {
		return Verification{}, err
	}
	verification.WorkspacePath = workspace
	verification.Duration = time.Since(started)
	return verification, nil
}

// verifyHandle runs every structural check against an open database.
//
// It is separate from verifySnapshot so the forward-compatibility path can check the restored copy
// through the handle it already has. Reopening a WAL-mode copy read-only would need a shared-memory
// sidecar, and forcing the copy back to rollback-journal mode needs exclusive access that the pool's
// other connections deny; checking what is already open avoids both problems without weakening a
// single check.
func verifyHandle(ctx context.Context, db *sql.DB) (Verification, error) {
	started := time.Now()
	verification := Verification{}
	if err := integrityCheck(ctx, db); err != nil {
		return Verification{}, fmt.Errorf("%w: %w", ErrVerificationFailed, err)
	}
	if err := foreignKeyCheck(ctx, db); err != nil {
		return Verification{}, fmt.Errorf("%w: %w", ErrVerificationFailed, err)
	}
	structure, err := readStructure(ctx, db)
	if err != nil {
		return Verification{}, fmt.Errorf("%w: %w", ErrVerificationFailed, err)
	}
	verification.Tables = structure.tables
	verification.Indexes = structure.indexes
	verification.ForeignKeys = structure.foreignKeys
	version, err := readSchemaVersion(ctx, db)
	if err != nil {
		return Verification{}, fmt.Errorf("%w: %w", ErrVerificationFailed, err)
	}
	verification.SchemaVersion = version
	rows, err := countRows(ctx, db, structure.tableNames)
	if err != nil {
		return Verification{}, fmt.Errorf("%w: %w", ErrVerificationFailed, err)
	}
	verification.Rows = rows
	verification.Duration = time.Since(started)
	return verification, nil
}

// structure is the result of asking SQLite what a database contains.
type structure struct {
	tables      int
	indexes     int
	foreignKeys int
	tableNames  []string
}

// readStructure counts user tables, indexes and foreign keys.
//
// Internal names (sqlite_%, schema_migrations) are excluded from the table count because they are
// not application data, but schema_migrations is included in the version check below.
func readStructure(ctx context.Context, db *sql.DB) (structure, error) {
	out := structure{}
	rows, err := db.QueryContext(ctx,
		"SELECT name, type FROM sqlite_schema WHERE type IN ('table', 'index') AND name NOT LIKE 'sqlite_%' ORDER BY name")
	if err != nil {
		return structure{}, fmt.Errorf("read schema: %w", sqliteconn.Classify(err))
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name, kind string
		if err := rows.Scan(&name, &kind); err != nil {
			return structure{}, fmt.Errorf("scan schema: %w", err)
		}
		switch kind {
		case "table":
			if name == migrate.HistoryTable {
				continue
			}
			out.tables++
			out.tableNames = append(out.tableNames, name)
		case "index":
			out.indexes++
		default:
			continue
		}
	}
	if err := rows.Err(); err != nil {
		return structure{}, fmt.Errorf("iterate schema: %w", err)
	}
	// Foreign keys are counted per table and summed, because pragma_foreign_key_list is per-table.
	// Counting from pragma output rather than from the schema text means a quoted or reformatted
	// declaration cannot make the count wrong.
	for _, table := range out.tableNames {
		count, err := countForeignKeys(ctx, db, table)
		if err != nil {
			return structure{}, err
		}
		out.foreignKeys += count
	}
	return out, nil
}

// countForeignKeys reports how many foreign key constraints one table declares.
func countForeignKeys(ctx context.Context, db *sql.DB, table string) (int, error) {
	rows, err := db.QueryContext(ctx, "SELECT count(*) FROM pragma_foreign_key_list("+quoteLiteral(table)+")")
	if err != nil {
		return 0, fmt.Errorf("count foreign keys of %s: %w", table, sqliteconn.Classify(err))
	}
	defer func() { _ = rows.Close() }()
	var count int
	if rows.Next() {
		if err := rows.Scan(&count); err != nil {
			return 0, fmt.Errorf("scan foreign keys of %s: %w", table, err)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("iterate foreign keys of %s: %w", table, sqliteconn.Classify(err))
	}
	return count, nil
}

// readSchemaVersion returns the newest clean applied migration, or zero for a database with no
// ledger yet.
func readSchemaVersion(ctx context.Context, db *sql.DB) (int64, error) {
	var present int
	if err := db.QueryRowContext(ctx,
		"SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?", migrate.HistoryTable).Scan(&present); err != nil {
		return 0, fmt.Errorf("look for %s: %w", migrate.HistoryTable, err)
	}
	if present == 0 {
		return 0, nil
	}
	var version int64
	if err := db.QueryRowContext(ctx,
		"SELECT coalesce(max(version), 0) FROM "+migrate.HistoryTable+" WHERE dirty = 0").Scan(&version); err != nil {
		return 0, fmt.Errorf("read schema version: %w", err)
	}
	return version, nil
}

// countRows counts every row of a restored database, per table.
//
// Row counts are the part of a restore report that proves data survived. They are deliberately
// exact rather than sampled: a backup restore is a rare operation and correctness matters more
// than the scan.
func countRows(ctx context.Context, db *sql.DB, tables []string) (map[string]int64, error) {
	counts := make(map[string]int64, len(tables))
	sorted := append([]string(nil), tables...)
	sort.Strings(sorted)
	for _, table := range sorted {
		// Table names come from sqlite_schema, and are quoted as identifiers. They are not
		// caller-supplied, and a name cannot contain a double quote because SQLite would have
		// rejected it at creation.
		query := "SELECT count(*) FROM " + quoteIdentifier(table)
		var count int64
		if err := db.QueryRowContext(ctx, query).Scan(&count); err != nil {
			return nil, fmt.Errorf("count rows in %s: %w", table, sqliteconn.Classify(err))
		}
		counts[table] = count
	}
	return counts, nil
}

// quoteIdentifier double-quotes an SQL identifier.
func quoteIdentifier(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// restoreInto copies a snapshot into a workspace directory and returns the restored path.
//
// The copy is a plain file copy because the snapshot is already a closed, single-file database
// with no -wal. The destination is fsynced through the OS by a clean Close, and the workspace is
// verified to be empty before use so a previous failed run cannot be mistaken for this one.
func restoreInto(ctx context.Context, snapshotPath, workspace string) (string, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(workspace))
	if err != nil {
		return "", fmt.Errorf("resolve restore workspace %q: %w", workspace, err)
	}
	if err := clearWorkspace(absolute); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	destination := filepath.Join(absolute, "restored.sqlite")
	if err := copyFile(snapshotPath, destination); err != nil {
		return "", err
	}
	return destination, nil
}

// clearWorkspace removes a previous restore and recreates the directory with mode 0700.
//
// It refuses paths that are unsafe to clear: a filesystem root, a path that is not a database
// workspace, or a path containing the live database. The check is by name and by depth, because
// "remove everything in this directory" is the most dangerous operation in this package.
func clearWorkspace(absolute string) error {
	if absolute == string(filepath.Separator) {
		return fmt.Errorf("%w: %s is a filesystem root", ErrWorkspaceNotOwned, absolute)
	}
	if info, err := os.Stat(absolute); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%w: %s is not a directory", ErrWorkspaceNotOwned, absolute)
		}
		entries, readErr := os.ReadDir(absolute)
		if readErr != nil {
			return fmt.Errorf("read restore workspace %s: %w", absolute, readErr)
		}
		for _, entry := range entries {
			name := entry.Name()
			// A workspace may hold the previous restore and nothing else. A stray controlplane
			// database here means the caller passed the wrong directory.
			if name != "restored.sqlite" && name != "restored.sqlite-journal" && name != "restored.sqlite-wal" && name != "restored.sqlite-shm" {
				return fmt.Errorf("%w: %s contains %q, which this package did not create", ErrWorkspaceNotOwned, absolute, name)
			}
			if err := os.RemoveAll(filepath.Join(absolute, name)); err != nil {
				return fmt.Errorf("clear restore workspace %s: %w", absolute, err)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat restore workspace %s: %w", absolute, err)
	}
	if err := os.MkdirAll(absolute, 0o700); err != nil {
		return fmt.Errorf("create restore workspace %s: %w", absolute, err)
	}
	return nil
}

// copyFile copies a file, preserving nothing but the bytes and the 0600 mode.
func copyFile(source, destination string) error {
	in, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open snapshot %s: %w", source, err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create restored copy %s: %w", destination, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(destination)
		return fmt.Errorf("copy snapshot to %s: %w", destination, err)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(destination)
		return fmt.Errorf("sync restored copy %s: %w", destination, err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(destination)
		return fmt.Errorf("close restored copy %s: %w", destination, err)
	}
	return nil
}

// Verify restores a snapshot into workspace, checks it, and reports what it found.
//
// When applyMigrations is set, pending migrations are applied to the restored copy first, which
// proves the snapshot is forward compatible with this build - the property a restore point must
// have to be useful after an upgrade.
func Verify(ctx context.Context, snapshotPath, workspace string, applyMigrations bool, set *migrate.Set) (Verification, error) {
	started := time.Now()
	if strings.TrimSpace(snapshotPath) == "" {
		return Verification{}, errors.New("backup path is required")
	}
	absoluteSnapshot, err := filepath.Abs(snapshotPath)
	if err != nil {
		return Verification{}, fmt.Errorf("resolve backup path %q: %w", snapshotPath, err)
	}
	if _, statErr := os.Stat(absoluteSnapshot); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return Verification{}, fmt.Errorf("%w: %s", ErrBackupMissing, absoluteSnapshot)
		}
		return Verification{}, fmt.Errorf("stat backup %s: %w", absoluteSnapshot, statErr)
	}
	if strings.TrimSpace(workspace) == "" {
		return Verification{}, errors.New("restore workspace is required")
	}

	if applyMigrations {
		if set == nil {
			return Verification{}, errors.New("a migration set is required to verify a forward-compatible restore")
		}
		absoluteWorkspace, err := filepath.Abs(workspace)
		if err != nil {
			return Verification{}, fmt.Errorf("resolve restore workspace %q: %w", workspace, err)
		}
		restored, err := restoreInto(ctx, absoluteSnapshot, absoluteWorkspace)
		if err != nil {
			return Verification{}, err
		}
		// Open the restored copy with the full writer pragma set in a throwaway directory: the
		// point is to prove the snapshot can be brought to the current schema, not to keep it.
		db, err := sqliteconn.Open(ctx, sqliteconn.Config{Path: restored})
		if err != nil {
			return Verification{}, fmt.Errorf("%w: open restored copy: %w", ErrVerificationFailed, err)
		}
		plan, applyErr := set.Apply(ctx, db.Writer(), migrate.Options{})
		if applyErr != nil {
			_ = db.Close()
			return Verification{}, fmt.Errorf("%w: apply migrations to restored copy: %w", ErrVerificationFailed, applyErr)
		}
		migrated := len(plan.Pending) > 0
		// The checks run against the handle that is already open. Two alternatives were rejected:
		// reopening the copy read-only needs a shared-memory sidecar for a WAL file, and forcing the
		// copy back to rollback-journal mode needs exclusive access that this pool's other connections
		// deny - which is exactly the SQLITE_BUSY this replaced.
		verified, verifyErr := verifyHandle(ctx, db.Writer())
		closeErr := db.Close()
		if verifyErr != nil {
			return Verification{}, verifyErr
		}
		if closeErr != nil {
			return Verification{}, fmt.Errorf("%w: close restored copy: %w", ErrVerificationFailed, closeErr)
		}
		verified.WorkspacePath = absoluteWorkspace
		verified.Migrated = migrated
		verified.Duration = time.Since(started)
		return verified, nil
	}

	verified, err := verifySnapshot(ctx, absoluteSnapshot, workspace)
	if err != nil {
		return Verification{}, err
	}
	verified.Duration = time.Since(started)
	return verified, nil
}

// DiffRows compares two row-count maps. It is what a caller uses to prove a restore preserved the
// data a backup captured, rather than only that the file is structurally sound.
func DiffRows(expected, actual map[string]int64) []string {
	var differences []string
	for table, want := range expected {
		got, ok := actual[table]
		if !ok {
			differences = append(differences, fmt.Sprintf("%s is missing from the restored copy", table))
			continue
		}
		if got != want {
			differences = append(differences, fmt.Sprintf("%s has %d rows, expected %d", table, got, want))
		}
	}
	for table := range actual {
		if _, ok := expected[table]; !ok {
			differences = append(differences, fmt.Sprintf("%s is present only in the restored copy", table))
		}
	}
	sort.Strings(differences)
	return differences
}

// integrityCheck and foreignKeyCheck duplicate the storage package's checks on a plain *sql.DB.
// They live here because this package verifies files it did not open through sqliteconn.Database.
func integrityCheck(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return fmt.Errorf("integrity_check: %w", sqliteconn.Classify(err))
	}
	defer func() { _ = rows.Close() }()
	var problems []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return fmt.Errorf("scan integrity_check: %w", err)
		}
		if strings.EqualFold(strings.TrimSpace(line), "ok") {
			continue
		}
		if len(problems) < 5 {
			problems = append(problems, line)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate integrity_check: %w", sqliteconn.Classify(err))
	}
	if len(problems) > 0 {
		return fmt.Errorf("integrity_check reported: %s", strings.Join(problems, "; "))
	}
	return nil
}

func foreignKeyCheck(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("foreign_key_check: %w", sqliteconn.Classify(err))
	}
	defer func() { _ = rows.Close() }()
	var violations []string
	for rows.Next() {
		var (
			table  string
			rowid  sql.NullInt64
			parent string
			fkID   sql.NullInt64
		)
		if err := rows.Scan(&table, &rowid, &parent, &fkID); err != nil {
			return fmt.Errorf("scan foreign_key_check: %w", err)
		}
		if len(violations) < 5 {
			violations = append(violations, fmt.Sprintf("%s row %d references %s", table, rowid.Int64, parent))
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate foreign_key_check: %w", sqliteconn.Classify(err))
	}
	if len(violations) > 0 {
		return fmt.Errorf("foreign_key_check reported: %s", strings.Join(violations, "; "))
	}
	return nil
}
