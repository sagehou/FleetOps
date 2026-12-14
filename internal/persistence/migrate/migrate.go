// Package migrate is a forward-only SQLite migration runner.
//
// # Why not a general-purpose migration library
//
// FleetOps needs four properties that shaped this runner:
//
//   - Forward-only and additive. A production database is never dropped and recreated, and a
//     migration that was applied is never edited. The runner records a checksum per applied
//     migration and fails closed when a committed file no longer matches, so an edit is a CI or
//     startup failure rather than a silent divergence between dev and production.
//   - Backup before migrate. Any upgrade of a non-empty database takes a verified snapshot first
//     and reports its path. A failed migration therefore has a known restore point that already
//     passed an integrity check.
//   - One writer, one transaction per migration. Each migration is applied inside its own
//     transaction on the single writer connection. SQLite supports transactional DDL, so a
//     migration that fails part way leaves no half-applied schema.
//   - Feature ownership by prefix. Migrations are embedded from per-feature directories
//     (base/NNNN_*, profile/NNNN_*) and the version is the numeric prefix, so two Issues can add
//     migrations without editing each other's file or a shared list. Duplicate version numbers
//     are rejected at load time instead of colliding at runtime.
//
// # Version numbering convention
//
// Every migration file is named `NNNN_description.sql`, where NNNN is a zero-padded decimal
// version. The base schema owns 0001. Feature issues append later numbers and never reuse one.
// The numbering is global across directories because the schema is one namespace: `0007` means
// the same thing whatever directory it came from.
package migrate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Errors returned by the runner. They are wrapped by the persistence layer, which maps them onto
// its own vocabulary; the sentinels exist so a caller can distinguish "retry later" from "this
// database is from the future".
var (
	// ErrSchemaTooNew reports a database whose applied version exceeds the newest embedded
	// migration. An older binary must not migrate a newer schema.
	ErrSchemaTooNew = errors.New("database schema is newer than this build")
	// ErrChecksumMismatch reports an applied migration whose committed file changed. This is a
	// history rewrite and is never repaired automatically.
	ErrChecksumMismatch = errors.New("applied migration file changed")
	// ErrDuplicateVersion reports two embedded migrations claiming the same version.
	ErrDuplicateVersion = errors.New("duplicate migration version")
	// ErrInvalidMigration reports a file name or body that cannot be applied.
	ErrInvalidMigration = errors.New("invalid migration")
	// ErrDirtyMigration reports a migration that started and did not finish. It happens only
	// after a process crash, because a failed statement rolls the transaction back.
	ErrDirtyMigration = errors.New("a migration started but did not finish")
)

// errAlreadyApplied reports that another process recorded this version while this call waited for
// the write lock.
//
// It is not a failure. A migration's DDL and its ledger row are written in one transaction, so
// exactly one writer can commit a given version; a loser that re-ran the DDL would fail on an object
// that already exists and hand the caller a spurious error. Re-checking the ledger inside the
// transaction is what makes two processes starting at once safe.
var errAlreadyApplied = errors.New("migration already applied by another process")

// migrationFilePattern is the only accepted file name shape.
var migrationFilePattern = regexp.MustCompile(`^(\d{4,})_([a-z0-9]+(?:_[a-z0-9]+)*)\.sql$`)

// Migration is one embedded, forward-only schema change.
type Migration struct {
	// Version is the numeric prefix, unique across every embedded source.
	Version int64
	// Name is the descriptive suffix without the version or extension.
	Name string
	// Source is the embedded path, used in errors and in the applied-history table.
	Source string
	// Statements is the body as authored. Each statement is executed separately by the driver's
	// multi-statement Exec, which is what makes a partial failure roll back with the transaction.
	Statements string
	// Checksum is the SHA-256 of Statements.
	Checksum string
}

// Set is a loaded, validated, ordered set of migrations.
type Set struct {
	migrations []Migration
	byVersion  map[int64]Migration
}

// Load reads every `*.sql` file directly under root inside fsys and returns them ordered by
// version.
//
// Load validates what one directory can validate on its own: the file name shape, a non-empty
// body and a unique version. It deliberately does not require the versions to start at 1 or to be
// contiguous, because a feature directory legitimately owns only its own slice of the global
// sequence (the profile preferences migration, for example, is 0002 and lives alone). Contiguity
// is a property of the merged set and is enforced by Merge and Validate.
func Load(fsys fs.FS, root string) (*Set, error) {
	entries, err := fs.ReadDir(fsys, root)
	if err != nil {
		return nil, fmt.Errorf("%w: read migration root %s: %w", ErrInvalidMigration, root, err)
	}
	byVersion := make(map[int64]Migration, len(entries))
	sources := make(map[int64]string, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".sql") {
			return nil, fmt.Errorf("%w: %s is not a .sql file", ErrInvalidMigration, path.Join(root, name))
		}
		matches := migrationFilePattern.FindStringSubmatch(name)
		if matches == nil {
			return nil, fmt.Errorf("%w: %s must be named NNNN_lower_snake_case.sql", ErrInvalidMigration, name)
		}
		version, convErr := strconv.ParseInt(matches[1], 10, 64)
		if convErr != nil {
			return nil, fmt.Errorf("%w: version prefix of %s: %w", ErrInvalidMigration, name, convErr)
		}
		body, readErr := fs.ReadFile(fsys, path.Join(root, name))
		if readErr != nil {
			return nil, fmt.Errorf("%w: read %s: %w", ErrInvalidMigration, name, readErr)
		}
		statements := normalizeSQL(string(body))
		if statements == "" {
			return nil, fmt.Errorf("%w: %s is empty", ErrInvalidMigration, name)
		}
		if existing, duplicate := sources[version]; duplicate {
			return nil, fmt.Errorf("%w: %d is claimed by both %s and %s", ErrDuplicateVersion, version, existing, name)
		}
		sum := sha256.Sum256([]byte(statements))
		byVersion[version] = Migration{
			Version:    version,
			Name:       matches[2],
			Source:     path.Join(root, name),
			Statements: statements,
			Checksum:   hex.EncodeToString(sum[:]),
		}
		sources[version] = path.Join(root, name)
	}
	if len(byVersion) == 0 {
		return nil, fmt.Errorf("%w: no migrations found under %s", ErrInvalidMigration, root)
	}
	set := &Set{byVersion: byVersion}
	set.migrations = sortedMigrations(byVersion)
	return set, nil
}

// LoadAll loads and merges several migration roots, for a store that embeds more than one
// feature directory.
func LoadAll(fsys fs.FS, roots ...string) (*Set, error) {
	var combined *Set
	for _, root := range roots {
		set, err := Load(fsys, root)
		if err != nil {
			return nil, err
		}
		if combined == nil {
			combined = set
			continue
		}
		// Merge without validating after every root. A feature directory legitimately owns a
		// slice of the global sequence, and two directories can interleave: for example
		// packages owns 0021 and 0024 while maintenance owns 0022-0023. An intermediate merge
		// therefore has a temporary gap that another root fills; the final merged history is
		// validated once below, where a real gap or duplicate is still a hard failure.
		if err := combined.merge(set); err != nil {
			return nil, err
		}
	}
	if combined == nil {
		return nil, fmt.Errorf("%w: no migration roots given", ErrInvalidMigration)
	}
	if err := combined.Validate(); err != nil {
		return nil, err
	}
	return combined, nil
}

// sortedMigrations orders a version map.
func sortedMigrations(byVersion map[int64]Migration) []Migration {
	migrations := make([]Migration, 0, len(byVersion))
	for _, migration := range byVersion {
		migrations = append(migrations, migration)
	}
	sort.Slice(migrations, func(i, j int) bool { return migrations[i].Version < migrations[j].Version })
	return migrations
}

// normalizeSQL trims a body and guarantees exactly one trailing newline so the checksum does not
// depend on whether the editor of the day left one.
func normalizeSQL(body string) string {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return ""
	}
	return trimmed + "\n"
}

// Merge appends the migrations of another set and validates the merged history.
//
// A caller that merges several feature directories in sequence must use the LoadAll entry point
// (or merge and validate once at the end): an intermediate directory can legitimately own a
// non-contiguous slice while another directory fills the gap.
func (s *Set) Merge(other *Set) error {
	if err := s.merge(other); err != nil {
		return err
	}
	return s.Validate()
}

// merge appends another set without validating contiguity.
func (s *Set) merge(other *Set) error {
	if other == nil {
		return nil
	}
	merged := make(map[int64]Migration, len(s.byVersion)+len(other.byVersion))
	for version, migration := range s.byVersion {
		merged[version] = migration
	}
	for version, migration := range other.byVersion {
		if existing, duplicate := merged[version]; duplicate {
			return fmt.Errorf("%w: %d is claimed by both %s and %s", ErrDuplicateVersion, version, existing.Source, migration.Source)
		}
		merged[version] = migration
	}
	s.migrations = sortedMigrations(merged)
	s.byVersion = merged
	return nil
}

// Validate reports whether the merged set is a usable history: versions start at 1 and are
// contiguous. A missing 0003 between 0002 and 0004 means a build is shipping an incomplete
// history, and applying 0004 on top of it would produce a schema no migration ever described.
func (s *Set) Validate() error {
	if s == nil || len(s.migrations) == 0 {
		return fmt.Errorf("%w: migration set is empty", ErrInvalidMigration)
	}
	for index, migration := range s.migrations {
		if want := int64(index + 1); migration.Version != want {
			return fmt.Errorf("%w: versions must be contiguous from 1; found %d where %d was expected",
				ErrInvalidMigration, migration.Version, want)
		}
	}
	return nil
}

// Latest reports the newest embedded version, or zero for an empty set.
func (s *Set) Latest() int64 {
	if s == nil || len(s.migrations) == 0 {
		return 0
	}
	return s.migrations[len(s.migrations)-1].Version
}

// Migrations returns the ordered migrations.
func (s *Set) Migrations() []Migration {
	if s == nil {
		return nil
	}
	out := make([]Migration, len(s.migrations))
	copy(out, s.migrations)
	return out
}

// Lookup returns one migration by version.
func (s *Set) Lookup(version int64) (Migration, bool) {
	if s == nil {
		return Migration{}, false
	}
	migration, ok := s.byVersion[version]
	return migration, ok
}

// HistoryTable is the applied-migration ledger.
//
// It lives in the database it describes and is created outside the migration sequence, because
// the runner needs it before it can know which migration to apply. It is intentionally not part
// of any migration file: deleting it would make the runner try to re-apply history.
const HistoryTable = "schema_migrations"

// historyDDL creates the ledger. `dirty` marks a migration that started; a clean run never leaves
// a dirty row behind, because a failed statement rolls the migration transaction back.
const historyDDL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version      INTEGER PRIMARY KEY,
	name         TEXT    NOT NULL,
	source       TEXT    NOT NULL,
	checksum     TEXT    NOT NULL,
	applied_at   TEXT    NOT NULL,
	duration_ms  INTEGER NOT NULL,
	dirty        INTEGER NOT NULL DEFAULT 0 CHECK (dirty IN (0, 1))
) STRICT
`

// AppliedMigration is one ledger row.
type AppliedMigration struct {
	Version    int64
	Name       string
	Source     string
	Checksum   string
	AppliedAt  string
	DurationMS int64
	Dirty      bool
}

// Plan is the outcome of comparing a migration set against a database.
type Plan struct {
	// CurrentVersion is the newest clean applied version.
	CurrentVersion int64
	// LatestVersion is the newest embedded version.
	LatestVersion int64
	// Pending are the migrations that looked pending when the plan was computed.
	//
	// Under concurrency this can overstate the remaining work: another process may apply one of
	// them while this one waits for the write lock. Applied is the authoritative record.
	Pending []Migration
	// Applied are the migrations this call actually applied, in order. A version another process
	// recorded first is not applied twice and does not appear here.
	Applied []Migration
	// Dirty is a migration that started and did not finish.
	Dirty *AppliedMigration
	// Diverged are applied migrations whose committed checksum or name no longer matches.
	Diverged []AppliedMigration
	// UnknownApplied are ledger rows with no embedded migration: a database from a newer build
	// or from a branch that was never merged.
	UnknownApplied []AppliedMigration
}

// UpToDate reports whether the database needs no work.
func (p Plan) UpToDate() bool {
	return len(p.Pending) == 0 && p.Dirty == nil && len(p.Diverged) == 0 && len(p.UnknownApplied) == 0
}

// Inspect compares a migration set with the database without changing anything.
//
// It runs on the writer connection because it may create the ledger table, which is the one
// write an otherwise read-only start performs.
func Inspect(ctx context.Context, db *sql.DB, set *Set) (Plan, error) {
	if db == nil {
		return Plan{}, errors.New("database handle is required")
	}
	if set == nil {
		return Plan{}, errors.New("migration set is required")
	}
	if _, err := db.ExecContext(ctx, historyDDL); err != nil {
		return Plan{}, fmt.Errorf("create %s: %w", HistoryTable, err)
	}
	applied, err := readHistory(ctx, db)
	if err != nil {
		return Plan{}, err
	}
	plan := Plan{LatestVersion: set.Latest()}
	known := make(map[int64]bool, len(applied))
	for _, row := range applied {
		known[row.Version] = true
		if row.Dirty {
			dirty := row
			plan.Dirty = &dirty
			continue
		}
		if row.Version > plan.CurrentVersion {
			plan.CurrentVersion = row.Version
		}
		migration, ok := set.Lookup(row.Version)
		if !ok {
			plan.UnknownApplied = append(plan.UnknownApplied, row)
			continue
		}
		if migration.Checksum != row.Checksum {
			plan.Diverged = append(plan.Diverged, row)
		}
	}
	for _, migration := range set.Migrations() {
		if !known[migration.Version] {
			plan.Pending = append(plan.Pending, migration)
		}
	}
	return plan, nil
}

// readHistory loads every ledger row, ordered by version.
func readHistory(ctx context.Context, db *sql.DB) ([]AppliedMigration, error) {
	query := "SELECT version, name, source, checksum, applied_at, duration_ms, dirty FROM " + HistoryTable + " ORDER BY version"
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", HistoryTable, err)
	}
	defer func() { _ = rows.Close() }()
	var applied []AppliedMigration
	for rows.Next() {
		var row AppliedMigration
		var dirty int64
		if err := rows.Scan(&row.Version, &row.Name, &row.Source, &row.Checksum, &row.AppliedAt, &row.DurationMS, &dirty); err != nil {
			return nil, fmt.Errorf("scan %s: %w", HistoryTable, err)
		}
		row.Dirty = dirty != 0
		applied = append(applied, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate %s: %w", HistoryTable, err)
	}
	return applied, nil
}

// Options controls one Apply run.
type Options struct {
	// BeforeApply, when set, runs before the first pending migration is applied. Issue #4 uses it
	// to take a verified backup of a non-empty database; the runner does not know how to back up
	// and must not guess.
	BeforeApply func(ctx context.Context, plan Plan) error
	// Clock supplies the applied_at timestamp. The zero value means time.Now in UTC.
	Clock func() time.Time
	// Logger receives one line per applied migration. It never receives SQL text.
	Logger func(format string, args ...any)
}

// Apply brings the database to the newest embedded version and reports what it did.
//
// It is idempotent: an up-to-date database performs two reads and no writes beyond creating the
// ledger if it is missing. Every migration runs in its own transaction, so a failure leaves the
// database at the last successful version with a ledger that matches.
func (s *Set) Apply(ctx context.Context, db *sql.DB, options Options) (Plan, error) {
	if db == nil {
		return Plan{}, errors.New("database handle is required")
	}
	if s == nil {
		return Plan{}, errors.New("migration set is required")
	}
	plan, err := Inspect(ctx, db, s)
	if err != nil {
		return plan, err
	}
	if plan.Dirty != nil {
		return plan, fmt.Errorf("%w: version %d (%s) started at %s and never finished; restore the pre-migration backup",
			ErrDirtyMigration, plan.Dirty.Version, plan.Dirty.Source, plan.Dirty.AppliedAt)
	}
	if len(plan.UnknownApplied) > 0 {
		first := plan.UnknownApplied[0]
		return plan, fmt.Errorf("%w: database is at version %d (%s) and this build only knows %d",
			ErrSchemaTooNew, first.Version, first.Source, plan.LatestVersion)
	}
	if len(plan.Diverged) > 0 {
		first := plan.Diverged[0]
		return plan, fmt.Errorf("%w: version %d (%s) was applied with checksum %s and the committed file hashes to %s",
			ErrChecksumMismatch, first.Version, first.Source, first.Checksum, mustChecksum(s, first.Version))
	}
	if plan.CurrentVersion > plan.LatestVersion {
		return plan, fmt.Errorf("%w: database version %d exceeds build version %d",
			ErrSchemaTooNew, plan.CurrentVersion, plan.LatestVersion)
	}
	if len(plan.Pending) == 0 {
		return plan, nil
	}
	if options.BeforeApply != nil {
		if err := options.BeforeApply(ctx, plan); err != nil {
			return plan, err
		}
	}
	clock := options.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	applied := make([]Migration, 0, len(plan.Pending))
	for _, migration := range plan.Pending {
		if err := ctx.Err(); err != nil {
			plan.Applied = applied
			return plan, err
		}
		started := clock()
		if err := applyOne(ctx, db, migration, started); err != nil {
			if errors.Is(err, errAlreadyApplied) {
				if options.Logger != nil {
					options.Logger("migration already applied by another process", "version", migration.Version)
				}
				continue
			}
			plan.Applied = applied
			return plan, err
		}
		applied = append(applied, migration)
		if options.Logger != nil {
			options.Logger("applied migration", "version", migration.Version, "name", migration.Name,
				"duration_ms", clock().Sub(started).Milliseconds())
		}
	}
	plan.Applied = applied
	return plan, nil
}

// mustChecksum returns the embedded checksum for a version, for error text only.
func mustChecksum(set *Set, version int64) string {
	migration, ok := set.Lookup(version)
	if !ok {
		return "unknown"
	}
	return migration.Checksum
}

// applyOne applies a single migration and records it in the ledger, atomically.
//
// The ledger insert happens inside the same transaction as the schema change, so a crash between
// the two is impossible: either both are present or neither is.
func applyOne(ctx context.Context, db *sql.DB, migration Migration, started time.Time) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration %d: %w", migration.Version, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	// The ledger is consulted after the write lock is held. Inspect runs outside the transaction, so
	// two concurrent upgrades can both believe this version is pending; only the writer that reaches
	// this point first may run the DDL.
	var recorded int
	if err := tx.QueryRowContext(ctx,
		"SELECT count(*) FROM "+HistoryTable+" WHERE version = ?", migration.Version).Scan(&recorded); err != nil {
		return fmt.Errorf("re-check migration %d: %w", migration.Version, err)
	}
	if recorded > 0 {
		// The deferred rollback releases the lock and leaves nothing behind.
		return errAlreadyApplied
	}
	if _, err := tx.ExecContext(ctx, migration.Statements); err != nil {
		return fmt.Errorf("apply migration %d (%s): %w", migration.Version, migration.Source, err)
	}
	elapsed := time.Since(started)
	insert := "INSERT INTO " + HistoryTable + " (version, name, source, checksum, applied_at, duration_ms, dirty) VALUES (?, ?, ?, ?, ?, ?, 0)"
	if _, err := tx.ExecContext(ctx, insert, migration.Version, migration.Name, migration.Source,
		migration.Checksum, started.UTC().Format(time.RFC3339Nano), elapsed.Milliseconds()); err != nil {
		return fmt.Errorf("record migration %d: %w", migration.Version, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit migration %d: %w", migration.Version, err)
	}
	committed = true
	return nil
}

// Verify reports whether an applied database matches the embedded history.
func (s *Set) Verify(ctx context.Context, db *sql.DB) error {
	plan, err := Inspect(ctx, db, s)
	if err != nil {
		return err
	}
	switch {
	case plan.Dirty != nil:
		return fmt.Errorf("%w: version %d did not finish", ErrDirtyMigration, plan.Dirty.Version)
	case len(plan.UnknownApplied) > 0:
		return fmt.Errorf("%w: applied version %d is not in this build", ErrSchemaTooNew, plan.UnknownApplied[0].Version)
	case len(plan.Diverged) > 0:
		return fmt.Errorf("%w: version %d", ErrChecksumMismatch, plan.Diverged[0].Version)
	case len(plan.Pending) > 0:
		return fmt.Errorf("database is at version %d and %d migrations are pending", plan.CurrentVersion, len(plan.Pending))
	}
	return nil
}
