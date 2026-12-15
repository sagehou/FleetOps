// Command olddb builds a Control Plane SQLite database at an older schema version.
//
// The release gate uses it to prove that a released binary can migrate a database produced by an
// earlier schema without an older build lying around. The tool copies only the migration files up
// to the requested version into a temporary directory and runs the repository's real migration
// loader and ledger writer, so the checksums and the applied-history table are exactly what a prior
// build would have written.
//
// It only creates a disposable fixture. It refuses to overwrite an existing file and it never
// opens a live database.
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
	"regexp"
	"sort"
	"strconv"

	"github.com/sagehou/FleetOps/internal/persistence/migrate"
	"github.com/sagehou/FleetOps/internal/storage/sqliteconn"
)

var migrationFilePattern = regexp.MustCompile(`^(\d{4,})_([a-z0-9]+(?:_[a-z0-9]+)*)\.sql$`)

type result struct {
	Path          string `json:"path"`
	SchemaVersion int64  `json:"schema_version"`
	Migrations    int    `json:"migrations"`
}

func main() {
	repo := flag.String("repo", ".", "repository root")
	out := flag.String("out", "", "database file to create (must not exist)")
	version := flag.Int64("version", 34, "newest migration version to apply")
	flag.Parse()

	if err := run(context.Background(), *repo, *out, *version, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "olddb:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, repo, out string, version int64, stdout io.Writer) error {
	res, err := build(ctx, repo, out, version)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(res)
}

// build creates out at the requested schema version and returns what it wrote.
func build(ctx context.Context, repo, out string, version int64) (result, error) {
	if version < 1 {
		return result{}, fmt.Errorf("version must be positive, got %d", version)
	}
	if out == "" {
		return result{}, errors.New("output path is required")
	}
	if _, err := os.Stat(out); err == nil {
		return result{}, fmt.Errorf("output %s already exists", out)
	} else if !errors.Is(err, os.ErrNotExist) {
		return result{}, fmt.Errorf("inspect output %s: %w", out, err)
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		return result{}, fmt.Errorf("create output directory: %w", err)
	}

	files, err := migrationFiles(filepath.Join(repo, "internal", "persistence", "sqlitestore", "migrations"), version)
	if err != nil {
		return result{}, err
	}

	staging, err := os.MkdirTemp("", "fleetops-olddb-*")
	if err != nil {
		return result{}, fmt.Errorf("create migration staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(staging) }()

	for _, file := range files {
		body, readErr := os.ReadFile(file)
		if readErr != nil {
			return result{}, fmt.Errorf("read migration %s: %w", file, readErr)
		}
		if writeErr := os.WriteFile(filepath.Join(staging, filepath.Base(file)), body, 0o600); writeErr != nil {
			return result{}, fmt.Errorf("stage migration %s: %w", file, writeErr)
		}
	}

	set, err := migrate.Load(os.DirFS(staging), ".")
	if err != nil {
		return result{}, fmt.Errorf("load old migration set: %w", err)
	}
	if got := set.Latest(); got != version {
		return result{}, fmt.Errorf("old migration set ends at %d, want %d", got, version)
	}

	db, err := sqliteconn.Open(ctx, sqliteconn.Config{Path: out, ReadConnections: 1})
	if err != nil {
		return result{}, fmt.Errorf("open %s: %w", out, err)
	}
	plan, applyErr := set.Apply(ctx, db.Writer(), migrate.Options{})
	closeErr := db.Close()
	if applyErr != nil {
		return result{}, fmt.Errorf("apply old migrations: %w", applyErr)
	}
	if closeErr != nil {
		return result{}, fmt.Errorf("close %s: %w", out, closeErr)
	}
	if len(plan.Applied) != len(files) {
		return result{}, fmt.Errorf("applied %d migrations, want %d", len(plan.Applied), len(files))
	}

	return result{Path: out, SchemaVersion: version, Migrations: len(files)}, nil
}

type migrationSource struct {
	version int64
	path    string
}

// migrationFiles returns every migration up to and including version, in version order.
func migrationFiles(root string, version int64) ([]string, error) {
	directories, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("read migration root %s: %w", root, err)
	}

	var sources []migrationSource
	for _, directory := range directories {
		if !directory.IsDir() {
			continue
		}
		entries, readErr := os.ReadDir(filepath.Join(root, directory.Name()))
		if readErr != nil {
			return nil, fmt.Errorf("read migration directory %s: %w", directory.Name(), readErr)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			match := migrationFilePattern.FindStringSubmatch(entry.Name())
			if match == nil {
				return nil, fmt.Errorf("migration %s does not follow NNNN_lower_snake_case.sql", entry.Name())
			}
			parsed, parseErr := strconv.ParseInt(match[1], 10, 64)
			if parseErr != nil {
				return nil, fmt.Errorf("parse migration version of %s: %w", entry.Name(), parseErr)
			}
			if parsed > version {
				continue
			}
			sources = append(sources, migrationSource{version: parsed, path: filepath.Join(root, directory.Name(), entry.Name())})
		}
	}

	sort.Slice(sources, func(left, right int) bool { return sources[left].version < sources[right].version })

	paths := make([]string, 0, len(sources))
	for index, source := range sources {
		want := int64(index + 1)
		if source.version != want {
			return nil, fmt.Errorf("migration history is not contiguous: found version %d where %d was expected", source.version, want)
		}
		paths = append(paths, source.path)
	}
	if int64(len(paths)) != version {
		return nil, fmt.Errorf("found %d migrations up to version %d, want %d", len(paths), version, version)
	}
	return paths, nil
}
