package integration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/harness/fixtures"
	"github.com/sagehou/FleetOps/internal/harness/report"
)

// Read both paths afresh after restart. Existing probes could still point at
// unlinked files if either process replaced its database.
func verifyProductDatabases(ctx context.Context, controlPath, agentPath, agentID string) error {
	control, err := os.Stat(controlPath)
	if err != nil {
		return fmt.Errorf("stat Control Plane database: %w", err)
	}
	agent, err := os.Stat(agentPath)
	if err != nil {
		return fmt.Errorf("stat Agent database: %w", err)
	}
	if !control.Mode().IsRegular() || !agent.Mode().IsRegular() || os.SameFile(control, agent) {
		return fmt.Errorf("expected two distinct regular database files")
	}
	tables := make(map[string]bool)
	for _, check := range []struct {
		name, path, query string
	}{
		{"Control Plane", controlPath,
			`SELECT EXISTS(SELECT 1 FROM agent_heartbeats WHERE agent_id = ?)`},
		{"Agent", agentPath,
			`SELECT EXISTS(SELECT 1 FROM agent_identity i JOIN agent_config_revision r USING (singleton)
			 WHERE i.singleton = 1 AND i.agent_identity_id = ? AND r.revision = 1)`},
	} {
		probe, err := openExistingProbe(check.path, "ro")
		if err != nil {
			return fmt.Errorf("inspect %s: %w", check.name, err)
		}
		defer func() { _ = probe.close() }()

		var mode string
		if err := probe.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
			return fmt.Errorf("read %s journal mode: %w", check.name, err)
		}
		if !strings.EqualFold(mode, "wal") {
			return fmt.Errorf("%s database is not in WAL mode", check.name)
		}
		if err := checkTableOwnership(ctx, probe.db, tables); err != nil {
			return fmt.Errorf("inspect %s schema: %w", check.name, err)
		}
		present, err := probe.scalarInt(ctx, check.query, agentID)
		if err != nil {
			return fmt.Errorf("query %s enrollment state: %w", check.name, err)
		}
		if present != 1 {
			return fmt.Errorf("%s has no expected state for the enrolled Agent", check.name)
		}
	}
	return nil
}

// The two product schemas currently have disjoint table names. SQLite's
// internal tables (for example sqlite_sequence) can occur in both files.
func checkTableOwnership(ctx context.Context, db *sql.DB, seen map[string]bool) error {
	rows, err := db.QueryContext(ctx, `SELECT lower(name) FROM sqlite_schema
		WHERE type = 'table' AND lower(name) NOT GLOB 'sqlite_*'`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if seen[name] {
			return fmt.Errorf("application table present in both databases")
		}
		seen[name] = true
	}
	return rows.Err()
}

// A passing store double or a vertical slice without both observations must
// never stand in for the product check in the full integration job.
func requireDatabaseIsolation(entries []fixtures.ThreatModelEntry, cases []report.Case) error {
	const id = "e2e/cross-module-vertical-slice"
	registered := false
	for _, entry := range entries {
		if entry.ID == "persistence.4" {
			if registered || len(entry.Cases) != 1 || entry.Cases[0] != id {
				return fmt.Errorf("persistence.4 must reference only %s", id)
			}
			registered = true
		}
	}
	if !registered {
		return fmt.Errorf("missing persistence.4 registration")
	}
	for _, c := range cases {
		if c.Suite+"/"+c.Name == id && c.Invariant == "persistence.4" && c.Status == report.StatusPassed &&
			c.Details["persistence.4.enrolled"] == "passed" && c.Details["persistence.4.reconnected"] == "passed" {
			return nil
		}
	}
	return fmt.Errorf("persistence.4 requires %s to pass both before and after restart", id)
}

func TestProductDatabaseIsolation(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	control := filepath.Join(dir, "control.db")
	agent := filepath.Join(dir, "agent.db")
	alias := filepath.Join(dir, "alias.db")
	missing := filepath.Join(dir, "missing.db")
	execute := func(path, statements string) {
		t.Helper()
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		if _, err := db.ExecContext(ctx, statements); err != nil {
			t.Fatal(err)
		}
	}
	execute(control, `PRAGMA journal_mode=WAL;
		CREATE TABLE tasks(id INTEGER PRIMARY KEY AUTOINCREMENT);
		CREATE TABLE agent_heartbeats(agent_id TEXT);
		INSERT INTO agent_heartbeats VALUES ('enrolled')`)
	execute(agent, `PRAGMA journal_mode=WAL;
		CREATE TABLE agent_outbox(id INTEGER PRIMARY KEY AUTOINCREMENT);
		CREATE TABLE agent_identity(singleton INTEGER, agent_identity_id TEXT);
		CREATE TABLE agent_config_revision(singleton INTEGER, revision INTEGER);
		INSERT INTO agent_identity VALUES (1, 'enrolled');
		INSERT INTO agent_config_revision VALUES (1, 1)`)
	if err := verifyProductDatabases(ctx, control, agent, "enrolled"); err != nil {
		t.Fatal(err)
	}
	reject := func(path, reason string) {
		t.Helper()
		if err := verifyProductDatabases(ctx, control, path, "enrolled"); err == nil || !strings.Contains(err.Error(), reason) {
			t.Fatalf("expected rejection for %q, got %v", reason, err)
		}
	}
	reject(missing, "stat Agent database")
	if probe, err := newSQLiteProbe(missing); err == nil {
		_ = probe.close()
		t.Fatal("probe opened an absent product database")
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("probe must leave the missing path absent, stat returned %v", err)
	}
	reject(control, "distinct regular")
	if err := os.Link(control, alias); err != nil {
		t.Fatal(err)
	}
	reject(alias, "distinct regular")
	for _, tc := range []struct{ path, table string }{
		{agent, "Agent_Heartbeats"}, {control, "agent_config_revision"},
		{agent, "tasks"}, {control, "agent_outbox"},
	} {
		execute(tc.path, "CREATE TABLE "+tc.table+"(id TEXT)")
		reject(agent, "application table present in both databases")
		execute(tc.path, "DROP TABLE "+tc.table)
	}
	execute(agent, "UPDATE agent_config_revision SET revision = 2")
	reject(agent, "Agent has no expected state")
	execute(agent, "UPDATE agent_config_revision SET revision = 1")
	execute(agent, "UPDATE agent_identity SET agent_identity_id = 'other'")
	reject(agent, "Agent has no expected state")
	execute(agent, "PRAGMA journal_mode=DELETE")
	reject(agent, "not in WAL mode")
	execute(control, "DELETE FROM agent_heartbeats")
	reject(agent, "Control Plane has no expected state")
}

func TestDatabaseIsolationGate(t *testing.T) {
	const id = "e2e/cross-module-vertical-slice"
	const double = "topology/agent-and-controlplane-separate-databases"
	entries := fixtures.ThreatModel()
	passed := report.Case{
		Suite: "e2e", Name: "cross-module-vertical-slice", Invariant: "persistence.4", Status: report.StatusPassed,
		Details: map[string]string{"persistence.4.enrolled": "passed", "persistence.4.reconnected": "passed"},
	}
	if err := requireDatabaseIsolation(entries, []report.Case{passed}); err != nil {
		t.Fatal(err)
	}
	if requireDatabaseIsolation(entries, nil) == nil || requireDatabaseIsolation(nil, []report.Case{passed}) == nil {
		t.Fatal("missing result or registration was accepted")
	}
	for _, refs := range [][]string{nil, {double}, {double, id}} {
		wrong := []fixtures.ThreatModelEntry{{ID: "persistence.4", Cases: refs}}
		if requireDatabaseIsolation(wrong, []report.Case{passed}) == nil {
			t.Fatalf("accepted registration %v", refs)
		}
	}
	for _, status := range []report.Status{report.StatusFailed, report.StatusSkipped} {
		bad := passed
		bad.Status = status
		if requireDatabaseIsolation(entries, []report.Case{bad}) == nil {
			t.Fatalf("accepted %s case", status)
		}
	}
	for key := range passed.Details {
		bad := passed
		bad.Details = map[string]string{key: "passed"}
		if requireDatabaseIsolation(entries, []report.Case{bad}) == nil {
			t.Fatalf("accepted incomplete observation %s", key)
		}
	}
}
