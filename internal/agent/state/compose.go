package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/agent/composeconfig"
	"github.com/sagehou/FleetOps/internal/domain"
)

// DefaultMaxComposeSnapshots bounds one project's retained history.
//
// A snapshot is small (the safe projection is names and hashes; the retained bodies are bounded
// Compose files), but a loop that captured every five minutes must not grow the database without
// a bound. The maintenance aggregate (#28) can lower this later; this store never treats the bound
// as an authorization decision.
const DefaultMaxComposeSnapshots = 100

// ComposeStore is the Agent's durable Compose snapshot history.
//
// It implements composeconfig.SnapshotStore. The safe projection and the local file bodies are
// stored separately: the body is kept only for a non-sensitive file and never leaves the node.
// A snapshot is immutable; the only write path is an idempotent insert of the same digest.
type ComposeStore struct {
	db     *DB
	maxPer int
}

var _ composeconfig.SnapshotStore = (*ComposeStore)(nil)

// NewComposeStore binds the store to an open agent database.
func NewComposeStore(db *DB) (*ComposeStore, error) {
	if db == nil {
		return nil, errors.New("state: database is required")
	}
	return &ComposeStore{db: db, maxPer: DefaultMaxComposeSnapshots}, nil
}

// SaveSnapshot stores or replaces one snapshot and prunes the oldest history beyond the bound.
func (s *ComposeStore) SaveSnapshot(ctx context.Context, snapshot composeconfig.Snapshot) error {
	if err := composeconfig.Verify(snapshot); err != nil {
		return fmt.Errorf("state: refuse an invalid Compose snapshot: %w", err)
	}
	safe, err := composeconfig.SafeJSON(snapshot)
	if err != nil {
		return fmt.Errorf("state: encode Compose snapshot: %w", err)
	}
	contents := make(map[string][]byte, len(snapshot.Files))
	for _, file := range snapshot.Files {
		if file.ContentRetained && len(file.Content) > 0 {
			contents[file.Path] = append([]byte(nil), file.Content...)
		}
	}
	encodedContents, err := json.Marshal(contents)
	if err != nil {
		return fmt.Errorf("state: encode Compose file bodies: %w", err)
	}
	complete := 0
	if snapshot.Complete {
		complete = 1
	}
	if _, err := s.db.SQL().ExecContext(ctx, `
INSERT INTO agent_compose_snapshot (
    node_id, project, digest, captured_at, complete, snapshot_json, content_json
) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (node_id, project, digest) DO UPDATE SET
    complete = excluded.complete,
    snapshot_json = excluded.snapshot_json,
    content_json = excluded.content_json`,
		string(snapshot.NodeID), snapshot.Project, snapshot.Digest,
		FormatTime(snapshot.CapturedAt), complete, string(safe), string(encodedContents)); err != nil {
		return fmt.Errorf("state: store Compose snapshot %s: %w", snapshot.Digest, err)
	}
	if err := s.prune(ctx, snapshot.NodeID, snapshot.Project); err != nil {
		return err
	}
	return nil
}

// prune removes the oldest snapshots beyond the per-project bound.
func (s *ComposeStore) prune(ctx context.Context, nodeID domain.NodeID, project string) error {
	if s.maxPer <= 0 {
		return nil
	}
	if _, err := s.db.SQL().ExecContext(ctx, `
DELETE FROM agent_compose_snapshot
WHERE node_id = ? AND project = ?
  AND digest NOT IN (
    SELECT digest FROM agent_compose_snapshot
    WHERE node_id = ? AND project = ?
    ORDER BY captured_at DESC, digest DESC
    LIMIT ?
  )`, string(nodeID), project, string(nodeID), project, s.maxPer); err != nil {
		return fmt.Errorf("state: prune Compose snapshot history: %w", err)
	}
	return nil
}

// GetSnapshot reads one snapshot and reattaches its local file bodies.
func (s *ComposeStore) GetSnapshot(ctx context.Context, nodeID domain.NodeID,
	project, digest string) (composeconfig.Snapshot, error) {
	var (
		safeRaw     string
		contentsRaw string
	)
	err := s.db.SQL().QueryRowContext(ctx, `
SELECT snapshot_json, content_json FROM agent_compose_snapshot
WHERE node_id = ? AND project = ? AND digest = ?`,
		string(nodeID), project, digest).Scan(&safeRaw, &contentsRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return composeconfig.Snapshot{}, fmt.Errorf("state: Compose snapshot not found")
	}
	if err != nil {
		return composeconfig.Snapshot{}, fmt.Errorf("state: read Compose snapshot: %w", err)
	}
	var snapshot composeconfig.Snapshot
	if err := json.Unmarshal([]byte(safeRaw), &snapshot); err != nil {
		return composeconfig.Snapshot{}, fmt.Errorf("state: decode Compose snapshot: %w", err)
	}
	contents := make(map[string][]byte)
	if err := json.Unmarshal([]byte(contentsRaw), &contents); err != nil {
		return composeconfig.Snapshot{}, fmt.Errorf("state: decode Compose file bodies: %w", err)
	}
	for index := range snapshot.Files {
		file := &snapshot.Files[index]
		if !file.ContentRetained {
			continue
		}
		body, found := contents[file.Path]
		if !found {
			return composeconfig.Snapshot{}, fmt.Errorf("state: Compose snapshot %s is missing the body of %q", digest, file.Path)
		}
		file.Content = body
	}
	if err := composeconfig.Verify(snapshot); err != nil {
		return composeconfig.Snapshot{}, fmt.Errorf("state: stored Compose snapshot is invalid: %w", err)
	}
	return snapshot, nil
}

// ListSnapshots returns the newest first, bounded history for one project.
func (s *ComposeStore) ListSnapshots(ctx context.Context, nodeID domain.NodeID,
	project string, limit int) ([]composeconfig.SnapshotMeta, error) {
	if limit <= 0 {
		limit = DefaultMaxComposeSnapshots
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := s.db.SQL().QueryContext(ctx, `
SELECT snapshot_json FROM agent_compose_snapshot
WHERE node_id = ? AND project = ?
ORDER BY captured_at DESC, digest DESC
LIMIT ?`, string(nodeID), project, limit)
	if err != nil {
		return nil, fmt.Errorf("state: list Compose snapshots: %w", err)
	}
	defer func() { _ = rows.Close() }()
	metas := make([]composeconfig.SnapshotMeta, 0, limit)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("state: scan Compose snapshot: %w", err)
		}
		var snapshot composeconfig.Snapshot
		if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
			return nil, fmt.Errorf("state: decode listed Compose snapshot: %w", err)
		}
		metas = append(metas, snapshot.Meta())
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("state: iterate Compose snapshots: %w", err)
	}
	return metas, nil
}

// ComposeProjectExists reports whether a project has at least one retained snapshot.
func (s *ComposeStore) ComposeProjectExists(ctx context.Context, nodeID domain.NodeID, project string) (bool, error) {
	var found int
	err := s.db.SQL().QueryRowContext(ctx,
		`SELECT 1 FROM agent_compose_snapshot WHERE node_id = ? AND project = ? LIMIT 1`,
		string(nodeID), project).Scan(&found)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("state: check Compose project history: %w", err)
	default:
		return true, nil
	}
}
