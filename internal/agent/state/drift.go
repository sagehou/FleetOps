package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/drift"
)

// DriftStore is the Agent's durable configuration-drift baseline.
//
// It implements drift.Store. The baseline and a pending episode live in the Agent's own SQLite
// database (0700 directory, 0600 file), so a restart keeps both "what was confirmed" and "what is
// already being announced". The Control Plane never reads this store: only the resulting events
// leave the node.
type DriftStore struct {
	db *DB
}

var _ drift.Store = (*DriftStore)(nil)

// NewDriftStore binds the store to an open agent database.
func NewDriftStore(db *DB) (*DriftStore, error) {
	if db == nil {
		return nil, errors.New("state: database is required")
	}
	return &DriftStore{db: db}, nil
}

// LoadFingerprints returns every confirmed baseline keyed by drift.StorageKey.
func (d *DriftStore) LoadFingerprints(ctx context.Context) (map[string]drift.Fingerprint, error) {
	rows, err := d.db.SQL().QueryContext(ctx,
		`SELECT kind, resource_key, fingerprint_json FROM agent_drift_baseline`)
	if err != nil {
		return nil, fmt.Errorf("read drift baselines: %w", err)
	}
	defer func() { _ = rows.Close() }()

	baselines := make(map[string]drift.Fingerprint)
	for rows.Next() {
		var (
			kind string
			key  string
			raw  string
		)
		if err := rows.Scan(&kind, &key, &raw); err != nil {
			return nil, fmt.Errorf("scan drift baseline: %w", err)
		}
		var fingerprint drift.Fingerprint
		if err := json.Unmarshal([]byte(raw), &fingerprint); err != nil {
			return nil, fmt.Errorf("decode drift baseline %q: %w", key, err)
		}
		if fingerprint.Kind != drift.Kind(kind) || fingerprint.Key != key {
			return nil, fmt.Errorf("drift baseline %q does not match its stored identity", key)
		}
		baselines[fingerprint.KeyOf()] = fingerprint
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate drift baselines: %w", err)
	}
	return baselines, nil
}

// SaveFingerprint stores or replaces one baseline.
func (d *DriftStore) SaveFingerprint(ctx context.Context, fingerprint drift.Fingerprint) error {
	if !fingerprint.Kind.Valid() || fingerprint.Key == "" || fingerprint.Version == "" {
		return errors.New("state: a complete drift fingerprint is required")
	}
	encoded, err := json.Marshal(fingerprint)
	if err != nil {
		return fmt.Errorf("encode drift baseline: %w", err)
	}
	_, err = d.db.SQL().ExecContext(ctx, `
INSERT INTO agent_drift_baseline (kind, resource_key, digest, updated_at, fingerprint_json)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (kind, resource_key) DO UPDATE SET
    digest = excluded.digest,
    updated_at = excluded.updated_at,
    fingerprint_json = excluded.fingerprint_json`,
		string(fingerprint.Kind), fingerprint.Key, fingerprint.Digest,
		FormatTime(time.Now().UTC()), string(encoded))
	if err != nil {
		return fmt.Errorf("store drift baseline %q: %w", fingerprint.Key, err)
	}
	return nil
}

// DeleteFingerprint removes one baseline by storage key.
func (d *DriftStore) DeleteFingerprint(ctx context.Context, storageKey string) error {
	kind, key, err := splitStorageKey(storageKey)
	if err != nil {
		return err
	}
	if _, err := d.db.SQL().ExecContext(ctx,
		`DELETE FROM agent_drift_baseline WHERE kind = ? AND resource_key = ?`, kind, key); err != nil {
		return fmt.Errorf("delete drift baseline %q: %w", key, err)
	}
	return nil
}

// LoadPending returns every pending episode keyed by drift.StorageKey.
func (d *DriftStore) LoadPending(ctx context.Context) (map[string]drift.Pending, error) {
	rows, err := d.db.SQL().QueryContext(ctx,
		`SELECT pending_json FROM agent_drift_pending`)
	if err != nil {
		return nil, fmt.Errorf("read pending drift: %w", err)
	}
	defer func() { _ = rows.Close() }()

	pending := make(map[string]drift.Pending)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan pending drift: %w", err)
		}
		var episode drift.Pending
		if err := json.Unmarshal([]byte(raw), &episode); err != nil {
			return nil, fmt.Errorf("decode pending drift: %w", err)
		}
		if episode.Change.Key == "" || !episode.Change.Kind.Valid() {
			return nil, errors.New("state: a stored drift episode has no identity")
		}
		pending[drift.StorageKey(episode.Change.Kind, episode.Change.Key)] = episode
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending drift: %w", err)
	}
	return pending, nil
}

// SavePending stores or replaces one episode.
func (d *DriftStore) SavePending(ctx context.Context, pending drift.Pending) error {
	if pending.Change.Key == "" || !pending.Change.Kind.Valid() {
		return errors.New("state: a pending drift episode needs a resource identity")
	}
	encoded, err := json.Marshal(pending)
	if err != nil {
		return fmt.Errorf("encode pending drift: %w", err)
	}
	alerted := 0
	if pending.Alerted {
		alerted = 1
	}
	_, err = d.db.SQL().ExecContext(ctx, `
INSERT INTO agent_drift_pending (
    kind, resource_key, diff_digest, first_seen, last_seen, alerted, pending_json
) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (kind, resource_key) DO UPDATE SET
    diff_digest = excluded.diff_digest,
    first_seen = excluded.first_seen,
    last_seen = excluded.last_seen,
    alerted = excluded.alerted,
    pending_json = excluded.pending_json`,
		string(pending.Change.Kind), pending.Change.Key, pending.Change.DiffDigest,
		FormatTime(pending.FirstSeen), FormatTime(pending.LastSeen), alerted, string(encoded))
	if err != nil {
		return fmt.Errorf("store pending drift %q: %w", pending.Change.Key, err)
	}
	return nil
}

// DeletePending removes one episode by storage key.
func (d *DriftStore) DeletePending(ctx context.Context, storageKey string) error {
	kind, key, err := splitStorageKey(storageKey)
	if err != nil {
		return err
	}
	if _, err := d.db.SQL().ExecContext(ctx,
		`DELETE FROM agent_drift_pending WHERE kind = ? AND resource_key = ?`, kind, key); err != nil {
		return fmt.Errorf("delete pending drift %q: %w", key, err)
	}
	return nil
}

// KindInitialized reports whether the first complete observation of a kind was recorded.
func (d *DriftStore) KindInitialized(ctx context.Context, kind drift.Kind) (bool, error) {
	if !kind.Valid() {
		return false, fmt.Errorf("state: undeclared drift kind %q", kind)
	}
	var found int
	err := d.db.SQL().QueryRowContext(ctx,
		`SELECT 1 FROM agent_drift_kind WHERE kind = ?`, string(kind)).Scan(&found)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("read drift kind state: %w", err)
	default:
		return true, nil
	}
}

// MarkKindInitialized records the first complete observation of a kind.
func (d *DriftStore) MarkKindInitialized(ctx context.Context, kind drift.Kind, at time.Time) error {
	if !kind.Valid() {
		return fmt.Errorf("state: undeclared drift kind %q", kind)
	}
	if _, err := d.db.SQL().ExecContext(ctx, `
INSERT INTO agent_drift_kind (kind, initialized_at) VALUES (?, ?)
ON CONFLICT (kind) DO NOTHING`, string(kind), FormatTime(at)); err != nil {
		return fmt.Errorf("mark drift kind initialised: %w", err)
	}
	return nil
}

// splitStorageKey decodes drift.StorageKey without trusting the caller's separator.
func splitStorageKey(storageKey string) (drift.Kind, string, error) {
	index := strings.IndexByte(storageKey, 0)
	if index < 0 {
		return "", "", errors.New("state: drift storage key is malformed")
	}
	kind, err := drift.ParseKind(storageKey[:index])
	if err != nil {
		return "", "", err
	}
	key := storageKey[index+1:]
	if key == "" {
		return "", "", errors.New("state: drift storage key has no resource key")
	}
	return kind, key, nil
}
