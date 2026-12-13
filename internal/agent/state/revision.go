package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/api/generated"
)

// RevisionStore persists the accepted Agent configuration revision.
//
// It implements config.Persister. The accepted revision lives in the Agent
// SQLite database, which docs/ARCHITECTURE.md names as the durable local source
// for it, so there is no second on-disk copy to drift from it.
//
// The write happens inside a synchronous=FULL transaction: SaveRevision returns
// only after the commit, which is what lets the caller publish the revision in
// memory.
type RevisionStore struct {
	db *DB
}

// NewRevisionStore binds a revision store to an open database.
func NewRevisionStore(db *DB) *RevisionStore {
	return &RevisionStore{db: db}
}

// LoadRevision implements config.Persister.
//
// A missing row returns config.ErrNoRevision, which the caller treats as "no
// server revision accepted yet", not as a failure.
func (s *RevisionStore) LoadRevision(ctx context.Context) (config.StoredRevision, error) {
	const query = `
SELECT revision, etag, COALESCE(generated_at, ''), accepted_at,
       heartbeat_interval_seconds, task_poll_interval_seconds,
       collection_interval_seconds, upload_interval_seconds,
       sampling_anomaly_seconds, sampling_severe_seconds,
       upload_anomaly_seconds, upload_severe_initial_seconds,
       critical_events_immediate, anomaly_policy,
       inventory_interval_seconds, systemd_interval_seconds, event_interval_seconds,
       health_interval_seconds, jitter_fraction,
       offline_retention_seconds, offline_buffer_max_bytes,
       max_log_lines_per_request, enabled_capabilities, enabled_categories
  FROM agent_config_revision
 WHERE singleton = 1`

	var (
		stored                  config.StoredRevision
		generatedAt             string
		acceptedAt              string
		criticalEventsImmediate int
		anomalyPolicy           string
		enabledCapabilities     string
		enabledCategories       string
	)

	err := s.db.sql.QueryRowContext(ctx, query).Scan(
		&stored.Revision,
		&stored.ETag,
		&generatedAt,
		&acceptedAt,
		&stored.HeartbeatIntervalSec,
		&stored.TaskPollIntervalSec,
		&stored.CollectionIntervalSec,
		&stored.UploadIntervalSec,
		&stored.SamplingAnomalySec,
		&stored.SamplingSevereSec,
		&stored.UploadAnomalySec,
		&stored.UploadSevereInitialSec,
		&criticalEventsImmediate,
		&anomalyPolicy,
		&stored.InventoryIntervalSec,
		&stored.SystemdIntervalSec,
		&stored.EventIntervalSec,
		&stored.HealthIntervalSec,
		&stored.JitterFraction,
		&stored.OfflineRetentionSec,
		&stored.OfflineBufferMaxBytes,
		&stored.MaxLogLinesPerRequest,
		&enabledCapabilities,
		&enabledCategories,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return config.StoredRevision{}, config.ErrNoRevision
	}
	if err != nil {
		return config.StoredRevision{}, fmt.Errorf("read accepted configuration revision: %w", err)
	}

	stored.AcceptedAt, err = ParseTime(acceptedAt)
	if err != nil {
		return config.StoredRevision{}, err
	}
	if generatedAt != "" {
		stored.GeneratedAt, err = ParseTime(generatedAt)
		if err != nil {
			return config.StoredRevision{}, err
		}
	}
	if err := json.Unmarshal([]byte(enabledCapabilities), &stored.EnabledCapabilities); err != nil {
		return config.StoredRevision{}, fmt.Errorf("decode enabled capabilities: %w", err)
	}
	if err := json.Unmarshal([]byte(enabledCategories), &stored.EnabledCategories); err != nil {
		return config.StoredRevision{}, fmt.Errorf("decode enabled categories: %w", err)
	}
	stored.CriticalEventsImmediate = criticalEventsImmediate != 0
	if anomalyPolicy != "" {
		if err := json.Unmarshal([]byte(anomalyPolicy), &stored.Anomaly); err != nil {
			return config.StoredRevision{}, fmt.Errorf("decode anomaly policy: %w", err)
		}
	}
	return stored, nil
}

// SaveRevision implements config.Persister.
//
// The row is written with a single upsert inside an explicit transaction. One
// statement already makes the write atomic in SQLite, but the explicit
// transaction keeps the durability boundary visible: the commit is the point at
// which the revision becomes durable.
func (s *RevisionStore) SaveRevision(ctx context.Context, revision config.StoredRevision) error {
	encodedCapabilities, err := json.Marshal(revision.EnabledCapabilities)
	if err != nil {
		return fmt.Errorf("encode enabled capabilities: %w", err)
	}
	encodedCategories, err := json.Marshal(revision.EnabledCategories)
	if err != nil {
		return fmt.Errorf("encode enabled categories: %w", err)
	}
	encodedAnomaly, err := json.Marshal(revision.Anomaly)
	if err != nil {
		return fmt.Errorf("encode anomaly policy: %w", err)
	}
	criticalEventsImmediate := 0
	if revision.CriticalEventsImmediate {
		criticalEventsImmediate = 1
	}

	generatedAt := ""
	if !revision.GeneratedAt.IsZero() {
		generatedAt = FormatTime(revision.GeneratedAt)
	}

	const statement = `
INSERT INTO agent_config_revision (
    singleton, revision, etag, generated_at, accepted_at,
    heartbeat_interval_seconds, task_poll_interval_seconds,
    collection_interval_seconds, upload_interval_seconds,
    sampling_anomaly_seconds, sampling_severe_seconds,
    upload_anomaly_seconds, upload_severe_initial_seconds,
    critical_events_immediate, anomaly_policy,
    inventory_interval_seconds, systemd_interval_seconds, event_interval_seconds,
    health_interval_seconds, jitter_fraction,
    offline_retention_seconds, offline_buffer_max_bytes,
    max_log_lines_per_request, enabled_capabilities, enabled_categories
  ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (singleton) DO UPDATE SET
    revision = excluded.revision,
    etag = excluded.etag,
    generated_at = excluded.generated_at,
    accepted_at = excluded.accepted_at,
    heartbeat_interval_seconds = excluded.heartbeat_interval_seconds,
    task_poll_interval_seconds = excluded.task_poll_interval_seconds,
    collection_interval_seconds = excluded.collection_interval_seconds,
    upload_interval_seconds = excluded.upload_interval_seconds,
    sampling_anomaly_seconds = excluded.sampling_anomaly_seconds,
    sampling_severe_seconds = excluded.sampling_severe_seconds,
    upload_anomaly_seconds = excluded.upload_anomaly_seconds,
    upload_severe_initial_seconds = excluded.upload_severe_initial_seconds,
    critical_events_immediate = excluded.critical_events_immediate,
    anomaly_policy = excluded.anomaly_policy,
    inventory_interval_seconds = excluded.inventory_interval_seconds,
    systemd_interval_seconds = excluded.systemd_interval_seconds,
    event_interval_seconds = excluded.event_interval_seconds,
    health_interval_seconds = excluded.health_interval_seconds,
    jitter_fraction = excluded.jitter_fraction,
    offline_retention_seconds = excluded.offline_retention_seconds,
    offline_buffer_max_bytes = excluded.offline_buffer_max_bytes,
    max_log_lines_per_request = excluded.max_log_lines_per_request,
    enabled_capabilities = excluded.enabled_capabilities,
    enabled_categories = excluded.enabled_categories`

	tx, err := s.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin configuration revision write: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, statement,
		revision.Revision,
		revision.ETag,
		nullIfEmpty(generatedAt),
		FormatTime(revision.AcceptedAt),
		revision.HeartbeatIntervalSec,
		revision.TaskPollIntervalSec,
		revision.CollectionIntervalSec,
		revision.UploadIntervalSec,
		revision.SamplingAnomalySec,
		revision.SamplingSevereSec,
		revision.UploadAnomalySec,
		revision.UploadSevereInitialSec,
		criticalEventsImmediate,
		string(encodedAnomaly),
		revision.InventoryIntervalSec,
		revision.SystemdIntervalSec,
		revision.EventIntervalSec,
		revision.HealthIntervalSec,
		revision.JitterFraction,
		revision.OfflineRetentionSec,
		revision.OfflineBufferMaxBytes,
		revision.MaxLogLinesPerRequest,
		string(encodedCapabilities),
		string(encodedCategories),
	); err != nil {
		return fmt.Errorf("write accepted configuration revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit accepted configuration revision: %w", err)
	}
	return nil
}

// nullIfEmpty maps an empty string to SQL NULL so an absent server generation
// time stays distinguishable from the zero instant.
func nullIfEmpty(value string) any {
	if value == "" {
		return nil
	}
	return value
}

// AgentIdentity is the locally remembered Agent identity reference.
//
// Only a reference is stored. The private key never lives in the database; key
// ownership belongs to #30, so this row points at the identity, it does not hold
// key material.
type AgentIdentity struct {
	AgentIdentityID      string
	NodeID               string
	KeyAlgorithm         generated.AgentKeyAlgorithm
	ServerURL            string
	PublicKeyFingerprint string
	MachineIDHash        string
	EnrolledAt           string
	UpdatedAt            string
}

// IdentityStore remembers the Agent's own identity reference.
type IdentityStore struct {
	db *DB
}

// NewIdentityStore binds an identity store to an open database.
func NewIdentityStore(db *DB) *IdentityStore {
	return &IdentityStore{db: db}
}

// Save records or replaces the identity reference.
func (s *IdentityStore) Save(ctx context.Context, identity AgentIdentity) error {
	if err := requireNonEmpty("agent_identity_id", identity.AgentIdentityID); err != nil {
		return err
	}
	if err := requireNonEmpty("node_id", identity.NodeID); err != nil {
		return err
	}
	if err := requireNonEmpty("key_algorithm", string(identity.KeyAlgorithm)); err != nil {
		return err
	}

	const statement = `
INSERT INTO agent_identity (
    singleton, agent_identity_id, node_id, key_algorithm, server_url,
    public_key_fingerprint, machine_id_hash, enrolled_at, updated_at
) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (singleton) DO UPDATE SET
    agent_identity_id = excluded.agent_identity_id,
    node_id = excluded.node_id,
    key_algorithm = excluded.key_algorithm,
    server_url = excluded.server_url,
    public_key_fingerprint = excluded.public_key_fingerprint,
    machine_id_hash = excluded.machine_id_hash,
    enrolled_at = excluded.enrolled_at,
    updated_at = excluded.updated_at`

	if _, err := s.db.sql.ExecContext(ctx, statement,
		identity.AgentIdentityID,
		identity.NodeID,
		string(identity.KeyAlgorithm),
		identity.ServerURL,
		identity.PublicKeyFingerprint,
		identity.MachineIDHash,
		identity.EnrolledAt,
		identity.UpdatedAt,
	); err != nil {
		return fmt.Errorf("write agent identity reference: %w", err)
	}
	return nil
}

// Load returns the stored identity reference, or ErrNoIdentity when the Agent is
// not enrolled yet.
func (s *IdentityStore) Load(ctx context.Context) (AgentIdentity, error) {
	const query = `
SELECT agent_identity_id, node_id, key_algorithm, server_url,
       public_key_fingerprint, machine_id_hash, enrolled_at, updated_at
  FROM agent_identity
 WHERE singleton = 1`

	var (
		identity  AgentIdentity
		algorithm string
	)
	err := s.db.sql.QueryRowContext(ctx, query).Scan(
		&identity.AgentIdentityID,
		&identity.NodeID,
		&algorithm,
		&identity.ServerURL,
		&identity.PublicKeyFingerprint,
		&identity.MachineIDHash,
		&identity.EnrolledAt,
		&identity.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentIdentity{}, ErrNoIdentity
	}
	if err != nil {
		return AgentIdentity{}, fmt.Errorf("read agent identity reference: %w", err)
	}
	identity.KeyAlgorithm = generated.AgentKeyAlgorithm(algorithm)
	return identity, nil
}

// ErrNoIdentity reports that the Agent has not been enrolled yet.
var ErrNoIdentity = errors.New("agent identity reference is not stored")
