package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// telemetryRepo implements the ingestion half of the telemetry tables.
//
// The central rule is that every apply method is a single transaction and answers a
// duplicate with the same acknowledgement as the original. An Agent deletes local data on
// that acknowledgement, so returning an error for a replay would leave it retrying forever,
// and applying the replay twice would corrupt counts.
type telemetryRepo struct {
	r *repos
}

var _ persistence.TelemetryRepository = (*telemetryRepo)(nil)

// AgentBinding reads the node and lifecycle state behind an Agent identity.
func (t *telemetryRepo) AgentBinding(ctx context.Context, agentID domain.AgentIdentityID) (persistence.AgentBinding, error) {
	if agentID == "" {
		return persistence.AgentBinding{}, fmt.Errorf("%w: agent id is required", persistence.ErrInvalidRecord)
	}
	const query = `SELECT id, node_id, status FROM agent_identities WHERE id = ?`
	var binding persistence.AgentBinding
	if err := t.r.read().QueryRowContext(ctx, query, agentID).Scan(
		&binding.AgentID, &binding.NodeID, &binding.Status,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.AgentBinding{}, persistence.ErrNotFound
		}
		return persistence.AgentBinding{}, fmt.Errorf("read agent binding: %w", err)
	}
	return binding, nil
}

// RecordHeartbeat stores one heartbeat and, when the previous state was offline, the
// recovery event in the same transaction.
//
// The liveness instant is receivedAt, not heartbeat.SentAt. An Agent clock can be wrong, and
// letting it drive "time since last seen" would let a skewed or malicious Agent postpone its
// own offline classification. The reported instant is preserved in agent_heartbeats.
func (t *telemetryRepo) RecordHeartbeat(ctx context.Context, heartbeat domain.Heartbeat, receivedAt domain.Timestamp, recovery *domain.Event) (persistence.HeartbeatRecord, error) {
	if err := heartbeat.Validate(); err != nil {
		return persistence.HeartbeatRecord{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if receivedAt.IsZero() {
		return persistence.HeartbeatRecord{}, fmt.Errorf("%w: received_at is required", persistence.ErrInvalidRecord)
	}

	var record persistence.HeartbeatRecord
	err := t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `
INSERT INTO agent_heartbeats (agent_id, sent_at, received_at)
VALUES (?, ?, ?)
ON CONFLICT (agent_id, sent_at) DO NOTHING`,
			heartbeat.AgentID, formatTime(heartbeat.SentAt), formatTime(receivedAt))
		if err != nil {
			return fmt.Errorf("record heartbeat: %w", err)
		}
		inserted, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count recorded heartbeat: %w", err)
		}

		nodeID, err := agentNodeID(ctx, tx, heartbeat.AgentID)
		if err != nil {
			return err
		}
		previous, err := connectivityState(ctx, tx, nodeID)
		if err != nil {
			return err
		}
		if inserted == 0 {
			record = persistence.HeartbeatRecord{Duplicate: true, Previous: previous, Current: previous}
			return nil
		}

		if _, err := tx.ExecContext(ctx, `
UPDATE nodes
   SET last_heartbeat_at = ?, updated_at = ?
 WHERE id = ?`, formatTime(receivedAt), formatTime(receivedAt), nodeID); err != nil {
			return fmt.Errorf("update node liveness: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE agent_identities
   SET last_seen_at = ?, updated_at = ?
 WHERE id = ?`, formatTime(receivedAt), formatTime(receivedAt), heartbeat.AgentID); err != nil {
			return fmt.Errorf("update agent last seen: %w", err)
		}
		if heartbeat.AgentVersion != "" {
			if _, err := tx.ExecContext(ctx,
				`UPDATE agent_identities SET agent_version = ? WHERE id = ?`,
				heartbeat.AgentVersion, heartbeat.AgentID); err != nil {
				return fmt.Errorf("update agent version: %w", err)
			}
		}
		if heartbeat.ClockSync != nil {
			if _, err := tx.ExecContext(ctx, `
UPDATE nodes
   SET clock_synchronized = ?, clock_offset_seconds = ?, clock_confidence = ?
 WHERE id = ?`,
				boolToInt(heartbeat.ClockSync.Synchronized),
				heartbeat.ClockSync.OffsetSeconds,
				heartbeat.ClockSync.Confidence,
				nodeID); err != nil {
				return fmt.Errorf("update node clock state: %w", err)
			}
		}

		// A first heartbeat starts online, and a later one keeps the instant the current
		// online period began. Resetting `since` on every heartbeat would erase the only
		// evidence of how long the Agent has been reachable.
		if _, err := tx.ExecContext(ctx, `
INSERT INTO node_connectivity (node_id, state, since, last_heartbeat_at, updated_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (node_id) DO UPDATE SET
    state = excluded.state,
    since = CASE WHEN node_connectivity.state = excluded.state
                 THEN node_connectivity.since ELSE excluded.since END,
    last_heartbeat_at = excluded.last_heartbeat_at,
    updated_at = excluded.updated_at`,
			nodeID, string(domain.ConnectivityOnline), formatTime(receivedAt),
			formatTime(receivedAt), formatTime(receivedAt)); err != nil {
			return fmt.Errorf("update connectivity: %w", err)
		}

		record = persistence.HeartbeatRecord{
			Previous: previous,
			Current:  domain.ConnectivityOnline,
		}
		if domain.RecordsRecovery(previous) && recovery != nil {
			event := *recovery
			if event.NodeID == nil {
				event.NodeID = &nodeID
			}
			if _, err := insertEvent(ctx, tx, event, receivedAt, heartbeat.AgentID); err != nil {
				return err
			}
			record.Recovered = true
		}
		return nil
	})
	if err != nil {
		return persistence.HeartbeatRecord{}, err
	}
	return record, nil
}

// HeartbeatStates returns every node that has liveness bookkeeping.
func (t *telemetryRepo) HeartbeatStates(ctx context.Context) ([]persistence.HeartbeatState, error) {
	rows, err := t.r.read().QueryContext(ctx, `
SELECT node_id, last_heartbeat_at, state, since
  FROM node_connectivity
 ORDER BY node_id`)
	if err != nil {
		return nil, fmt.Errorf("read heartbeat states: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var states []persistence.HeartbeatState
	for rows.Next() {
		var (
			state     persistence.HeartbeatState
			lastSeen  sql.NullString
			stateName string
			since     string
		)
		if err := rows.Scan(&state.NodeID, &lastSeen, &stateName, &since); err != nil {
			return nil, fmt.Errorf("scan heartbeat state: %w", err)
		}
		state.State = domain.ConnectivityState(stateName)
		if !state.State.IsKnown() {
			return nil, fmt.Errorf("%w: undeclared connectivity state %q", persistence.ErrCorrupt, stateName)
		}
		instant, err := parseTimePtr(lastSeen)
		if err != nil {
			return nil, err
		}
		state.LastHeartbeatAt = instant
		if state.Since, err = parseTime(since); err != nil {
			return nil, err
		}
		states = append(states, state)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate heartbeat states: %w", err)
	}
	return states, nil
}

// ApplyConnectivityTransition applies one transition with a compare-and-set on the stored
// state and heartbeat evidence, then records the event in the same transaction.
//
// Comparing only the state would lose a race with a heartbeat: a sweep could read "online,
// last seen 16 minutes ago", a fresh heartbeat could arrive, and the stale update would still
// match state=online and mark a reporting node unstable. Including last_heartbeat_at makes
// the stale write match zero rows, so the next sweep classifies from the new evidence.
func (t *telemetryRepo) ApplyConnectivityTransition(ctx context.Context, transition domain.ConnectivityTransition, event *domain.Event) (bool, error) {
	if transition.NodeID == "" {
		return false, fmt.Errorf("%w: node id is required", persistence.ErrInvalidRecord)
	}
	if !transition.From.IsKnown() || !transition.To.IsKnown() {
		return false, fmt.Errorf("%w: undeclared connectivity state", persistence.ErrInvalidRecord)
	}
	if transition.From == transition.To {
		return false, fmt.Errorf("%w: connectivity transition must change state", persistence.ErrInvalidRecord)
	}
	if transition.At.IsZero() {
		return false, fmt.Errorf("%w: transition instant is required", persistence.ErrInvalidRecord)
	}
	if transition.LastHeartbeatAt == nil || transition.LastHeartbeatAt.IsZero() {
		return false, fmt.Errorf("%w: transition heartbeat evidence is required", persistence.ErrInvalidRecord)
	}

	var applied bool
	err := t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `
UPDATE node_connectivity
   SET state = ?, since = ?, updated_at = ?
 WHERE node_id = ? AND state = ? AND last_heartbeat_at = ?`,
			string(transition.To), formatTime(transition.At), formatTime(transition.At),
			transition.NodeID, string(transition.From),
			formatTime(*transition.LastHeartbeatAt))
		if err != nil {
			return fmt.Errorf("apply connectivity transition: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count connectivity transition: %w", err)
		}
		if affected == 0 {
			return nil
		}
		applied = true
		if event != nil {
			record := *event
			if record.NodeID == nil {
				record.NodeID = &transition.NodeID
			}
			if _, err := insertEvent(ctx, tx, record, transition.At, ""); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return applied, nil
}

// ApplyMetricBatch stores one batch and its samples atomically.
func (t *telemetryRepo) ApplyMetricBatch(ctx context.Context, batch domain.MetricBatch, receivedAt domain.Timestamp) (persistence.MetricBatchResult, error) {
	if err := batch.Validate(0); err != nil {
		return persistence.MetricBatchResult{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if receivedAt.IsZero() {
		return persistence.MetricBatchResult{}, fmt.Errorf("%w: received_at is required", persistence.ErrInvalidRecord)
	}

	var result persistence.MetricBatchResult
	err := t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		var (
			existingAgent string
			existingNode  string
			existingCount int
		)
		err := tx.QueryRowContext(ctx, `
SELECT agent_id, node_id, sample_count FROM metric_batches WHERE batch_id = ?`,
			batch.BatchID).Scan(&existingAgent, &existingNode, &existingCount)
		switch {
		case err == nil:
			if existingAgent != batch.AgentID || existingNode != batch.NodeID {
				return fmt.Errorf("%w: batch id %s is already owned by another Agent or node",
					persistence.ErrConflict, batch.BatchID)
			}
			result = persistence.MetricBatchResult{Duplicate: true, AcceptedSamples: existingCount}
			return nil
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("read metric batch: %w", err)
		}

		if _, err := tx.ExecContext(ctx, `
INSERT INTO metric_batches (batch_id, node_id, agent_id, tier, config_revision, sample_count, received_at)
VALUES (?, ?, ?, ?, ?, 0, ?)`,
			batch.BatchID, batch.NodeID, batch.AgentID, string(batch.Tier),
			batch.ConfigRevision, formatTime(receivedAt)); err != nil {
			return fmt.Errorf("record metric batch: %w", err)
		}

		sampleStatement := prepareTelemetryStatement(ctx, tx, `
INSERT INTO metric_samples (
    agent_id, sample_id, batch_id, node_id, series_key, kind, category, unit,
    value, state_value, labels, sampled_at, received_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (agent_id, sample_id) DO NOTHING`)
		if sampleStatement != nil {
			defer func() { _ = sampleStatement.Close() }()
		}
		inserted := 0
		for _, sample := range batch.Samples {
			category := sample.Category
			if category == "" {
				// The contract leaves category optional; an unclassified sample is basic,
				// not a reason to reject an otherwise valid batch.
				category = contract.MetricCategoryBasic
			}
			labels, err := marshalJSON(sample.Labels, "{}")
			if err != nil {
				return err
			}
			insert, err := execTelemetryStatement(ctx, tx, sampleStatement, `
INSERT INTO metric_samples (
    agent_id, sample_id, batch_id, node_id, series_key, kind, category, unit,
    value, state_value, labels, sampled_at, received_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (agent_id, sample_id) DO NOTHING`,
				batch.AgentID, sample.SampleID, batch.BatchID, batch.NodeID,
				sample.SeriesKey, string(sample.Kind), string(category), string(sample.Unit),
				sample.Value, sample.StateValue, labels,
				formatTime(sample.SampledAt), formatTime(receivedAt))
			if err != nil {
				return fmt.Errorf("record metric sample %s: %w", sample.SampleID, err)
			}
			affected, err := insert.RowsAffected()
			if err != nil {
				return fmt.Errorf("count metric sample %s: %w", sample.SampleID, err)
			}
			inserted += int(affected)
		}

		aggregateStatement := prepareTelemetryStatement(ctx, tx, `
INSERT INTO metric_aggregates (
    batch_id, node_id, agent_id, series_key, labels, kind, unit,
    window_start, window_end, sample_count, min, max, avg, last,
    delta, rate_per_second, state_value, transitions, received_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (batch_id, series_key, labels, window_start, window_end) DO NOTHING`)
		if aggregateStatement != nil {
			defer func() { _ = aggregateStatement.Close() }()
		}
		aggregates := 0
		for _, aggregate := range batch.Aggregates {
			stateValue := aggregate.StateValue
			labels, err := marshalJSON(aggregate.Labels, "{}")
			if err != nil {
				return err
			}
			insert, err := execTelemetryStatement(ctx, tx, aggregateStatement, `
INSERT INTO metric_aggregates (
    batch_id, node_id, agent_id, series_key, labels, kind, unit,
    window_start, window_end, sample_count, min, max, avg, last,
    delta, rate_per_second, state_value, transitions, received_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (batch_id, series_key, labels, window_start, window_end) DO NOTHING`,
				batch.BatchID, batch.NodeID, batch.AgentID, aggregate.SeriesKey,
				labels, string(aggregate.Kind), string(aggregate.Unit),
				formatTime(aggregate.WindowStart), formatTime(aggregate.WindowEnd),
				aggregate.SampleCount, aggregate.Min, aggregate.Max, aggregate.Avg,
				aggregate.Last, aggregate.Delta, aggregate.RatePerSecond,
				stateValue, aggregate.Transitions, formatTime(receivedAt))
			if err != nil {
				return fmt.Errorf("record metric aggregate %s: %w", aggregate.SeriesKey, err)
			}
			affected, err := insert.RowsAffected()
			if err != nil {
				return fmt.Errorf("count metric aggregate %s: %w", aggregate.SeriesKey, err)
			}
			aggregates += int(affected)
		}

		// The stored count is what a replay is acknowledged with, so it must describe rows
		// that exist, not rows that were offered.
		if _, err := tx.ExecContext(ctx,
			`UPDATE metric_batches SET sample_count = ? WHERE batch_id = ?`,
			inserted, batch.BatchID); err != nil {
			return fmt.Errorf("finalise metric batch count: %w", err)
		}
		result = persistence.MetricBatchResult{
			AcceptedSamples:    inserted,
			RejectedSamples:    len(batch.Samples) - inserted,
			AcceptedAggregates: aggregates,
		}
		return nil
	})
	if err != nil {
		return persistence.MetricBatchResult{}, err
	}
	return result, nil
}

// ApplyEventReport stores one event report and deduplicates events by id.
func (t *telemetryRepo) ApplyEventReport(ctx context.Context, report domain.EventReport, receivedAt domain.Timestamp) (persistence.EventReportResult, error) {
	if err := report.Validate(); err != nil {
		return persistence.EventReportResult{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if receivedAt.IsZero() {
		return persistence.EventReportResult{}, fmt.Errorf("%w: received_at is required", persistence.ErrInvalidRecord)
	}

	var result persistence.EventReportResult
	err := t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		var (
			existingAgent string
			existingNode  string
		)
		err := tx.QueryRowContext(ctx, `
SELECT agent_id, node_id FROM event_batches WHERE batch_id = ?`,
			report.BatchID).Scan(&existingAgent, &existingNode)
		switch {
		case err == nil:
			if existingAgent != report.AgentID || existingNode != report.NodeID {
				return fmt.Errorf("%w: event batch id %s is already owned by another Agent or node",
					persistence.ErrConflict, report.BatchID)
			}
			result = persistence.EventReportResult{
				Duplicate:        true,
				AcceptedEventIDs: eventIDs(report.Events),
				Duplicates:       len(report.Events),
			}
			return nil
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("read event batch: %w", err)
		}

		if _, err := tx.ExecContext(ctx, `
INSERT INTO event_batches (batch_id, node_id, agent_id, event_count, received_at)
VALUES (?, ?, ?, 0, ?)`,
			report.BatchID, report.NodeID, report.AgentID, formatTime(receivedAt)); err != nil {
			return fmt.Errorf("record event batch: %w", err)
		}

		inserted := 0
		for _, event := range report.Events {
			// The report's node is authoritative for an Agent event that omits its own
			// node id. Without this default the row would be unreadable through a
			// node-scoped query, which is how a valid report would disappear from views.
			// The default is applied before the insert so the drift projection sees the
			// same node the event row was written with.
			if event.NodeID == nil {
				nodeID := report.NodeID
				event.NodeID = &nodeID
			}
			stored, err := insertEvent(ctx, tx, event, receivedAt, report.AgentID)
			if err != nil {
				return err
			}
			if stored {
				// Each projection is written in the same transaction as its event, so a
				// stored event always has a current-state row and a replayed event cannot
				// advance an episode twice or create a second snapshot. Each projection
				// ignores event types it does not own.
				if err := applyDriftProjection(ctx, tx, event, receivedAt); err != nil {
					return err
				}
				if err := applyPackageUpdateProjection(ctx, tx, event, receivedAt); err != nil {
					return err
				}
				if err := applyWatchtowerProjection(ctx, t.r, tx, event, receivedAt); err != nil {
					return err
				}
				inserted++
			}
		}
		// Events are globally unique and keep the batch they first arrived in, so a duplicate
		// event id does not move between batches. The count therefore describes rows this
		// batch actually created.
		if _, err := tx.ExecContext(ctx,
			`UPDATE event_batches SET event_count = ? WHERE batch_id = ?`,
			inserted, report.BatchID); err != nil {
			return fmt.Errorf("finalise event batch count: %w", err)
		}
		result = persistence.EventReportResult{
			AcceptedEventIDs: eventIDs(report.Events),
			Duplicates:       len(report.Events) - inserted,
		}
		return nil
	})
	if err != nil {
		return persistence.EventReportResult{}, err
	}
	return result, nil
}

// ApplyInventoryReport stores one inventory snapshot and its resources.
func (t *telemetryRepo) ApplyInventoryReport(ctx context.Context, report domain.InventoryReport,
	receivedAt domain.Timestamp, policy domain.RelationshipPolicy) (persistence.InventoryReportResult, error) {
	if err := report.Validate(0); err != nil {
		return persistence.InventoryReportResult{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if receivedAt.IsZero() {
		return persistence.InventoryReportResult{}, fmt.Errorf("%w: received_at is required", persistence.ErrInvalidRecord)
	}
	if _, err := policy.Normalized(); err != nil {
		return persistence.InventoryReportResult{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}

	var result persistence.InventoryReportResult
	err := t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		var (
			existingAgent string
			existingNode  string
			existingCount int
		)
		err := tx.QueryRowContext(ctx, `
SELECT agent_id, node_id, resource_count FROM inventory_snapshots WHERE batch_id = ?`,
			report.BatchID).Scan(&existingAgent, &existingNode, &existingCount)
		switch {
		case err == nil:
			if existingAgent != report.AgentID || existingNode != report.NodeID {
				return fmt.Errorf("%w: inventory batch id %s is already owned by another Agent or node",
					persistence.ErrConflict, report.BatchID)
			}
			result = persistence.InventoryReportResult{Duplicate: true, Applied: true, Resources: existingCount}
			return nil
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("read inventory snapshot: %w", err)
		}

		var newest sql.NullString
		if err := tx.QueryRowContext(ctx,
			`SELECT MAX(collected_at) FROM inventory_snapshots WHERE node_id = ?`,
			report.NodeID).Scan(&newest); err != nil {
			return fmt.Errorf("read newest inventory snapshot: %w", err)
		}
		applied := !newest.Valid || formatTime(report.CollectedAt) >= newest.String

		if _, err := tx.ExecContext(ctx, `
INSERT INTO inventory_snapshots (
    batch_id, node_id, agent_id, collected_at, received_at, incomplete, resource_count
) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			report.BatchID, report.NodeID, report.AgentID,
			formatTime(report.CollectedAt), formatTime(receivedAt),
			boolToInt(report.Incomplete), len(report.Resources)); err != nil {
			return fmt.Errorf("record inventory snapshot: %w", err)
		}

		for _, resource := range report.Resources {
			nodeID := resource.NodeID
			if nodeID == nil {
				owner := report.NodeID
				nodeID = &owner
			}
			source := resource.Provenance.Source
			if source == "" {
				source = contract.RelationshipSourceAgentDiscovery
			}
			observedAt := resource.Provenance.ObservedAt
			if observedAt.IsZero() {
				observedAt = report.CollectedAt
			}
			visibility := resource.Visibility
			if visibility == "" {
				visibility = contract.ResourceVisibilityActive
			}
			discoveryState := resource.DiscoveryState
			if _, err := contract.ParseDiscoveryState(string(discoveryState)); err != nil {
				// An empty value means the Agent reported no state, which is `discovered`:
				// nothing has been decided about a resource that was just observed. An
				// undeclared value is a validation failure the service rejects earlier.
				discoveryState = contract.DiscoveryStateDiscovered
			}
			if _, err := tx.ExecContext(ctx, `
INSERT INTO resources (
    id, kind, node_id, display_name, visibility, discovery_state, provenance_source,
    provenance_observed_at, provenance_confidence, snapshot_batch_id, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (id) DO UPDATE SET
    kind = excluded.kind,
    node_id = excluded.node_id,
    display_name = excluded.display_name,
    visibility = excluded.visibility,
    discovery_state = excluded.discovery_state,
    provenance_source = excluded.provenance_source,
    provenance_observed_at = excluded.provenance_observed_at,
    provenance_confidence = excluded.provenance_confidence,
    snapshot_batch_id = excluded.snapshot_batch_id,
    updated_at = excluded.updated_at
 WHERE (
        (CASE excluded.provenance_source
            WHEN 'admin' THEN 3 WHEN 'operation_executor' THEN 2 ELSE 1 END)
        >
        (CASE resources.provenance_source
            WHEN 'admin' THEN 3 WHEN 'operation_executor' THEN 2 ELSE 1 END)
        OR (
            excluded.provenance_source = resources.provenance_source
            AND excluded.provenance_observed_at >= resources.provenance_observed_at
        )
       )`,
				resource.ID, string(resource.Kind), nullableStringPtr(nodeID),
				resource.DisplayName, string(visibility), string(discoveryState), string(source),
				formatTime(observedAt), resource.Provenance.Confidence,
				report.BatchID, formatTime(receivedAt)); err != nil {
				return fmt.Errorf("record resource %s: %w", resource.ID, err)
			}
		}

		// Relationships are applied only from the newest snapshot: a late report is history and
		// must not reopen, refresh or age an edge that a newer snapshot already describes. A
		// conflict keeps the effective edge and records the challenger instead of applying it.
		seenRelationships := make(map[domain.RelationshipKey]struct{}, len(report.Relationships))
		if applied {
			for _, observation := range report.Relationships {
				key := domain.RelationshipKey{From: observation.FromResourceID,
					To: observation.ToResourceID, Type: observation.Type}
				seenRelationships[key] = struct{}{}
				_, conflict, changed, applyErr := applyRelationshipObservationTx(
					ctx, tx, observation, receivedAt)
				if applyErr != nil {
					return fmt.Errorf("apply relationship %s -[%s]-> %s: %w",
						observation.FromResourceID, observation.Type,
						observation.ToResourceID, applyErr)
				}
				if changed {
					result.Relationships++
				}
				if conflict != nil {
					result.Conflicts++
				}
			}
		}

		// Collector availability is stored per (node, collector) and ordered by the Agent's own
		// collection instant, so a late snapshot cannot overwrite a newer observation. The rows
		// are what let an operator see "Docker is not installed" instead of inferring an empty
		// host from an empty container list.
		for _, collector := range report.Collectors {
			observedAt := collector.ObservedAt
			if observedAt.IsZero() {
				observedAt = report.CollectedAt
			}
			if _, err := tx.ExecContext(ctx, `
INSERT INTO collector_status (
    node_id, collector, state, server_version, api_version, os_type, architecture,
    observed_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (node_id, collector) DO UPDATE SET
    state = excluded.state,
    server_version = excluded.server_version,
    api_version = excluded.api_version,
    os_type = excluded.os_type,
    architecture = excluded.architecture,
    observed_at = excluded.observed_at,
    updated_at = excluded.updated_at
 WHERE excluded.observed_at >= collector_status.observed_at`,
				report.NodeID, collector.Collector, collector.State,
				collector.ServerVersion, collector.APIVersion, collector.OSType,
				collector.Architecture, formatTime(observedAt), formatTime(receivedAt)); err != nil {
				return fmt.Errorf("record collector %s: %w", collector.Collector, err)
			}
		}

		// Missing detection is per collector, not per snapshot. A resource is eligible only
		// when the collector that owns its kind actually ran and reported `available`; an
		// unconfigured, unavailable or failed collector contributes no status (or a non-available
		// one) and therefore cannot delete or age its own resources. Resource tombstones use
		// this evidence even when another collector failed, because the complete collector's
		// list is still authoritative for its kinds.
		//
		// Relationship aging stays behind the snapshot-level `Incomplete` guard as well: the
		// Agent truncates the relationship list as a whole, and a truncated list cannot be used
		// to infer that an omitted edge is gone. A late snapshot is never evidence.
		completeCollectors := domain.CompleteCollectors(report.Collectors)
		if applied {
			removedResources, tombstoneErr := tombstoneMissingResourcesTx(
				ctx, tx, report, receivedAt, completeCollectors)
			if tombstoneErr != nil {
				return tombstoneErr
			}
			result.RemovedResources = removedResources
			if !report.Incomplete {
				removedEdges, ageErr := ageMissingRelationshipsTx(ctx, tx, report.NodeID,
					seenRelationships, receivedAt, policy, completeCollectors)
				if ageErr != nil {
					return ageErr
				}
				result.RemovedRelationships = removedEdges
			}
		}

		// Reported platform and clock state describe the snapshot's collection instant. A
		// late snapshot is kept as history, but it must not overwrite a newer observation.
		if applied && (report.Platform.OS != "" || report.Platform.OSVersion != "" ||
			report.Platform.Kernel != "" || report.Platform.Architecture != "" ||
			report.Platform.MachineIDHash != "" || report.Platform.Virtualization != "") {
			if _, err := tx.ExecContext(ctx, `
UPDATE nodes
   SET platform_os = ?, platform_os_version = ?, platform_kernel = ?,
       platform_arch = ?, platform_machine_id_hash = ?, platform_virtualization = ?,
       updated_at = ?
 WHERE id = ?`,
				report.Platform.OS, report.Platform.OSVersion, report.Platform.Kernel,
				report.Platform.Architecture, report.Platform.MachineIDHash,
				report.Platform.Virtualization, formatTime(receivedAt), report.NodeID); err != nil {
				return fmt.Errorf("update node platform: %w", err)
			}
		}
		if applied && (report.ClockSync.Synchronized || report.ClockSync.OffsetSeconds != 0 ||
			report.ClockSync.Confidence != "") {
			if _, err := tx.ExecContext(ctx, `
UPDATE nodes
   SET clock_synchronized = ?, clock_offset_seconds = ?, clock_confidence = ?
 WHERE id = ?`,
				boolToInt(report.ClockSync.Synchronized), report.ClockSync.OffsetSeconds,
				report.ClockSync.Confidence, report.NodeID); err != nil {
				return fmt.Errorf("update node clock state: %w", err)
			}
		}

		result.Applied = applied
		result.Resources = len(report.Resources)
		return nil
	})
	if err != nil {
		return persistence.InventoryReportResult{}, err
	}
	return result, nil
}

// ListEvents returns one keyset page of events.
func (t *telemetryRepo) ListEvents(ctx context.Context, filter persistence.EventFilter, page persistence.Page) (persistence.EventPage, error) {
	limit := clampLimit(page.Limit)
	cursorKey, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.EventPage{}, err
	}
	comparison, order := orderDirection(page.Descending)

	query := strings.Builder{}
	query.WriteString(`
SELECT event_id, node_id, resource_id, task_id, type, severity,
       occurred_at, source, correlation_id, payload
  FROM events
 WHERE 1 = 1`)
	args := make([]any, 0, 16)
	if len(filter.Severities) > 0 {
		query.WriteString(" AND severity IN (")
		for index, severity := range filter.Severities {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			args = append(args, string(severity))
		}
		query.WriteString(")")
	}
	if filter.NodeID != nil {
		query.WriteString(" AND node_id = ?")
		args = append(args, *filter.NodeID)
	}
	if !filter.Unrestricted && (filter.Scoped || len(filter.AllowedNodeIDs) > 0 || len(filter.AllowedNodeGroupIDs) > 0) {
		switch {
		case len(filter.AllowedNodeIDs) == 0 && len(filter.AllowedNodeGroupIDs) == 0:
			query.WriteString(" AND 0 = 1")
		default:
			query.WriteString(" AND (")
			if len(filter.AllowedNodeIDs) > 0 {
				query.WriteString("node_id IN (")
				for index, nodeID := range filter.AllowedNodeIDs {
					if index > 0 {
						query.WriteString(", ")
					}
					query.WriteString("?")
					args = append(args, nodeID)
				}
				query.WriteString(")")
			}
			if len(filter.AllowedNodeGroupIDs) > 0 {
				if len(filter.AllowedNodeIDs) > 0 {
					query.WriteString(" OR ")
				}
				query.WriteString("node_id IN (SELECT id FROM nodes WHERE node_group_id IN (")
				for index, groupID := range filter.AllowedNodeGroupIDs {
					if index > 0 {
						query.WriteString(", ")
					}
					query.WriteString("?")
					args = append(args, groupID)
				}
				query.WriteString("))")
			}
			query.WriteString(")")
		}
	}
	if filter.From != nil {
		query.WriteString(" AND occurred_at >= ?")
		args = append(args, formatTime(*filter.From))
	}
	if filter.To != nil {
		query.WriteString(" AND occurred_at <= ?")
		args = append(args, formatTime(*filter.To))
	}
	if cursorKey != "" {
		occurredAt, eventID, ok := strings.Cut(cursorKey, "\x00")
		if !ok {
			return persistence.EventPage{}, persistence.ErrEmptyPage
		}
		fmt.Fprintf(&query, " AND (occurred_at %s ? OR (occurred_at = ? AND event_id %s ?))",
			comparison, comparison)
		args = append(args, occurredAt, occurredAt, eventID)
	}
	fmt.Fprintf(&query, " ORDER BY occurred_at %s, event_id %s LIMIT ?", order, order)
	args = append(args, limit+1)

	rows, err := t.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.EventPage{}, fmt.Errorf("list events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]domain.Event, 0, limit)
	for rows.Next() {
		event, err := scanEvent(rows)
		if err != nil {
			return persistence.EventPage{}, err
		}
		items = append(items, event)
	}
	if err := rows.Err(); err != nil {
		return persistence.EventPage{}, fmt.Errorf("iterate events: %w", err)
	}

	result := persistence.EventPage{}
	if len(items) > limit {
		items = items[:limit]
		result.HasMore = true
		last := items[len(items)-1]
		result.NextCursor = encodeCursor(formatTime(last.OccurredAt) + "\x00" + last.ID)
	}
	result.Items = items
	return result, nil
}

// ListMetricAggregates returns one keyset page of stored rollups for one node.
//
// Ordering is (series_key, labels, window_end, batch_id), which matches the
// metric_aggregates_dimension_idx prefix for the common exact-dimension read. Labels are stored
// as canonical JSON and every returned aggregate carries its decoded label map, so a read by
// (node, series_key, labels, window_end) cannot confuse two dimensions of the same series.
func (t *telemetryRepo) ListMetricAggregates(ctx context.Context, filter persistence.MetricAggregateFilter, page persistence.Page) (persistence.MetricAggregatePage, error) {
	if filter.NodeID == nil || *filter.NodeID == "" {
		return persistence.MetricAggregatePage{}, fmt.Errorf("%w: metric aggregate read requires node_id", persistence.ErrInvalidRecord)
	}
	limit := clampLimit(page.Limit)
	cursorKey, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.MetricAggregatePage{}, err
	}
	comparison, order := orderDirection(page.Descending)

	query := strings.Builder{}
	query.WriteString(`
SELECT batch_id, series_key, labels, kind, unit, window_start, window_end,
       sample_count, min, max, avg, last, delta, rate_per_second, state_value, transitions
  FROM metric_aggregates
 WHERE node_id = ?`)
	args := make([]any, 0, 16)
	args = append(args, *filter.NodeID)
	if filter.SeriesKey != "" {
		query.WriteString(" AND series_key = ?")
		args = append(args, filter.SeriesKey)
	}
	if filter.Labels != nil {
		labels, err := marshalJSON(filter.Labels, "{}")
		if err != nil {
			return persistence.MetricAggregatePage{}, err
		}
		query.WriteString(" AND labels = ?")
		args = append(args, labels)
	}
	if filter.WindowEnd != nil {
		query.WriteString(" AND window_end = ?")
		args = append(args, formatTime(*filter.WindowEnd))
	}
	// The scope predicate is the authorization boundary, kept here as well as in the service so
	// a future adapter cannot widen the query by forgetting it. An empty scoped set sees nothing.
	if !filter.Unrestricted && (filter.Scoped || len(filter.AllowedNodeIDs) > 0 || len(filter.AllowedNodeGroupIDs) > 0) {
		switch {
		case len(filter.AllowedNodeIDs) == 0 && len(filter.AllowedNodeGroupIDs) == 0:
			query.WriteString(" AND 0 = 1")
		default:
			query.WriteString(" AND (")
			if len(filter.AllowedNodeIDs) > 0 {
				query.WriteString("node_id IN (")
				for index, nodeID := range filter.AllowedNodeIDs {
					if index > 0 {
						query.WriteString(", ")
					}
					query.WriteString("?")
					args = append(args, nodeID)
				}
				query.WriteString(")")
			}
			if len(filter.AllowedNodeGroupIDs) > 0 {
				if len(filter.AllowedNodeIDs) > 0 {
					query.WriteString(" OR ")
				}
				query.WriteString("node_id IN (SELECT id FROM nodes WHERE node_group_id IN (")
				for index, groupID := range filter.AllowedNodeGroupIDs {
					if index > 0 {
						query.WriteString(", ")
					}
					query.WriteString("?")
					args = append(args, groupID)
				}
				query.WriteString("))")
			}
			query.WriteString(")")
		}
	}
	if cursorKey != "" {
		seriesPart, labelsPart, windowPart, batchPart, ok := splitMetricAggregateCursor(cursorKey)
		if !ok {
			return persistence.MetricAggregatePage{}, persistence.ErrEmptyPage
		}
		fmt.Fprintf(&query,
			" AND (series_key %s ? OR (series_key = ? AND (labels %s ? OR (labels = ? AND (window_end %s ? OR (window_end = ? AND batch_id %s ?))))))",
			comparison, comparison, comparison, comparison)
		args = append(args, seriesPart, seriesPart, labelsPart, labelsPart,
			windowPart, windowPart, batchPart)
	}
	fmt.Fprintf(&query, " ORDER BY series_key %s, labels %s, window_end %s, batch_id %s LIMIT ?",
		order, order, order, order)
	args = append(args, limit+1)

	rows, err := t.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.MetricAggregatePage{}, fmt.Errorf("list metric aggregates: %w", err)
	}
	defer func() { _ = rows.Close() }()

	rowsRead := make([]aggregateRow, 0, limit+1)
	for rows.Next() {
		row, err := scanMetricAggregate(rows)
		if err != nil {
			return persistence.MetricAggregatePage{}, err
		}
		rowsRead = append(rowsRead, row)
	}
	if err := rows.Err(); err != nil {
		return persistence.MetricAggregatePage{}, fmt.Errorf("iterate metric aggregates: %w", err)
	}

	result := persistence.MetricAggregatePage{}
	hasMore := len(rowsRead) > limit
	if hasMore {
		rowsRead = rowsRead[:limit]
	}
	result.Items = make([]domain.MetricAggregate, 0, len(rowsRead))
	for _, row := range rowsRead {
		result.Items = append(result.Items, row.aggregate)
	}
	if hasMore {
		result.HasMore = true
		last := rowsRead[len(rowsRead)-1]
		result.NextCursor = encodeCursor(joinMetricAggregateCursor(
			last.aggregate.SeriesKey, last.labels, last.window, last.batchID))
	}
	return result, nil
}

// metricAggregateCursorSeparator separates the four sort columns inside an aggregate cursor.
// None of identifiers, canonical JSON labels or UTC timestamps can contain this control byte.
const metricAggregateCursorSeparator = "\x1f"

func joinMetricAggregateCursor(seriesPart, labelsPart, windowPart, batchPart string) string {
	return seriesPart + metricAggregateCursorSeparator + labelsPart +
		metricAggregateCursorSeparator + windowPart + metricAggregateCursorSeparator + batchPart
}

func splitMetricAggregateCursor(cursor string) (seriesPart, labelsPart, windowPart, batchPart string, ok bool) {
	parts := strings.Split(cursor, metricAggregateCursorSeparator)
	if len(parts) != 4 {
		return "", "", "", "", false
	}
	return parts[0], parts[1], parts[2], parts[3], true
}

type aggregateRow struct {
	batchID   string
	labels    string
	window    string
	aggregate domain.MetricAggregate
}

// scanMetricAggregate reads one metric aggregate row and validates the stored enums and shape.
func scanMetricAggregate(rows *sql.Rows) (aggregateRow, error) {
	var (
		batchID, seriesKey, labelsJSON, kind, unit string
		windowStart, windowEnd                     string
		sampleCount                                int64
		minValue, maxValue, avgValue, lastValue    sql.NullFloat64
		deltaValue, rateValue                      sql.NullFloat64
		stateValue                                 string
		transitions                                int64
	)
	if err := rows.Scan(&batchID, &seriesKey, &labelsJSON, &kind, &unit,
		&windowStart, &windowEnd, &sampleCount,
		&minValue, &maxValue, &avgValue, &lastValue,
		&deltaValue, &rateValue, &stateValue, &transitions); err != nil {
		return aggregateRow{}, fmt.Errorf("scan metric aggregate: %w", err)
	}
	parsedKind, err := contract.ParseMetricKind(kind)
	if err != nil {
		return aggregateRow{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedUnit, err := contract.ParseMetricUnit(unit)
	if err != nil {
		return aggregateRow{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	var labels map[string]string
	if err := unmarshalJSON(labelsJSON, &labels); err != nil {
		return aggregateRow{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	if len(labels) == 0 {
		labels = nil
	}
	start, err := parseTime(windowStart)
	if err != nil {
		return aggregateRow{}, err
	}
	end, err := parseTime(windowEnd)
	if err != nil {
		return aggregateRow{}, err
	}
	aggregate := domain.MetricAggregate{
		SeriesKey:     seriesKey,
		Kind:          parsedKind,
		Unit:          parsedUnit,
		Labels:        labels,
		WindowStart:   start,
		WindowEnd:     end,
		SampleCount:   int(sampleCount),
		Min:           nullableFloat64(minValue),
		Max:           nullableFloat64(maxValue),
		Avg:           nullableFloat64(avgValue),
		Last:          nullableFloat64(lastValue),
		Delta:         nullableFloat64(deltaValue),
		RatePerSecond: nullableFloat64(rateValue),
		StateValue:    stateValue,
		Transitions:   transitions,
	}
	if err := aggregate.Validate(); err != nil {
		return aggregateRow{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	return aggregateRow{
		batchID:   batchID,
		labels:    labelsJSON,
		window:    windowEnd,
		aggregate: aggregate,
	}, nil
}

// nullableFloat64 converts a nullable REAL column to the contract's optional pointer.
func nullableFloat64(value sql.NullFloat64) *float64 {
	if !value.Valid {
		return nil
	}
	converted := value.Float64
	return &converted
}

// scanEvent reads one event row and validates the stored enums.
func scanEvent(rows *sql.Rows) (domain.Event, error) {
	var (
		event         domain.Event
		eventID       string
		nodeID        sql.NullString
		resourceID    sql.NullString
		taskID        sql.NullString
		eventType     string
		severity      string
		occurredAt    string
		source        string
		correlationID string
		payload       string
	)
	if err := rows.Scan(&eventID, &nodeID, &resourceID, &taskID,
		&eventType, &severity, &occurredAt, &source, &correlationID, &payload); err != nil {
		return domain.Event{}, fmt.Errorf("scan event: %w", err)
	}
	parsedType, err := contract.ParseEventType(eventType)
	if err != nil {
		return domain.Event{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedSeverity, err := contract.ParseSeverity(severity)
	if err != nil {
		return domain.Event{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	occurred, err := parseTime(occurredAt)
	if err != nil {
		return domain.Event{}, err
	}
	event = domain.Event{
		ID:            eventID,
		Type:          parsedType,
		Severity:      parsedSeverity,
		OccurredAt:    occurred,
		Source:        source,
		CorrelationID: correlationID,
	}
	if nodeID.Valid {
		value := nodeID.String
		event.NodeID = &value
	}
	if resourceID.Valid {
		value := resourceID.String
		event.ResourceID = &value
	}
	if taskID.Valid {
		value := taskID.String
		event.TaskID = &value
	}
	if err := unmarshalJSON(payload, &event.Payload); err != nil {
		return domain.Event{}, err
	}
	return event, nil
}

// insertEvent writes one durable event, ignoring a duplicate event id.
//
// It reports whether the row was created. A duplicate keeps its original batch linkage,
// which is why the caller must count actual inserts rather than offered events.
func insertEvent(ctx context.Context, tx dbTX, event domain.Event, receivedAt time.Time, agentID domain.AgentIdentityID) (bool, error) {
	payload, err := marshalJSON(event.Payload, "{}")
	if err != nil {
		return false, err
	}
	result, err := tx.ExecContext(ctx, `
INSERT INTO events (
    event_id, node_id, agent_id, resource_id, task_id, type, severity,
    occurred_at, received_at, source, correlation_id, payload
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (event_id) DO NOTHING`,
		event.ID, nullableStringPtr(event.NodeID), nullableString(agentID),
		nullableStringPtr(event.ResourceID), nullableStringPtr(event.TaskID),
		string(event.Type), string(event.Severity), formatTime(event.OccurredAt),
		formatTime(receivedAt), event.Source, event.CorrelationID, payload)
	if err != nil {
		return false, fmt.Errorf("record event %s: %w", event.ID, err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("count event %s: %w", event.ID, err)
	}
	return affected > 0, nil
}

// eventIDs lists the ids of a report in order.
func eventIDs(events []domain.Event) []domain.EventID {
	ids := make([]domain.EventID, 0, len(events))
	for _, event := range events {
		ids = append(ids, event.ID)
	}
	return ids
}

// agentNodeID resolves the node an Agent identity belongs to inside a transaction.
func agentNodeID(ctx context.Context, tx dbTX, agentID domain.AgentIdentityID) (domain.NodeID, error) {
	var nodeID string
	err := tx.QueryRowContext(ctx,
		`SELECT node_id FROM agent_identities WHERE id = ?`, agentID).Scan(&nodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", persistence.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read agent node: %w", err)
	}
	return nodeID, nil
}

// connectivityState reads the stored liveness state, treating "no row" as online.
//
// A node with no row has never had a heartbeat classified, so the first heartbeat is not a
// recovery. Treating it as offline would emit a false recovery event on every new Agent.
func connectivityState(ctx context.Context, tx dbTX, nodeID domain.NodeID) (domain.ConnectivityState, error) {
	var state string
	err := tx.QueryRowContext(ctx,
		`SELECT state FROM node_connectivity WHERE node_id = ?`, nodeID).Scan(&state)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return domain.ConnectivityOnline, nil
	case err != nil:
		return "", fmt.Errorf("read connectivity state: %w", err)
	}
	parsed := domain.ConnectivityState(state)
	if !parsed.IsKnown() {
		return "", fmt.Errorf("%w: undeclared connectivity state %q", persistence.ErrCorrupt, state)
	}
	return parsed, nil
}

// boolToInt renders a boolean for a 0/1 CHECK column.
func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

// RecordEvent stores one Control Plane-generated event outside an Agent batch.
//
// It is the producer path for events that describe server state rather than an Agent
// report, such as node.enrolled. A duplicate event id is reported as not inserted, so the
// caller can treat a retry as idempotent without rewriting history.
func (t *telemetryRepo) RecordEvent(ctx context.Context, event domain.Event, receivedAt domain.Timestamp) (bool, error) {
	if err := event.Validate(); err != nil {
		return false, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if receivedAt.IsZero() {
		return false, fmt.Errorf("%w: received_at is required", persistence.ErrInvalidRecord)
	}
	var inserted bool
	err := t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		stored, err := insertEvent(ctx, tx, event, receivedAt, "")
		if err != nil {
			return err
		}
		inserted = stored
		return nil
	})
	if err != nil {
		return false, err
	}
	return inserted, nil
}

// RequestBaselineReset stores the latest administrator reset token for one node.
func (t *telemetryRepo) RequestBaselineReset(ctx context.Context, nodeID domain.NodeID, token string, requestedAt domain.Timestamp, requestedBy string) error {
	if nodeID == "" || token == "" {
		return fmt.Errorf("%w: node id and reset token are required", persistence.ErrInvalidRecord)
	}
	if len(token) > 64 {
		return fmt.Errorf("%w: reset token exceeds 64 characters", persistence.ErrInvalidRecord)
	}
	if requestedAt.IsZero() {
		return fmt.Errorf("%w: requested_at is required", persistence.ErrInvalidRecord)
	}
	if requestedBy == "" {
		requestedBy = "unknown"
	}
	if _, err := t.writeExec(ctx, `
INSERT INTO telemetry_baseline_resets (node_id, token, requested_at, requested_by)
VALUES (?, ?, ?, ?)
ON CONFLICT (node_id) DO UPDATE SET
    token = excluded.token,
    requested_at = excluded.requested_at,
    requested_by = excluded.requested_by`,
		nodeID, token, formatTime(requestedAt), requestedBy); err != nil {
		return fmt.Errorf("record baseline reset: %w", err)
	}
	return nil
}

// BaselineResetToken returns the latest token for a node, or "" when none exists.
func (t *telemetryRepo) BaselineResetToken(ctx context.Context, nodeID domain.NodeID) (string, error) {
	var token string
	err := t.r.read().QueryRowContext(ctx,
		`SELECT token FROM telemetry_baseline_resets WHERE node_id = ?`, nodeID).Scan(&token)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", nil
	case err != nil:
		return "", fmt.Errorf("read baseline reset token: %w", err)
	}
	return token, nil
}

// NodeGroupID returns the node's group, or "" for an ungrouped node.
func (t *telemetryRepo) NodeGroupID(ctx context.Context, nodeID domain.NodeID) (domain.NodeGroupID, error) {
	var group sql.NullString
	err := t.r.read().QueryRowContext(ctx,
		`SELECT node_group_id FROM nodes WHERE id = ?`, nodeID).Scan(&group)
	if errors.Is(err, sql.ErrNoRows) {
		return "", persistence.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read node group: %w", err)
	}
	if !group.Valid {
		return "", nil
	}
	return group.String, nil
}

// DeleteMetricSamplesBefore removes raw samples older than cutoff.
func (t *telemetryRepo) DeleteMetricSamplesBefore(ctx context.Context, cutoff domain.Timestamp) (int64, error) {
	if cutoff.IsZero() {
		return 0, fmt.Errorf("%w: retention cutoff is required", persistence.ErrInvalidRecord)
	}
	result, err := t.writeExec(ctx,
		`DELETE FROM metric_samples WHERE sampled_at < ?`, formatTime(cutoff))
	if err != nil {
		return 0, fmt.Errorf("delete expired metric samples: %w", err)
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count expired metric samples: %w", err)
	}
	return removed, nil
}

// DeleteMetricAggregatesBefore removes rollups whose window ended before cutoff.
func (t *telemetryRepo) DeleteMetricAggregatesBefore(ctx context.Context, cutoff domain.Timestamp) (int64, error) {
	if cutoff.IsZero() {
		return 0, fmt.Errorf("%w: retention cutoff is required", persistence.ErrInvalidRecord)
	}
	result, err := t.writeExec(ctx,
		`DELETE FROM metric_aggregates WHERE window_end < ?`, formatTime(cutoff))
	if err != nil {
		return 0, fmt.Errorf("delete expired metric aggregates: %w", err)
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count expired metric aggregates: %w", err)
	}
	return removed, nil
}

// DeleteEventsBefore removes events observed before cutoff.
func (t *telemetryRepo) DeleteEventsBefore(ctx context.Context, cutoff domain.Timestamp) (int64, error) {
	if cutoff.IsZero() {
		return 0, fmt.Errorf("%w: retention cutoff is required", persistence.ErrInvalidRecord)
	}
	result, err := t.writeExec(ctx,
		`DELETE FROM events WHERE occurred_at < ?`, formatTime(cutoff))
	if err != nil {
		return 0, fmt.Errorf("delete expired events: %w", err)
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count expired events: %w", err)
	}
	return removed, nil
}

// DeleteTaskResultsBefore clears result payloads of finished tasks older than cutoff.
func (t *telemetryRepo) DeleteTaskResultsBefore(ctx context.Context, cutoff domain.Timestamp) (int64, error) {
	if cutoff.IsZero() {
		return 0, fmt.Errorf("%w: retention cutoff is required", persistence.ErrInvalidRecord)
	}
	result, err := t.writeExec(ctx, `
UPDATE tasks
   SET result_outcome = NULL,
       result_completed_steps = '[]',
       result_failed_steps = '[]',
       result_exit_summary = '{}',
       result_log_reference = ''
 WHERE finished_at IS NOT NULL
   AND finished_at < ?
   AND (result_outcome IS NOT NULL OR result_log_reference <> '')`,
		formatTime(cutoff))
	if err != nil {
		return 0, fmt.Errorf("clear expired task results: %w", err)
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count expired task results: %w", err)
	}
	return removed, nil
}

// writeExec runs one write inside the repository's transaction discipline.
func (t *telemetryRepo) writeExec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	var result sql.Result
	err := t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		var execErr error
		result, execErr = tx.ExecContext(ctx, query, args...)
		return execErr
	})
	return result, err
}

// prepareTelemetryStatement prepares a statement when the transaction handle supports it.
//
// database/sql does not cache a statement between ExecContext calls. Preparing once per batch
// turns thousands of SQL parses into one and is what keeps the 5 000-sample contract maximum
// inside the Control Plane's transaction budget. A handle without PrepareContext (a narrow
// test double) falls back to the ordinary ExecContext path.
func prepareTelemetryStatement(ctx context.Context, tx dbTX, query string) *sql.Stmt {
	preparer, ok := tx.(interface {
		PrepareContext(context.Context, string) (*sql.Stmt, error)
	})
	if !ok {
		return nil
	}
	statement, err := preparer.PrepareContext(ctx, query)
	if err != nil {
		return nil
	}
	return statement
}

// execTelemetryStatement executes on the prepared statement when present.
func execTelemetryStatement(ctx context.Context, tx dbTX, statement *sql.Stmt, query string, args ...any) (sql.Result, error) {
	if statement != nil {
		return statement.ExecContext(ctx, args...)
	}
	return tx.ExecContext(ctx, query, args...)
}
