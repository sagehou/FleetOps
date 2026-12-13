package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/packages"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// packageRepo stores the current package-update projection (#24).
type packageRepo struct {
	r *repos
}

var _ persistence.PackageRepository = (*packageRepo)(nil)

// GetPackageUpdateState returns the current projection for one node.
func (p *packageRepo) GetPackageUpdateState(ctx context.Context, nodeID domain.NodeID) (domain.PackageUpdateState, error) {
	if nodeID == "" {
		return domain.PackageUpdateState{}, fmt.Errorf("%w: a node id is required", persistence.ErrInvalidRecord)
	}
	const query = `
SELECT manager, distribution_id, distribution_version, supported, state, detail,
       collected_at, reboot_required, reboot_required_source,
       disk_known, disk_path, disk_free_bytes, disk_total_bytes,
       update_count, security_count, truncated, payload, received_at
  FROM package_update_state
 WHERE node_id = ?`
	var (
		state               domain.PackageUpdateState
		manager             string
		distributionID      string
		distributionVersion string
		supported           int
		availability        string
		detail              string
		collectedAt         string
		rebootRequired      int
		rebootSource        string
		diskKnown           int
		diskPath            string
		diskFree            int64
		diskTotal           int64
		updateCount         int
		securityCount       int
		truncated           int
		rawPayload          string
		receivedAt          string
	)
	err := p.r.read().QueryRowContext(ctx, query, nodeID).Scan(
		&manager, &distributionID, &distributionVersion, &supported, &availability, &detail,
		&collectedAt, &rebootRequired, &rebootSource,
		&diskKnown, &diskPath, &diskFree, &diskTotal,
		&updateCount, &securityCount, &truncated, &rawPayload, &receivedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.PackageUpdateState{}, persistence.ErrNotFound
	}
	if err != nil {
		return domain.PackageUpdateState{}, fmt.Errorf("read package update state: %w", err)
	}
	collected, err := parseTime(collectedAt)
	if err != nil {
		return domain.PackageUpdateState{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	received, err := parseTime(receivedAt)
	if err != nil {
		return domain.PackageUpdateState{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(rawPayload), &raw); err != nil {
		return domain.PackageUpdateState{}, fmt.Errorf("%w: decode package payload: %v", persistence.ErrInvalidRecord, err)
	}
	payload, err := packages.ParsePayload(raw)
	if err != nil {
		return domain.PackageUpdateState{}, fmt.Errorf("%w: %v", persistence.ErrInvalidRecord, err)
	}
	state, err = packages.StateFromPayload(nodeID, received, payload)
	if err != nil {
		return domain.PackageUpdateState{}, fmt.Errorf("%w: %v", persistence.ErrInvalidRecord, err)
	}
	// The typed payload is authoritative; the columns exist for indexed reads. A mismatch means
	// the row was written by something other than this projection and must fail closed rather
	// than return a state that disagrees with its query columns.
	if state.Manager != manager || string(state.State) != availability ||
		state.Detail != detail || !state.CollectedAt.Equal(collected) ||
		state.Supported != (supported == 1) || state.RebootRequired != (rebootRequired == 1) ||
		state.RebootRequiredSource != rebootSource ||
		state.Disk.Known != (diskKnown == 1) || state.Disk.Path != diskPath ||
		state.Disk.FreeBytes != uint64(diskFree) || state.Disk.TotalBytes != uint64(diskTotal) ||
		len(state.Updates) != updateCount || state.SecurityCount() != securityCount ||
		state.Truncated != (truncated == 1) {
		return domain.PackageUpdateState{}, fmt.Errorf("%w: package projection columns disagree with the payload",
			persistence.ErrInvalidRecord)
	}
	return state, nil
}

// SavePackageUpdateState stores one projection unconditionally.
//
// Event ingestion uses savePackageUpdateState with the newer-only guard; this exported form is
// for tests and for an importer that has already resolved ordering.
func (p *packageRepo) SavePackageUpdateState(ctx context.Context, state domain.PackageUpdateState) error {
	return p.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		return savePackageUpdateState(ctx, tx, state, false)
	})
}

// applyPackageUpdateProjection writes the current state in the same transaction as its event.
func applyPackageUpdateProjection(ctx context.Context, tx dbTX, event domain.Event, receivedAt domain.Timestamp) error {
	if event.Type != contract.EventTypePackageUpdatesDetected {
		return nil
	}
	if event.NodeID == nil || *event.NodeID == "" {
		return fmt.Errorf("%w: a package update event requires a node", persistence.ErrInvalidRecord)
	}
	payload, err := packages.ParsePayload(event.Payload)
	if err != nil {
		return fmt.Errorf("%w: %v", persistence.ErrInvalidRecord, err)
	}
	state, err := packages.StateFromPayload(*event.NodeID, receivedAt, payload)
	if err != nil {
		return fmt.Errorf("%w: %v", persistence.ErrInvalidRecord, err)
	}
	return savePackageUpdateState(ctx, tx, state, true)
}

// savePackageUpdateState upserts one projection.
//
// newerOnly makes an out-of-order event harmless: the older observation is retained as history
// in the events table but cannot replace the current state. An equal instant is accepted because
// a retried report can legitimately carry the same collection instant with a new event id.
func savePackageUpdateState(ctx context.Context, tx dbTX, state domain.PackageUpdateState, newerOnly bool) error {
	if err := state.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	payload, err := packages.PayloadFromState(state)
	if err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode package payload: %w", err)
	}
	statement := `
INSERT INTO package_update_state (
    node_id, manager, distribution_id, distribution_version, supported, state, detail,
    collected_at, reboot_required, reboot_required_source,
    disk_known, disk_path, disk_free_bytes, disk_total_bytes,
    update_count, security_count, truncated, payload, received_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (node_id) DO UPDATE SET
    manager = excluded.manager,
    distribution_id = excluded.distribution_id,
    distribution_version = excluded.distribution_version,
    supported = excluded.supported,
    state = excluded.state,
    detail = excluded.detail,
    collected_at = excluded.collected_at,
    reboot_required = excluded.reboot_required,
    reboot_required_source = excluded.reboot_required_source,
    disk_known = excluded.disk_known,
    disk_path = excluded.disk_path,
    disk_free_bytes = excluded.disk_free_bytes,
    disk_total_bytes = excluded.disk_total_bytes,
    update_count = excluded.update_count,
    security_count = excluded.security_count,
    truncated = excluded.truncated,
    payload = excluded.payload,
    received_at = excluded.received_at`
	if newerOnly {
		statement += `
 WHERE excluded.collected_at >= package_update_state.collected_at`
	}
	if _, err := tx.ExecContext(ctx, statement,
		state.NodeID,
		state.Manager,
		state.Distribution.ID,
		state.Distribution.Version,
		boolToInt(state.Supported),
		string(state.State),
		state.Detail,
		formatTime(state.CollectedAt),
		boolToInt(state.RebootRequired),
		state.RebootRequiredSource,
		boolToInt(state.Disk.Known),
		state.Disk.Path,
		int64(state.Disk.FreeBytes),
		int64(state.Disk.TotalBytes),
		len(state.Updates),
		state.SecurityCount(),
		boolToInt(state.Truncated),
		string(encoded),
		formatTime(state.ReceivedAt),
	); err != nil {
		return fmt.Errorf("write package update state: %w", err)
	}
	return nil
}
