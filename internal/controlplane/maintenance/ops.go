package maintenance

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/sagehou/FleetOps/internal/persistence"
)

// CheckpointOutcome is the JSON document `fleetopsctl maintenance checkpoint` prints.
type CheckpointOutcome struct {
	Operation          string `json:"operation"`
	Status             string `json:"status"`
	Mode               string `json:"mode"`
	BusyFrames         int    `json:"busy_frames"`
	LogFrames          int    `json:"log_frames"`
	CheckpointedFrames int    `json:"checkpointed_frames"`
	DurationMS         int64  `json:"duration_ms"`
	ErrorCode          string `json:"error_code,omitempty"`
}

// CheckpointNow runs one WAL checkpoint.
func CheckpointNow(ctx context.Context, store persistence.Store, mode persistence.CheckpointMode) (CheckpointOutcome, error) {
	outcome := CheckpointOutcome{Operation: "checkpoint", Mode: string(mode), Status: RunSucceeded}
	if store == nil {
		outcome.Status = RunFailed
		return outcome, errors.New("maintenance: store is required")
	}
	started := time.Now()
	result, err := store.Checkpoint(ctx, mode)
	outcome.DurationMS = time.Since(started).Milliseconds()
	if err != nil {
		outcome.Status = RunFailed
		outcome.ErrorCode = errorCode(err)
		return outcome, err
	}
	outcome.BusyFrames = result.Busy
	outcome.LogFrames = result.LogFrames
	outcome.CheckpointedFrames = result.CheckpointedFrame
	return outcome, nil
}

// IntegrityOutcome is the JSON document `fleetopsctl maintenance integrity-check` prints.
type IntegrityOutcome struct {
	Operation  string `json:"operation"`
	Status     string `json:"status"`
	OK         bool   `json:"ok"`
	DurationMS int64  `json:"duration_ms"`
	ErrorCode  string `json:"error_code,omitempty"`
}

// IntegrityCheckFailure builds the stable failed document for a database that could not be
// opened before the check could run. An operator script still receives JSON with the mapped
// error code instead of an empty standard output.
func IntegrityCheckFailure(err error) IntegrityOutcome {
	return IntegrityOutcome{
		Operation: "integrity-check",
		Status:    RunFailed,
		ErrorCode: errorCode(err),
	}
}

// IntegrityCheckNow runs SQLite's integrity and foreign-key checks.
func IntegrityCheckNow(ctx context.Context, store persistence.Store) (IntegrityOutcome, error) {
	outcome := IntegrityOutcome{Operation: "integrity-check", Status: RunSucceeded}
	if store == nil {
		outcome.Status = RunFailed
		return outcome, errors.New("maintenance: store is required")
	}
	started := time.Now()
	result, err := store.IntegrityCheck(ctx)
	outcome.DurationMS = time.Since(started).Milliseconds()
	outcome.OK = result.OK
	if err != nil {
		outcome.Status = RunFailed
		outcome.ErrorCode = errorCode(err)
		return outcome, err
	}
	return outcome, nil
}

// VacuumOutcome is the JSON document `fleetopsctl maintenance vacuum` prints.
type VacuumOutcome struct {
	Operation      string `json:"operation"`
	Status         string `json:"status"`
	BeforeBytes    int64  `json:"before_bytes"`
	AfterBytes     int64  `json:"after_bytes"`
	ReclaimedBytes int64  `json:"reclaimed_bytes"`
	DurationMS     int64  `json:"duration_ms"`
	ErrorCode      string `json:"error_code,omitempty"`
}

// VacuumNow reclaims free pages. It is operator-triggered because it needs free disk space for a
// second copy and holds the writer for the whole rewrite.
func VacuumNow(ctx context.Context, store persistence.Store) (VacuumOutcome, error) {
	outcome := VacuumOutcome{Operation: "vacuum", Status: RunSucceeded}
	if store == nil {
		outcome.Status = RunFailed
		return outcome, errors.New("maintenance: store is required")
	}
	started := time.Now()
	result, err := store.Vacuum(ctx)
	outcome.DurationMS = time.Since(started).Milliseconds()
	outcome.BeforeBytes = result.BeforeBytes
	outcome.AfterBytes = result.AfterBytes
	if result.BeforeBytes > result.AfterBytes {
		outcome.ReclaimedBytes = result.BeforeBytes - result.AfterBytes
	}
	if err != nil {
		outcome.Status = RunFailed
		outcome.ErrorCode = errorCode(err)
		return outcome, fmt.Errorf("vacuum: %w", err)
	}
	return outcome, nil
}
