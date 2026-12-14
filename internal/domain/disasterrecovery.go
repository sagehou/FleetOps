package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Disaster-recovery batch states. They are stable machine values, not localized display text.
const (
	// DRBatchCreating is an attempt that has not yet acquired both members.
	DRBatchCreating = "creating"
	// DRBatchAvailable is a complete pair: a verified database snapshot and its application-state
	// document, both present and checksum-verified.
	DRBatchAvailable = "available"
	// DRBatchUnavailable is an attempt that could not acquire both members. It is recorded rather
	// than hidden, because the half that exists is diagnostic evidence.
	DRBatchUnavailable = "unavailable"
)

// Required batch member names. The set is closed: a batch is not a general file container.
const (
	DRMemberDatabase         = "database"
	DRMemberApplicationState = "application_state"
)

// Drill states.
const (
	DRDrillRunning     = "running"
	DRDrillSucceeded   = "succeeded"
	DRDrillFailed      = "failed"
	DRDrillInterrupted = "interrupted"
)

// Disaster-recovery workflow and step states.
const (
	DRWorkflowRunning     = "running"
	DRWorkflowSucceeded   = "succeeded"
	DRWorkflowFailed      = "failed"
	DRWorkflowInterrupted = "interrupted"

	DRStepPending     = "pending"
	DRStepRunning     = "running"
	DRStepSucceeded   = "succeeded"
	DRStepFailed      = "failed"
	DRStepInterrupted = "interrupted"
	DRStepSkipped     = "skipped"
)

// The fixed workflow step order. The list is part of the operational contract: a documented
// prerequisite that names a different step is not the workflow this build runs.
const (
	DRStepStopWrites    = "stop_writes"
	DRStepTakeSnapshot  = "take_snapshot"
	DRStepBackup        = "backup"
	DRStepRestoreTarget = "restore_target"
	DRStepVerify        = "verify"
	DRStepResumeWrites  = "resume_writes"
)

// DRSteps returns the fixed order of the disaster-recovery workflow.
func DRSteps() []string {
	return []string{
		DRStepStopWrites,
		DRStepTakeSnapshot,
		DRStepBackup,
		DRStepRestoreTarget,
		DRStepVerify,
		DRStepResumeWrites,
	}
}

// Stable disaster-recovery failure codes.
//
// They are separate on purpose: "the snapshot file is missing", "the backup engine is not
// configured or reachable", "the restore target is unsafe" and "the restored copy failed
// verification" call for different operator action and must never collapse into one generic
// failure.
const (
	DRCodeBatchNotFound            = "batch_not_found"
	DRCodeBatchUnavailable         = "batch_unavailable"
	DRCodeBatchConflict            = "batch_conflict"
	DRCodeSnapshotUnavailable      = "snapshot_unavailable"
	DRCodeStateSnapshotUnavailable = "state_snapshot_unavailable"
	DRCodeBackupEngineUnavailable  = "backup_engine_unavailable"
	DRCodeRestoreTargetUnavailable = "restore_target_unavailable"
	DRCodeVerificationFailed       = "verification_failed"
	DRCodeQuiesceUnavailable       = "quiesce_unavailable"
	DRCodeFreezeFailed             = "freeze_failed"
	DRCodeResumeFailed             = "resume_failed"
	DRCodeCleanupFailed            = "cleanup_failed"
	DRCodePruneFailed              = "prune_failed"
	DRCodeInvalidConfiguration     = "invalid_configuration"
	DRCodeCanceled                 = "canceled"
	DRCodeTimeout                  = "timeout"
	DRCodeInternal                 = "internal_error"
)

// DRBatchMember is one verified file belonging to a batch.
type DRBatchMember struct {
	Name          string `json:"name"`
	Path          string `json:"path"`
	SHA256        string `json:"sha256"`
	SizeBytes     int64  `json:"size_bytes"`
	SchemaVersion int64  `json:"schema_version,omitempty"`
	NodeShards    int    `json:"node_shards,omitempty"`
}

// DRBatch is the complete application-state backup unit.
//
// It is not a database backup with an optional sidecar. A batch is available only when both the
// database member and the application-state member exist and verify; a half-written pair is
// retained with status unavailability and the stable reason it stopped.
type DRBatch struct {
	ID             string          `json:"id"`
	CreatedAt      Timestamp       `json:"created_at"`
	FinishedAt     *Timestamp      `json:"finished_at,omitempty"`
	Status         string          `json:"status"`
	ErrorCode      string          `json:"error_code,omitempty"`
	Detail         string          `json:"detail,omitempty"`
	SchemaVersion  int64           `json:"schema_version,omitempty"`
	NodeShards     int             `json:"node_shards"`
	TotalSizeBytes int64           `json:"total_size_bytes"`
	Members        []DRBatchMember `json:"members"`
	// LastDrill is populated by a list/status read. It is not part of the batch row.
	LastDrill *DRDrill `json:"last_drill,omitempty"`
}

// Member returns the named member when it is present.
func (b DRBatch) Member(name string) (DRBatchMember, bool) {
	for _, member := range b.Members {
		if member.Name == name {
			return member, true
		}
	}
	return DRBatchMember{}, false
}

// Available reports whether the batch claims a complete pair.
func (b DRBatch) Available() bool {
	if b.Status != DRBatchAvailable {
		return false
	}
	_, database := b.Member(DRMemberDatabase)
	_, state := b.Member(DRMemberApplicationState)
	return database && state
}

// MissingMembers returns the required member names that the batch does not carry.
func (b DRBatch) MissingMembers() []string {
	missing := make([]string, 0, 2)
	if _, ok := b.Member(DRMemberDatabase); !ok {
		missing = append(missing, DRMemberDatabase)
	}
	if _, ok := b.Member(DRMemberApplicationState); !ok {
		missing = append(missing, DRMemberApplicationState)
	}
	return missing
}

// Validate checks the batch at any point in its lifecycle. A creating attempt may have no members;
// an available one must have exactly the required pair.
func (b DRBatch) Validate() error {
	if strings.TrimSpace(b.ID) == "" || len(b.ID) > 128 {
		return errors.New("disaster-recovery batch id is required and bounded")
	}
	if b.CreatedAt.IsZero() {
		return errors.New("disaster-recovery batch creation instant is required")
	}
	switch b.Status {
	case DRBatchCreating, DRBatchAvailable, DRBatchUnavailable:
	default:
		return fmt.Errorf("undeclared disaster-recovery batch status %q", b.Status)
	}
	if b.FinishedAt != nil {
		if b.FinishedAt.Before(b.CreatedAt) {
			return errors.New("disaster-recovery batch finished before it started")
		}
	} else if b.Status != DRBatchCreating {
		return errors.New("a completed disaster-recovery batch needs a finish instant")
	}
	if len(b.ErrorCode) > 64 {
		return errors.New("disaster-recovery batch error code is too long")
	}
	if len(b.Detail) > 1024 {
		return errors.New("disaster-recovery batch detail is too long")
	}
	if b.SchemaVersion < 0 || b.NodeShards < 0 || b.TotalSizeBytes < 0 {
		return errors.New("disaster-recovery batch counters must not be negative")
	}
	seen := make(map[string]struct{}, len(b.Members))
	var total int64
	for _, member := range b.Members {
		if err := member.Validate(); err != nil {
			return err
		}
		if _, ok := seen[member.Name]; ok {
			return fmt.Errorf("disaster-recovery batch member %q is stored twice", member.Name)
		}
		seen[member.Name] = struct{}{}
		total += member.SizeBytes
	}
	switch b.Status {
	case DRBatchAvailable:
		if len(b.Members) != 2 || len(seen) != 2 {
			return errors.New("an available disaster-recovery batch needs both the database and application-state members")
		}
		if b.TotalSizeBytes != total {
			return fmt.Errorf("disaster-recovery batch size %d does not cover its members (%d)", b.TotalSizeBytes, total)
		}
		if b.ErrorCode != "" {
			return errors.New("an available disaster-recovery batch must not carry an error code")
		}
		if b.FinishedAt == nil {
			return errors.New("an available disaster-recovery batch needs a finish instant")
		}
	case DRBatchUnavailable:
		if b.FinishedAt == nil {
			return errors.New("an unavailable disaster-recovery batch needs a finish instant")
		}
		if b.ErrorCode == "" {
			return errors.New("an unavailable disaster-recovery batch needs a stable error code")
		}
	}
	return nil
}

// Validate checks one member's identity and checksum shape.
func (m DRBatchMember) Validate() error {
	switch m.Name {
	case DRMemberDatabase, DRMemberApplicationState:
	default:
		return fmt.Errorf("undeclared disaster-recovery member %q", m.Name)
	}
	if strings.TrimSpace(m.Path) == "" || len(m.Path) > 4096 {
		return fmt.Errorf("disaster-recovery member %q path is required and bounded", m.Name)
	}
	if !isSHA256Hex(m.SHA256) {
		return fmt.Errorf("disaster-recovery member %q needs a lowercase SHA-256 checksum", m.Name)
	}
	if m.SizeBytes <= 0 {
		return fmt.Errorf("disaster-recovery member %q is empty", m.Name)
	}
	if m.SchemaVersion < 0 || m.NodeShards < 0 {
		return fmt.Errorf("disaster-recovery member %q counters must not be negative", m.Name)
	}
	return nil
}

// DRDrill is one restore-drill attempt against a shadow target.
type DRDrill struct {
	ID               string     `json:"id"`
	BatchID          string     `json:"batch_id"`
	Status           string     `json:"status"`
	StartedAt        Timestamp  `json:"started_at"`
	FinishedAt       *Timestamp `json:"finished_at,omitempty"`
	DurationMS       int64      `json:"duration_ms"`
	ShadowRoot       string     `json:"shadow_root"`
	ErrorCode        string     `json:"error_code,omitempty"`
	Detail           string     `json:"detail,omitempty"`
	SchemaVersion    int64      `json:"schema_version"`
	Tables           int        `json:"tables"`
	Indexes          int        `json:"indexes"`
	ForeignKeys      int        `json:"foreign_keys"`
	NodeShards       int        `json:"node_shards"`
	StateSHA256      string     `json:"state_sha256,omitempty"`
	DatabaseVerified bool       `json:"database_verified"`
	StateVerified    bool       `json:"state_verified"`
	CleanupRemoved   bool       `json:"cleanup_removed"`
}

// Validate checks one drill record.
func (d DRDrill) Validate() error {
	if strings.TrimSpace(d.ID) == "" || len(d.ID) > 128 {
		return errors.New("disaster-recovery drill id is required and bounded")
	}
	if strings.TrimSpace(d.BatchID) == "" || len(d.BatchID) > 128 {
		return errors.New("disaster-recovery drill batch id is required and bounded")
	}
	switch d.Status {
	case DRDrillRunning, DRDrillSucceeded, DRDrillFailed, DRDrillInterrupted:
	default:
		return fmt.Errorf("undeclared disaster-recovery drill status %q", d.Status)
	}
	if d.StartedAt.IsZero() {
		return errors.New("disaster-recovery drill start instant is required")
	}
	if d.FinishedAt != nil && d.FinishedAt.Before(d.StartedAt) {
		return errors.New("disaster-recovery drill finished before it started")
	}
	if d.Status != DRDrillRunning && d.FinishedAt == nil {
		return errors.New("a completed disaster-recovery drill needs a finish instant")
	}
	if len(d.ShadowRoot) > 4096 || len(d.ErrorCode) > 64 || len(d.Detail) > 1024 {
		return errors.New("disaster-recovery drill text is too long")
	}
	if d.DurationMS < 0 || d.SchemaVersion < 0 || d.Tables < 0 || d.Indexes < 0 ||
		d.ForeignKeys < 0 || d.NodeShards < 0 {
		return errors.New("disaster-recovery drill counters must not be negative")
	}
	if d.StateSHA256 != "" && !isSHA256Hex(d.StateSHA256) {
		return errors.New("disaster-recovery drill state checksum must be a lowercase SHA-256")
	}
	if d.Status == DRDrillSucceeded {
		if d.ErrorCode != "" {
			return errors.New("a successful disaster-recovery drill must not carry an error code")
		}
		if !d.DatabaseVerified || !d.StateVerified {
			return errors.New("a successful disaster-recovery drill must verify both members")
		}
		if !d.CleanupRemoved {
			return errors.New("a successful disaster-recovery drill must remove its shadow target")
		}
	}
	if (d.Status == DRDrillFailed || d.Status == DRDrillInterrupted) && d.ErrorCode == "" {
		return errors.New("a failed disaster-recovery drill needs a stable error code")
	}
	return nil
}

// DRWorkflowStep is one persisted checkpoint of a disaster-recovery workflow.
type DRWorkflowStep struct {
	Name       string         `json:"name"`
	Status     string         `json:"status"`
	StartedAt  Timestamp      `json:"started_at"`
	FinishedAt *Timestamp     `json:"finished_at,omitempty"`
	DurationMS int64          `json:"duration_ms"`
	ErrorCode  string         `json:"error_code,omitempty"`
	Detail     string         `json:"detail,omitempty"`
	Evidence   map[string]any `json:"evidence"`
}

// Validate checks one workflow step.
func (s DRWorkflowStep) Validate() error {
	switch s.Name {
	case DRStepStopWrites, DRStepTakeSnapshot, DRStepBackup, DRStepRestoreTarget, DRStepVerify,
		DRStepResumeWrites:
	default:
		return fmt.Errorf("undeclared disaster-recovery workflow step %q", s.Name)
	}
	switch s.Status {
	case DRStepPending, DRStepRunning, DRStepSucceeded, DRStepFailed, DRStepInterrupted, DRStepSkipped:
	default:
		return fmt.Errorf("undeclared disaster-recovery step status %q", s.Status)
	}
	if s.StartedAt.IsZero() {
		return errors.New("disaster-recovery step start instant is required")
	}
	if s.FinishedAt != nil && s.FinishedAt.Before(s.StartedAt) {
		return errors.New("disaster-recovery step finished before it started")
	}
	if s.Status != DRStepPending && s.Status != DRStepRunning && s.FinishedAt == nil {
		return errors.New("a completed disaster-recovery step needs a finish instant")
	}
	if len(s.ErrorCode) > 64 || len(s.Detail) > 1024 {
		return errors.New("disaster-recovery step text is too long")
	}
	if (s.Status == DRStepFailed || s.Status == DRStepInterrupted) && s.ErrorCode == "" {
		return errors.New("a failed disaster-recovery step needs a stable error code")
	}
	if s.Evidence == nil {
		return errors.New("disaster-recovery step evidence must be an object")
	}
	return nil
}

// DRWorkflowRun is one persisted disaster-recovery workflow.
type DRWorkflowRun struct {
	ID          string           `json:"id"`
	BatchID     string           `json:"batch_id,omitempty"`
	Status      string           `json:"status"`
	StartedAt   Timestamp        `json:"started_at"`
	FinishedAt  *Timestamp       `json:"finished_at,omitempty"`
	DurationMS  int64            `json:"duration_ms"`
	ErrorCode   string           `json:"error_code,omitempty"`
	Detail      string           `json:"detail,omitempty"`
	FailedStep  string           `json:"failed_step,omitempty"`
	FreezeToken string           `json:"freeze_token,omitempty"`
	Steps       []DRWorkflowStep `json:"steps"`
}

// Validate checks the run and its persisted checkpoints.
func (r DRWorkflowRun) Validate() error {
	if strings.TrimSpace(r.ID) == "" || len(r.ID) > 128 {
		return errors.New("disaster-recovery workflow id is required and bounded")
	}
	if len(r.BatchID) > 128 {
		return errors.New("disaster-recovery workflow batch id is too long")
	}
	switch r.Status {
	case DRWorkflowRunning, DRWorkflowSucceeded, DRWorkflowFailed, DRWorkflowInterrupted:
	default:
		return fmt.Errorf("undeclared disaster-recovery workflow status %q", r.Status)
	}
	if r.StartedAt.IsZero() {
		return errors.New("disaster-recovery workflow start instant is required")
	}
	if r.FinishedAt != nil && r.FinishedAt.Before(r.StartedAt) {
		return errors.New("disaster-recovery workflow finished before it started")
	}
	if r.Status != DRWorkflowRunning && r.FinishedAt == nil {
		return errors.New("a completed disaster-recovery workflow needs a finish instant")
	}
	if len(r.ErrorCode) > 64 || len(r.Detail) > 2048 || len(r.FailedStep) > 64 ||
		len(r.FreezeToken) > 128 {
		return errors.New("disaster-recovery workflow text is too long")
	}
	if (r.Status == DRWorkflowFailed || r.Status == DRWorkflowInterrupted) && r.ErrorCode == "" {
		return errors.New("a failed disaster-recovery workflow needs a stable error code")
	}
	if r.Status == DRWorkflowSucceeded && r.ErrorCode != "" {
		return errors.New("a successful disaster-recovery workflow must not carry an error code")
	}
	seen := make(map[string]struct{}, len(r.Steps))
	for _, step := range r.Steps {
		if err := step.Validate(); err != nil {
			return err
		}
		if _, ok := seen[step.Name]; ok {
			return fmt.Errorf("disaster-recovery workflow step %q is stored twice", step.Name)
		}
		seen[step.Name] = struct{}{}
	}
	return nil
}

// DRBatchPage is one cursor page of batch headers.
type DRBatchPage struct {
	Items      []DRBatch
	NextCursor string
	HasMore    bool
}

// DRFinished reports whether a batch attempt has stopped, succeeded or failed.
func (b DRBatch) DRFinished() bool {
	return b.Status == DRBatchAvailable || b.Status == DRBatchUnavailable
}

// DRParseInstant parses the documented UTC rendering used by the DR records.
func DRParseInstant(raw string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}
