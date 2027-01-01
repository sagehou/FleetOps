package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Local write-confirmation state (Issue #291).
//
// The Control Plane is the authority that issues a short-lived single-use write permit. The
// Agent's local database records the intent before asking for that permit and the permit before
// any host call. A crash after the request is recorded therefore reports an uncertain outcome
// instead of silently repeating the write, and a helper call can only use a permit this store
// has durably accepted.

// Local write states. They are local vocabulary, not the contract's task statuses.
const (
	// TaskWriteRequested means the Agent is about to ask the Control Plane for a permit.
	TaskWriteRequested = "requested"
	// TaskWriteConfirmed means a matching unexpired permit was durably recorded.
	TaskWriteConfirmed = "confirmed"
	// TaskWriteRefused means the permit request failed or was refused; no host call may use it.
	TaskWriteRefused = "refused"
)

// ErrTaskWriteExists reports a duplicate write identity in the local ledger.
var ErrTaskWriteExists = errors.New("the local write record already exists")

// ErrTaskWriteState reports that a local write record is not in the state a transition requires.
var ErrTaskWriteState = errors.New("the local write record is not in the required state")

// ErrTaskWriteNotFound reports a missing local write record.
var ErrTaskWriteNotFound = errors.New("the local write record was not found")

// TaskWriteRequest identifies one fixed host write the Agent is preparing.
type TaskWriteRequest struct {
	TaskID            string
	Attempt           int64
	StepID            string
	SubOperation      int64
	Operation         string
	ParametersHash    string
	PlanFingerprint   string
	PlanBindingDigest string
	ResourceIDs       []string
	Now               time.Time
}

// TaskWriteConfirmation is the permit recorded before a host call.
type TaskWriteConfirmation struct {
	ConfirmationID string
	BindingDigest  string
	ExpiresAt      time.Time
	AuditID        string
}

// TaskWriteRecord is the durable local state of one write attempt.
type TaskWriteRecord struct {
	TaskID            string
	Attempt           int64
	StepID            string
	SubOperation      int64
	Operation         string
	ParametersHash    string
	PlanFingerprint   string
	PlanBindingDigest string
	ResourceIDs       []string
	State             string
	ConfirmationID    string
	BindingDigest     string
	ExpiresAt         *time.Time
	AuditID           string
	FailureReason     string
	RequestedAt       time.Time
	UpdatedAt         time.Time
}

// TaskWriteStore is the Agent-side durable write-confirmation ledger.
type TaskWriteStore interface {
	// BeginWrite persists a requested write before any Control Plane confirmation request.
	BeginWrite(ctx context.Context, request TaskWriteRequest) error
	// MarkConfirmed persists the matching permit before any helper call.
	MarkConfirmed(ctx context.Context, request TaskWriteRequest, confirmation TaskWriteConfirmation, now time.Time) error
	// MarkRefused records that the permit was refused and no host call may use it.
	MarkRefused(ctx context.Context, request TaskWriteRequest, reason string, now time.Time) error
	// GetWrite reads one write record for recovery inspection and tests.
	GetWrite(ctx context.Context, taskID string, attempt int64, stepID string, subOperation int64) (TaskWriteRecord, error)
}

// TaskWriteStoreImpl is the SQLite-backed TaskWriteStore.
type TaskWriteStoreImpl struct {
	db *DB
}

// NewTaskWriteStore binds a write ledger to an open database.
func NewTaskWriteStore(db *DB) *TaskWriteStoreImpl {
	return &TaskWriteStoreImpl{db: db}
}

var _ TaskWriteStore = (*TaskWriteStoreImpl)(nil)

func normalizeWriteRequest(request TaskWriteRequest) (TaskWriteRequest, string, error) {
	if request.TaskID == "" || len(request.TaskID) > 128 {
		return request, "", fmt.Errorf("%w: task id is required", ErrTaskWriteState)
	}
	if request.Attempt <= 0 {
		return request, "", fmt.Errorf("%w: attempt must be positive", ErrTaskWriteState)
	}
	if request.StepID == "" || len(request.StepID) > 128 {
		return request, "", fmt.Errorf("%w: step id is required", ErrTaskWriteState)
	}
	if request.SubOperation < 0 {
		return request, "", fmt.Errorf("%w: sub-operation must not be negative", ErrTaskWriteState)
	}
	if request.Operation == "" || len(request.Operation) > 128 {
		return request, "", fmt.Errorf("%w: operation is required", ErrTaskWriteState)
	}
	if request.ParametersHash == "" || request.PlanFingerprint == "" || request.PlanBindingDigest == "" {
		return request, "", fmt.Errorf("%w: parameter and plan digests are required", ErrTaskWriteState)
	}
	if len(request.ResourceIDs) == 0 || len(request.ResourceIDs) > 10 {
		return request, "", fmt.Errorf("%w: between 1 and 10 resource ids are required", ErrTaskWriteState)
	}
	resources := append([]string(nil), request.ResourceIDs...)
	slices.Sort(resources)
	for index, id := range resources {
		if id == "" || len(id) > 128 {
			return request, "", fmt.Errorf("%w: a resource id is invalid", ErrTaskWriteState)
		}
		if index > 0 && resources[index-1] == id {
			return request, "", fmt.Errorf("%w: a resource id is duplicated", ErrTaskWriteState)
		}
	}
	request.ResourceIDs = resources
	encoded, err := json.Marshal(resources)
	if err != nil {
		return request, "", fmt.Errorf("%w: encode resource ids: %w", ErrTaskWriteState, err)
	}
	return request, string(encoded), nil
}

// BeginWrite inserts the requested state for one write identity.
func (s *TaskWriteStoreImpl) BeginWrite(ctx context.Context, request TaskWriteRequest) error {
	if s == nil || s.db == nil {
		return errors.New("agent task write store is not open")
	}
	request, resourcesJSON, err := normalizeWriteRequest(request)
	if err != nil {
		return err
	}
	now := request.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	result, err := s.db.sql.ExecContext(ctx, `
INSERT INTO agent_task_write (
    task_id, attempt, step_id, sub_operation, operation, parameters_hash,
    plan_fingerprint, plan_binding_digest, resource_ids_json, state,
    requested_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (task_id, attempt, step_id, sub_operation) DO NOTHING`,
		request.TaskID, request.Attempt, request.StepID, request.SubOperation, request.Operation,
		request.ParametersHash, request.PlanFingerprint, request.PlanBindingDigest, resourcesJSON,
		TaskWriteRequested, FormatTime(now), FormatTime(now))
	if err != nil {
		return fmt.Errorf("insert task write request: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("insert task write request: %w", err)
	}
	if affected != 1 {
		return ErrTaskWriteExists
	}
	return nil
}

// MarkConfirmed transitions a requested record to confirmed with the matching permit.
func (s *TaskWriteStoreImpl) MarkConfirmed(ctx context.Context, request TaskWriteRequest, confirmation TaskWriteConfirmation, now time.Time) error {
	if s == nil || s.db == nil {
		return errors.New("agent task write store is not open")
	}
	request, resourcesJSON, err := normalizeWriteRequest(request)
	if err != nil {
		return err
	}
	if confirmation.ConfirmationID == "" || confirmation.BindingDigest == "" || confirmation.AuditID == "" || confirmation.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: a complete confirmation is required", ErrTaskWriteState)
	}
	updated := now.UTC()
	if updated.IsZero() {
		updated = time.Now().UTC()
	}
	result, err := s.db.sql.ExecContext(ctx, `
UPDATE agent_task_write
   SET state = ?, confirmation_id = ?, confirmation_binding_digest = ?,
       confirmation_expires_at = ?, confirmation_audit_id = ?, updated_at = ?
 WHERE task_id = ? AND attempt = ? AND step_id = ? AND sub_operation = ?
   AND operation = ? AND parameters_hash = ? AND plan_fingerprint = ?
   AND plan_binding_digest = ? AND resource_ids_json = ? AND state = ?`,
		TaskWriteConfirmed, confirmation.ConfirmationID, confirmation.BindingDigest,
		FormatTime(confirmation.ExpiresAt.UTC()), confirmation.AuditID, FormatTime(updated),
		request.TaskID, request.Attempt, request.StepID, request.SubOperation, request.Operation,
		request.ParametersHash, request.PlanFingerprint, request.PlanBindingDigest, resourcesJSON,
		TaskWriteRequested)
	if err != nil {
		return fmt.Errorf("record task write confirmation: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("record task write confirmation: %w", err)
	}
	if affected != 1 {
		return ErrTaskWriteState
	}
	return nil
}

// MarkRefused transitions a requested record to refused with a stable reason code.
func (s *TaskWriteStoreImpl) MarkRefused(ctx context.Context, request TaskWriteRequest, reason string, now time.Time) error {
	if s == nil || s.db == nil {
		return errors.New("agent task write store is not open")
	}
	request, resourcesJSON, err := normalizeWriteRequest(request)
	if err != nil {
		return err
	}
	if reason == "" || len(reason) > 128 {
		reason = "write_confirmation_refused"
	}
	updated := now.UTC()
	if updated.IsZero() {
		updated = time.Now().UTC()
	}
	result, err := s.db.sql.ExecContext(ctx, `
UPDATE agent_task_write
   SET state = ?, failure_reason = ?, updated_at = ?
 WHERE task_id = ? AND attempt = ? AND step_id = ? AND sub_operation = ?
   AND operation = ? AND parameters_hash = ? AND plan_fingerprint = ?
   AND plan_binding_digest = ? AND resource_ids_json = ? AND state = ?`,
		TaskWriteRefused, reason, FormatTime(updated),
		request.TaskID, request.Attempt, request.StepID, request.SubOperation, request.Operation,
		request.ParametersHash, request.PlanFingerprint, request.PlanBindingDigest, resourcesJSON,
		TaskWriteRequested)
	if err != nil {
		return fmt.Errorf("record task write refusal: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("record task write refusal: %w", err)
	}
	if affected != 1 {
		return ErrTaskWriteState
	}
	return nil
}

// GetWrite reads one durable write record.
func (s *TaskWriteStoreImpl) GetWrite(ctx context.Context, taskID string, attempt int64, stepID string, subOperation int64) (TaskWriteRecord, error) {
	if s == nil || s.db == nil {
		return TaskWriteRecord{}, errors.New("agent task write store is not open")
	}
	var (
		record       TaskWriteRecord
		resourcesRaw string
		expiresRaw   sql.NullString
		confirmID    sql.NullString
		bindingRaw   sql.NullString
		auditRaw     sql.NullString
		failureRaw   sql.NullString
		requestedRaw string
		updatedRaw   string
	)
	err := s.db.sql.QueryRowContext(ctx, `
SELECT task_id, attempt, step_id, sub_operation, operation, parameters_hash,
       plan_fingerprint, plan_binding_digest, resource_ids_json, state,
       confirmation_id, confirmation_binding_digest, confirmation_expires_at,
       confirmation_audit_id, failure_reason, requested_at, updated_at
  FROM agent_task_write
 WHERE task_id = ? AND attempt = ? AND step_id = ? AND sub_operation = ?`,
		taskID, attempt, stepID, subOperation).Scan(
		&record.TaskID, &record.Attempt, &record.StepID, &record.SubOperation,
		&record.Operation, &record.ParametersHash, &record.PlanFingerprint,
		&record.PlanBindingDigest, &resourcesRaw, &record.State,
		&confirmID, &bindingRaw, &expiresRaw, &auditRaw, &failureRaw,
		&requestedRaw, &updatedRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return TaskWriteRecord{}, ErrTaskWriteNotFound
	}
	if err != nil {
		return TaskWriteRecord{}, fmt.Errorf("read task write record: %w", err)
	}
	if err := json.Unmarshal([]byte(resourcesRaw), &record.ResourceIDs); err != nil {
		return TaskWriteRecord{}, fmt.Errorf("decode task write resources: %w", err)
	}
	record.ConfirmationID = confirmID.String
	record.BindingDigest = bindingRaw.String
	record.AuditID = auditRaw.String
	record.FailureReason = failureRaw.String
	if expiresRaw.Valid && expiresRaw.String != "" {
		expires, parseErr := ParseTime(expiresRaw.String)
		if parseErr != nil {
			return TaskWriteRecord{}, parseErr
		}
		record.ExpiresAt = &expires
	}
	record.RequestedAt, err = ParseTime(requestedRaw)
	if err != nil {
		return TaskWriteRecord{}, err
	}
	record.UpdatedAt, err = ParseTime(updatedRaw)
	if err != nil {
		return TaskWriteRecord{}, err
	}
	return record, nil
}
