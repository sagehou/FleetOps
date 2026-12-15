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

// exportRepo implements the durable export-job storage owned by Issue #47.
//
// The repository owns the compare-and-set transitions, the durable claim, the manifest row, the
// download ledger and the cleanup queue. It never deletes an export row: cleanup removes bytes and
// marks the row, so an Export ID remains auditable after the ZIP is gone.
type exportRepo struct {
	r *repos
}

var _ persistence.ExportRepository = (*exportRepo)(nil)

// exportColumns is the projection shared by every export read.
const exportColumns = `
	id, format, status, task_id, plan_id, scope, cutoff_at, redaction_profile, redaction_rules,
	redacted_field_count, created_by_kind, created_by_id, created_by_agent_id, created_at,
	expires_at, ready_at, deleted_at, integrity_sha256, integrity_size_bytes, integrity_sidecar,
	integrity_range_supported, hold_active, hold_held_at, hold_held_by_kind, hold_held_by_id,
	hold_reason, hold_next_review_at, download_count, last_downloaded_at, snapshot_id,
	redaction_run_id, allow_unscanned, attempt, progress, failure_code, failure_detail,
	storage_key, staging_key, reserved_bytes, started_at, finished_at, cancel_requested_at,
	cancel_reason, download_grace_until, artifact_deleted_at, idempotency_key, request_hash,
	creator_authorization, lease_owner, lease_expires_at, scope_instance, updated_at,
	hold_last_review_reminded_at`

// CreateExport inserts one admitted export and its scope index.
func (e *exportRepo) CreateExport(ctx context.Context, export domain.Export) error {
	if err := export.ValidateStoredJob(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	scope, err := marshalJSON(taskTargets(export.Scope), "[]")
	if err != nil {
		return fmt.Errorf("%w: encode export scope: %w", persistence.ErrInvalidRecord, err)
	}
	rules, err := marshalJSON(export.Redaction.RulesApplied, "[]")
	if err != nil {
		return fmt.Errorf("%w: encode export rules: %w", persistence.ErrInvalidRecord, err)
	}
	authorization, err := marshalJSON(newExportAuthorizationDocument(export.CreatorAuthorization), "{}")
	if err != nil {
		return fmt.Errorf("%w: encode export authorization: %w", persistence.ErrInvalidRecord, err)
	}
	return e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO exports (
	id, format, status, task_id, plan_id, scope, cutoff_at, redaction_profile, redaction_rules,
	redacted_field_count, created_by_kind, created_by_id, created_by_agent_id, created_at,
	expires_at, ready_at, deleted_at, integrity_sha256, integrity_size_bytes, integrity_sidecar,
	integrity_range_supported, hold_active, hold_held_at, hold_held_by_kind, hold_held_by_id,
	hold_reason, hold_next_review_at, download_count, last_downloaded_at, snapshot_id,
	redaction_run_id, allow_unscanned, attempt, progress, failure_code, failure_detail,
	storage_key, staging_key, reserved_bytes, started_at, finished_at, cancel_requested_at,
	cancel_reason, download_grace_until, artifact_deleted_at, idempotency_key, request_hash,
	creator_authorization, lease_owner, lease_expires_at, scope_instance, updated_at,
	hold_last_review_reminded_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			export.ID, string(export.Format), string(export.Status()), nullStringPtr(export.TaskID),
			nullStringPtr(export.PlanID), scope, formatTime(export.CutoffAt),
			string(export.Redaction.Profile), rules, export.Redaction.RedactedFieldCount,
			string(export.CreatedBy.Kind), export.CreatedBy.ID, nullStringPtr(export.CreatedByAgentID),
			formatTime(export.CreatedAt), formatTime(export.ExpiresAt),
			formatTimePtr(export.ReadyAt), formatTimePtr(export.DeletedAt),
			exportIntegritySHA(export.Integrity), exportIntegritySize(export.Integrity),
			exportIntegritySidecar(export.Integrity), exportIntegrityRange(export.Integrity),
			boolToInt(export.Hold.Active), formatTimePtr(export.Hold.HeldAt),
			exportHoldByKind(export.Hold), exportHoldByID(export.Hold), export.Hold.Reason,
			formatTimePtr(export.Hold.NextReviewAt), export.DownloadCount,
			formatTimePtr(export.LastDownloadedAt), nullStringPtr(export.SnapshotID),
			nullStringPtr(export.RedactionRunID), boolToInt(export.AllowUnscanned), export.Attempt,
			export.Progress, export.FailureCode, export.FailureDetail, export.StorageKey,
			export.StagingKey, export.ReservedBytes, formatTimePtr(export.StartedAt),
			formatTimePtr(export.FinishedAt), formatTimePtr(export.CancelRequestedAt),
			export.CancelReason, formatTimePtr(export.DownloadGraceUntil),
			formatTimePtr(export.ArtifactDeletedAt), export.IdempotencyKey, export.RequestHash,
			authorization, export.LeaseOwner, formatTimePtr(export.LeaseExpiresAt),
			boolToInt(domain.HasInstanceScope(export.Scope)), formatTime(export.CreatedAt),
			formatTimePtr(export.Hold.LastReviewRemindedAt),
		)
		if err != nil {
			return fmt.Errorf("create export: %w", err)
		}
		return replaceExportScopeNodes(ctx, tx, export.ID, export.Scope)
	})
}

// GetExport returns one export by immutable id.
func (e *exportRepo) GetExport(ctx context.Context, id domain.ExportID) (domain.Export, error) {
	return getExportRow(ctx, e.r.read(), id)
}

// GetExportByIdempotency returns the export bound to one creator key.
func (e *exportRepo) GetExportByIdempotency(ctx context.Context,
	creatorKind domain.PrincipalKind, creatorID string, key string) (domain.Export, error) {
	row := e.r.read().QueryRowContext(ctx, `SELECT `+exportColumns+`
FROM exports WHERE created_by_kind = ? AND created_by_id = ? AND idempotency_key = ?`,
		string(creatorKind), creatorID, key)
	export, err := scanExport(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Export{}, persistence.ErrNotFound
	}
	if err != nil {
		return domain.Export{}, fmt.Errorf("read export by idempotency key: %w", err)
	}
	return export, nil
}

// UpdateExport writes one transition only while the stored guard still matches.
//
// Monotonic fields written by another path (a cancellation request, a logical deletion, a hold,
// a download counter) are merged from the stored row before the update. The worker's compare-and-set
// protects the lifecycle, but it must not erase a concurrent cancel or delete that landed while the
// worker was in a long stage.
func (e *exportRepo) UpdateExport(ctx context.Context, export domain.Export,
	expectedStatus domain.ExportStatus, expectedAttempt int, expectedLeaseOwner string,
	now domain.Timestamp) error {
	if now.IsZero() {
		return fmt.Errorf("%w: an export update requires an instant", persistence.ErrInvalidRecord)
	}
	return e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		stored, err := getExportRow(ctx, tx, export.ID)
		if err != nil {
			return err
		}
		mergeExportUpdate(&export, stored)
		if err := export.ValidateStoredJob(); err != nil {
			return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
		}
		scope, err := marshalJSON(taskTargets(export.Scope), "[]")
		if err != nil {
			return fmt.Errorf("%w: encode export scope: %w", persistence.ErrInvalidRecord, err)
		}
		rules, err := marshalJSON(export.Redaction.RulesApplied, "[]")
		if err != nil {
			return fmt.Errorf("%w: encode export rules: %w", persistence.ErrInvalidRecord, err)
		}
		authorization, err := marshalJSON(newExportAuthorizationDocument(export.CreatorAuthorization), "{}")
		if err != nil {
			return fmt.Errorf("%w: encode export authorization: %w", persistence.ErrInvalidRecord, err)
		}
		result, err := tx.ExecContext(ctx, `
UPDATE exports SET
	status = ?, task_id = ?, plan_id = ?, scope = ?, cutoff_at = ?, expires_at = ?, redaction_profile = ?,
	redaction_rules = ?, redacted_field_count = ?, ready_at = ?, deleted_at = ?,
	integrity_sha256 = ?, integrity_size_bytes = ?, integrity_sidecar = ?,
	integrity_range_supported = ?, hold_active = ?, hold_held_at = ?, hold_held_by_kind = ?,
	hold_held_by_id = ?, hold_reason = ?, hold_next_review_at = ?, download_count = ?,
	last_downloaded_at = ?, snapshot_id = ?, redaction_run_id = ?, allow_unscanned = ?,
	attempt = ?, progress = ?, failure_code = ?, failure_detail = ?, storage_key = ?,
	staging_key = ?, reserved_bytes = ?, started_at = ?, finished_at = ?,
	cancel_requested_at = ?, cancel_reason = ?, download_grace_until = ?,
	artifact_deleted_at = ?, idempotency_key = ?, request_hash = ?, creator_authorization = ?,
	lease_owner = ?, lease_expires_at = ?, scope_instance = ?, updated_at = ?,
	hold_last_review_reminded_at = ?
WHERE id = ? AND status = ? AND attempt = ? AND lease_owner = ?`,
			string(export.Status()), nullStringPtr(export.TaskID), nullStringPtr(export.PlanID),
			scope, formatTime(export.CutoffAt), formatTime(export.ExpiresAt),
			string(export.Redaction.Profile), rules,
			export.Redaction.RedactedFieldCount, formatTimePtr(export.ReadyAt),
			formatTimePtr(export.DeletedAt), exportIntegritySHA(export.Integrity),
			exportIntegritySize(export.Integrity), exportIntegritySidecar(export.Integrity),
			exportIntegrityRange(export.Integrity), boolToInt(export.Hold.Active),
			formatTimePtr(export.Hold.HeldAt), exportHoldByKind(export.Hold),
			exportHoldByID(export.Hold), export.Hold.Reason,
			formatTimePtr(export.Hold.NextReviewAt), export.DownloadCount,
			formatTimePtr(export.LastDownloadedAt), nullStringPtr(export.SnapshotID),
			nullStringPtr(export.RedactionRunID), boolToInt(export.AllowUnscanned),
			export.Attempt, export.Progress, export.FailureCode, export.FailureDetail,
			export.StorageKey, export.StagingKey, export.ReservedBytes,
			formatTimePtr(export.StartedAt), formatTimePtr(export.FinishedAt),
			formatTimePtr(export.CancelRequestedAt), export.CancelReason,
			formatTimePtr(export.DownloadGraceUntil), formatTimePtr(export.ArtifactDeletedAt),
			export.IdempotencyKey, export.RequestHash, authorization, export.LeaseOwner,
			formatTimePtr(export.LeaseExpiresAt), boolToInt(domain.HasInstanceScope(export.Scope)),
			formatTime(now), formatTimePtr(export.Hold.LastReviewRemindedAt),
			export.ID, string(expectedStatus), expectedAttempt, expectedLeaseOwner,
		)
		if err != nil {
			return fmt.Errorf("update export: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read export update result: %w", err)
		}
		if changed == 0 {
			return persistence.ErrConflict
		}
		return replaceExportScopeNodes(ctx, tx, export.ID, export.Scope)
	})
}

// mergeExportUpdate carries monotonic fields from the stored row onto the transition copy.
func mergeExportUpdate(target *domain.Export, stored domain.Export) {
	if target.CancelRequestedAt == nil {
		target.CancelRequestedAt = stored.CancelRequestedAt
	}
	if target.CancelReason == "" {
		target.CancelReason = stored.CancelReason
	}
	if target.DeletedAt == nil {
		target.DeletedAt = stored.DeletedAt
	}
	if target.ArtifactDeletedAt == nil {
		target.ArtifactDeletedAt = stored.ArtifactDeletedAt
	}
	if target.ArtifactDeletedAt != nil {
		target.StorageKey = ""
	} else if target.StorageKey == "" {
		target.StorageKey = stored.StorageKey
	}
	if stored.StagingKey == "" {
		// A cleared staging key is final: a stale worker must not resurrect a directory the
		// cleanup queue has already removed.
		target.StagingKey = ""
	}
	if target.RedactionRunID == nil {
		target.RedactionRunID = stored.RedactionRunID
	}
	if target.StartedAt == nil {
		target.StartedAt = stored.StartedAt
	}
	if target.FinishedAt == nil {
		target.FinishedAt = stored.FinishedAt
	}
	if target.FailureCode == "" {
		target.FailureCode = stored.FailureCode
		target.FailureDetail = stored.FailureDetail
	}
	if target.Integrity == nil {
		target.Integrity = stored.Integrity
	}
	if target.ReadyAt == nil {
		target.ReadyAt = stored.ReadyAt
	}
	if target.DownloadGraceUntil == nil {
		target.DownloadGraceUntil = stored.DownloadGraceUntil
	}
	if target.DownloadCount < stored.DownloadCount {
		target.DownloadCount = stored.DownloadCount
	}
	if target.LastDownloadedAt == nil {
		target.LastDownloadedAt = stored.LastDownloadedAt
	}
	if !target.Hold.Active {
		target.Hold = stored.Hold
	}
	if target.ExpiresAt.IsZero() {
		target.ExpiresAt = stored.ExpiresAt
	}
}

// replaceExportScopeNodes rewrites the node visibility index for one export.
func replaceExportScopeNodes(ctx context.Context, tx dbTX, id domain.ExportID,
	scopes []domain.ResourceScope) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM export_scope_nodes WHERE export_id = ?`, id); err != nil {
		return fmt.Errorf("clear export scope index: %w", err)
	}
	for _, scope := range scopes {
		if scope.Type != contract.ScopeTypeNode || scope.ID == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO export_scope_nodes (export_id, node_id) VALUES (?, ?)`,
			id, scope.ID); err != nil {
			return fmt.Errorf("index export scope node: %w", err)
		}
	}
	return nil
}

// getExportRow reads one export through an arbitrary statement handle.
func getExportRow(ctx context.Context, reader dbTX, id domain.ExportID) (domain.Export, error) {
	row := reader.QueryRowContext(ctx, `SELECT `+exportColumns+` FROM exports WHERE id = ?`, id)
	export, err := scanExport(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Export{}, persistence.ErrNotFound
	}
	if err != nil {
		return domain.Export{}, fmt.Errorf("read export: %w", err)
	}
	return export, nil
}

// scanExport reads one row of exportColumns.
func scanExport(scanner interface{ Scan(...any) error }) (domain.Export, error) {
	var (
		id, format, status, scope, cutoffAt, redactionProfile, rules string
		failureCode, failureDetail, storageKey, stagingKey           string
		cancelReason, idempotencyKey, requestHash, authorization     string
		leaseOwner, updatedAt                                        string
		taskID, planID, createdByAgentID                             sql.NullString
		createdByKind, createdByID                                   string
		createdAt, expiresAt                                         string
		readyAt, deletedAt, lastDownloadedAt                         sql.NullString
		integritySHA                                                 sql.NullString
		integritySize                                                sql.NullInt64
		integritySidecar, integrityRange                             int
		holdActive                                                   int
		holdHeldAt, holdHeldByKind, holdHeldByID, holdNextReview     sql.NullString
		holdReason                                                   string
		downloadCount                                                int
		snapshotID, redactionRunID                                   sql.NullString
		allowUnscanned, attempt, progress, scopeInstance             int
		redactedFieldCount                                           int
		reservedBytes                                                int64
		startedAt, finishedAt, cancelRequestedAt                     sql.NullString
		downloadGraceUntil, artifactDeletedAt                        sql.NullString
		leaseExpiresAt                                               sql.NullString
		holdLastReview                                               sql.NullString
	)
	if err := scanner.Scan(
		&id, &format, &status, &taskID, &planID, &scope, &cutoffAt, &redactionProfile, &rules,
		&redactedFieldCount, &createdByKind, &createdByID, &createdByAgentID, &createdAt,
		&expiresAt, &readyAt, &deletedAt, &integritySHA, &integritySize, &integritySidecar,
		&integrityRange, &holdActive, &holdHeldAt, &holdHeldByKind, &holdHeldByID,
		&holdReason, &holdNextReview, &downloadCount, &lastDownloadedAt, &snapshotID,
		&redactionRunID, &allowUnscanned, &attempt, &progress, &failureCode, &failureDetail,
		&storageKey, &stagingKey, &reservedBytes, &startedAt, &finishedAt, &cancelRequestedAt,
		&cancelReason, &downloadGraceUntil, &artifactDeletedAt, &idempotencyKey, &requestHash,
		&authorization, &leaseOwner, &leaseExpiresAt, &scopeInstance, &updatedAt,
		&holdLastReview,
	); err != nil {
		return domain.Export{}, err
	}
	_ = updatedAt
	export, err := domain.HydrateExport(id,
		domain.ExportStatus(status), domain.ExportFormat(format))
	if err != nil {
		return domain.Export{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	principal, err := domain.NewPrincipal(domain.PrincipalKind(createdByKind), createdByID)
	if err != nil {
		return domain.Export{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	export.CreatedBy = principal
	export.CreatedAt, err = parseTime(createdAt)
	if err != nil {
		return domain.Export{}, err
	}
	export.ExpiresAt, err = parseTime(expiresAt)
	if err != nil {
		return domain.Export{}, err
	}
	export.CutoffAt, err = parseTime(cutoffAt)
	if err != nil {
		return domain.Export{}, err
	}
	if export.Scope, err = decodeScopes(scope); err != nil {
		return domain.Export{}, err
	}
	export.TaskID = nullableStringPointer[domain.TaskID](taskID)
	export.PlanID = nullableStringPointer[domain.PlanID](planID)
	export.CreatedByAgentID = nullableStringPointer[domain.AgentIdentityID](createdByAgentID)
	export.ReadyAt = nilTime(readyAt)
	export.DeletedAt = nilTime(deletedAt)
	export.LastDownloadedAt = nilTime(lastDownloadedAt)
	export.StartedAt = nilTime(startedAt)
	export.FinishedAt = nilTime(finishedAt)
	export.CancelRequestedAt = nilTime(cancelRequestedAt)
	export.DownloadGraceUntil = nilTime(downloadGraceUntil)
	export.ArtifactDeletedAt = nilTime(artifactDeletedAt)
	export.LeaseExpiresAt = nilTime(leaseExpiresAt)
	export.Redaction.Profile = domain.RedactionProfile(redactionProfile)
	export.Redaction.RedactedFieldCount = redactedFieldCount
	export.DownloadCount = downloadCount
	export.AllowUnscanned = allowUnscanned == 1
	export.Attempt = attempt
	export.Progress = progress
	export.FailureCode = failureCode
	export.FailureDetail = failureDetail
	export.StorageKey = storageKey
	export.StagingKey = stagingKey
	export.ReservedBytes = reservedBytes
	export.IdempotencyKey = idempotencyKey
	export.RequestHash = requestHash
	export.LeaseOwner = leaseOwner
	export.SnapshotID = nullableStringPointer[domain.EvidenceSnapshotID](snapshotID)
	export.RedactionRunID = nullableStringPointer[string](redactionRunID)
	if err := unmarshalJSON(rules, &export.Redaction.RulesApplied); err != nil {
		return domain.Export{}, fmt.Errorf("%w: export rules: %w", persistence.ErrCorrupt, err)
	}
	if authorization != "" && authorization != "{}" {
		var document exportAuthorizationDocument
		if err := unmarshalJSON(authorization, &document); err != nil {
			return domain.Export{}, fmt.Errorf("%w: export authorization: %w", persistence.ErrCorrupt, err)
		}
		export.CreatorAuthorization, err = document.domain()
		if err != nil {
			return domain.Export{}, fmt.Errorf("%w: export authorization: %w", persistence.ErrCorrupt, err)
		}
	}
	if integritySHA.Valid && integritySize.Valid {
		export.Integrity = &domain.PackageIntegrity{
			SHA256:                 integritySHA.String,
			SizeBytes:              integritySize.Int64,
			SidecarSHA256Available: integritySidecar == 1,
			RangeRequestsSupported: integrityRange == 1,
		}
	}
	if holdActive == 1 {
		export.Hold.Active = true
		export.Hold.Reason = holdReason
		export.Hold.HeldAt = nilTime(holdHeldAt)
		export.Hold.NextReviewAt = nilTime(holdNextReview)
		export.Hold.LastReviewRemindedAt = nilTime(holdLastReview)
		if holdHeldByKind.Valid && holdHeldByID.Valid {
			heldBy, holdErr := domain.NewPrincipal(
				domain.PrincipalKind(holdHeldByKind.String), holdHeldByID.String)
			if holdErr != nil {
				return domain.Export{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, holdErr)
			}
			export.Hold.HeldBy = &heldBy
		}
	}
	return *export, nil
}

// nullableStringPointer converts a nullable text column into a typed pointer.
func nullableStringPointer[T ~string](value sql.NullString) *T {
	if !value.Valid || value.String == "" {
		return nil
	}
	typed := T(value.String)
	return &typed
}

// nilTime converts a nullable instant column into a pointer.
func nilTime(value sql.NullString) *domain.Timestamp {
	if !value.Valid || value.String == "" {
		return nil
	}
	parsed, err := parseTime(value.String)
	if err != nil {
		return nil
	}
	return &parsed
}

// exportAuthorizationDocument is the persisted form of ExportAuthorization.
type exportAuthorizationDocument struct {
	PrincipalKind string              `json:"principal_kind"`
	PrincipalID   string              `json:"principal_id"`
	Role          string              `json:"role"`
	Permissions   []string            `json:"permissions"`
	Scopes        []map[string]string `json:"scopes"`
	OwningUserID  *string             `json:"owning_user_id,omitempty"`
	Transport     string              `json:"transport"`
}

// newExportAuthorizationDocument converts the domain value into its stored form.
func newExportAuthorizationDocument(value domain.ExportAuthorization) exportAuthorizationDocument {
	permissions := make([]string, 0, len(value.Permissions))
	for _, permission := range value.Permissions {
		permissions = append(permissions, string(permission))
	}
	document := exportAuthorizationDocument{
		PrincipalKind: string(value.Principal.Kind),
		PrincipalID:   value.Principal.ID,
		Role:          string(value.Role),
		Permissions:   permissions,
		Scopes:        taskTargets(value.Scopes),
		Transport:     string(value.Transport),
	}
	if value.OwningUserID != nil {
		owning := *value.OwningUserID
		document.OwningUserID = &owning
	}
	return document
}

// domain converts the stored form back into the domain value.
func (d exportAuthorizationDocument) domain() (domain.ExportAuthorization, error) {
	principal, err := domain.NewPrincipal(domain.PrincipalKind(d.PrincipalKind), d.PrincipalID)
	if err != nil {
		return domain.ExportAuthorization{}, err
	}
	permissions := make([]domain.Permission, 0, len(d.Permissions))
	for _, permission := range d.Permissions {
		permissions = append(permissions, domain.Permission(permission))
	}
	scopes := make([]domain.ResourceScope, 0, len(d.Scopes))
	for _, scope := range d.Scopes {
		value, scopeErr := domain.NewResourceScope(domain.ScopeType(scope["scope_type"]), scope["scope_id"])
		if scopeErr != nil {
			return domain.ExportAuthorization{}, scopeErr
		}
		scopes = append(scopes, value)
	}
	var owning *domain.UserID
	if d.OwningUserID != nil && *d.OwningUserID != "" {
		value := *d.OwningUserID
		owning = &value
	}
	return domain.ExportAuthorization{
		Principal:    principal,
		Role:         domain.Role(d.Role),
		Permissions:  permissions,
		Scopes:       scopes,
		OwningUserID: owning,
		Transport:    domain.TransportKind(d.Transport),
	}, nil
}

// exportIntegritySHA returns the nullable package digest.
func exportIntegritySHA(integrity *domain.PackageIntegrity) any {
	if integrity == nil {
		return nil
	}
	return integrity.SHA256
}

// exportIntegritySize returns the nullable package size.
func exportIntegritySize(integrity *domain.PackageIntegrity) any {
	if integrity == nil {
		return nil
	}
	return integrity.SizeBytes
}

// exportIntegritySidecar returns the nullable sidecar flag.
func exportIntegritySidecar(integrity *domain.PackageIntegrity) int {
	if integrity != nil && integrity.SidecarSHA256Available {
		return 1
	}
	return 0
}

// exportIntegrityRange returns the nullable range-support flag.
func exportIntegrityRange(integrity *domain.PackageIntegrity) int {
	if integrity != nil && integrity.RangeRequestsSupported {
		return 1
	}
	return 0
}

// exportHoldByKind returns the nullable hold principal kind.
func exportHoldByKind(hold domain.LegalHold) any {
	if !hold.Active || hold.HeldBy == nil {
		return nil
	}
	return string(hold.HeldBy.Kind)
}

// exportHoldByID returns the nullable hold principal id.
func exportHoldByID(hold domain.LegalHold) any {
	if !hold.Active || hold.HeldBy == nil {
		return nil
	}
	return hold.HeldBy.ID
}

// CountExportQuota reports the counters one admission decision needs.
func (e *exportRepo) CountExportQuota(ctx context.Context,
	query persistence.ExportQuotaQuery) (persistence.ExportQuotaSnapshot, error) {
	if query.Now.IsZero() || query.DayStart.IsZero() {
		return persistence.ExportQuotaSnapshot{}, fmt.Errorf("%w: quota instants are required",
			persistence.ErrInvalidRecord)
	}
	instance, err := countExportQuotaRow(ctx, e.r.read(), "", nil, query)
	if err != nil {
		return persistence.ExportQuotaSnapshot{}, err
	}
	user, err := countExportQuotaRow(ctx, e.r.read(),
		" WHERE created_by_kind = ? AND created_by_id = ?",
		[]any{string(query.CreatorKind), query.CreatorID}, query)
	if err != nil {
		return persistence.ExportQuotaSnapshot{}, err
	}
	return persistence.ExportQuotaSnapshot{
		UserActive:        int(user.active),
		InstanceActive:    int(instance.active),
		UserQueued:        int(user.queued),
		InstanceQueued:    int(instance.queued),
		UserCreatedToday:  int(user.today),
		UserReservedBytes: user.reserved,
		InstanceReserved:  instance.reserved,
	}, nil
}

// exportQuotaRow is the raw quota aggregate.
type exportQuotaRow struct {
	active   int64
	queued   int64
	today    int64
	reserved int64
}

// countExportQuotaRow runs one quota aggregate.
func countExportQuotaRow(ctx context.Context, reader dbTX, where string, whereArgs []any,
	query persistence.ExportQuotaQuery) (exportQuotaRow, error) {
	statement := `SELECT
	COALESCE(SUM(CASE WHEN status IN ('preparing', 'packaging')
		OR (status = 'queued' AND lease_expires_at IS NOT NULL AND lease_expires_at > ?)
		THEN 1 ELSE 0 END), 0),
	COALESCE(SUM(CASE WHEN status = 'queued' THEN 1 ELSE 0 END), 0),
	COALESCE(SUM(CASE WHEN created_at >= ? AND created_at <= ? THEN 1 ELSE 0 END), 0),
	COALESCE(SUM(CASE
		WHEN status IN ('requested', 'queued', 'preparing', 'packaging') THEN reserved_bytes
		WHEN status IN ('ready', 'held', 'expired') AND artifact_deleted_at IS NULL
			AND integrity_size_bytes IS NOT NULL THEN integrity_size_bytes
		ELSE 0 END), 0)
FROM exports` + where
	args := []any{formatTime(query.Now), formatTime(query.DayStart), formatTime(query.Now)}
	args = append(args, whereArgs...)
	var row exportQuotaRow
	if err := reader.QueryRowContext(ctx, statement, args...).Scan(
		&row.active, &row.queued, &row.today, &row.reserved); err != nil {
		return exportQuotaRow{}, fmt.Errorf("count export quota: %w", err)
	}
	return row, nil
}

// ClaimNextExport leases one queued export under the fairness and concurrency rules.
func (e *exportRepo) ClaimNextExport(ctx context.Context,
	claim persistence.ExportClaim) (domain.Export, bool, error) {
	if claim.WorkerID == "" {
		return domain.Export{}, false, fmt.Errorf("%w: a claim requires a worker",
			persistence.ErrInvalidRecord)
	}
	if claim.Now.IsZero() || claim.LeaseExpiresAt.IsZero() || !claim.LeaseExpiresAt.After(claim.Now) {
		return domain.Export{}, false, fmt.Errorf("%w: a claim requires a live lease",
			persistence.ErrInvalidRecord)
	}
	if claim.MaxInstanceActive < 1 || claim.MaxUserActive < 1 {
		return domain.Export{}, false, fmt.Errorf("%w: claim limits must be positive",
			persistence.ErrInvalidRecord)
	}
	var (
		claimed domain.Export
		found   bool
	)
	err := e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		var instanceActive int
		if err := tx.QueryRowContext(ctx, `
SELECT COUNT(*) FROM exports
WHERE status IN ('preparing', 'packaging')
   OR (status = 'queued' AND lease_expires_at IS NOT NULL AND lease_expires_at > ?)`,
			formatTime(claim.Now)).Scan(&instanceActive); err != nil {
			return fmt.Errorf("count active exports: %w", err)
		}
		if instanceActive >= claim.MaxInstanceActive {
			return nil
		}
		rows, err := tx.QueryContext(ctx, `
SELECT e.id FROM exports e
WHERE e.status = 'queued'
  AND (e.lease_expires_at IS NULL OR e.lease_expires_at <= ?)
  AND (SELECT COUNT(*) FROM exports u
       WHERE u.created_by_kind = e.created_by_kind
         AND u.created_by_id = e.created_by_id
         AND (u.status IN ('preparing', 'packaging')
              OR (u.status = 'queued' AND u.lease_expires_at IS NOT NULL
                  AND u.lease_expires_at > ?))) < ?
ORDER BY
  COALESCE((SELECT MAX(r.started_at) FROM exports r
            WHERE r.created_by_kind = e.created_by_kind
              AND r.created_by_id = e.created_by_id
              AND r.started_at IS NOT NULL), '') ASC,
  e.created_at ASC
LIMIT 16`,
			formatTime(claim.Now), formatTime(claim.Now), claim.MaxUserActive)
		if err != nil {
			return fmt.Errorf("select export candidate: %w", err)
		}
		ids := make([]string, 0, 16)
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan export candidate: %w", err)
			}
			ids = append(ids, id)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close export candidates: %w", err)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate export candidates: %w", err)
		}
		for _, id := range ids {
			result, err := tx.ExecContext(ctx, `
UPDATE exports
SET attempt = attempt + 1, lease_owner = ?, lease_expires_at = ?, updated_at = ?
WHERE id = ? AND status = 'queued'
  AND (lease_expires_at IS NULL OR lease_expires_at <= ?)`,
				claim.WorkerID, formatTime(claim.LeaseExpiresAt), formatTime(claim.Now),
				id, formatTime(claim.Now))
			if err != nil {
				return fmt.Errorf("claim export: %w", err)
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("read export claim result: %w", err)
			}
			if changed == 0 {
				continue
			}
			export, err := getExportRow(ctx, tx, id)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
INSERT INTO export_attempts (export_id, attempt, worker_id, claimed_at, lease_expires_at)
VALUES (?, ?, ?, ?, ?)`,
				export.ID, export.Attempt, claim.WorkerID, formatTime(claim.Now),
				formatTime(claim.LeaseExpiresAt)); err != nil {
				return fmt.Errorf("record export attempt: %w", err)
			}
			claimed = export
			found = true
			return nil
		}
		return nil
	})
	if err != nil {
		return domain.Export{}, false, err
	}
	return claimed, found, nil
}

// ListExpiredLeases returns jobs whose worker lease lapsed.
func (e *exportRepo) ListExpiredLeases(ctx context.Context,
	now domain.Timestamp, limit int) ([]domain.Export, error) {
	limit = exportLimit(limit)
	rows, err := e.r.read().QueryContext(ctx, `SELECT `+exportColumns+`
FROM exports
WHERE lease_expires_at IS NOT NULL AND lease_expires_at <= ?
  AND status IN ('queued', 'preparing', 'packaging')
ORDER BY lease_expires_at ASC LIMIT ?`, formatTime(now), limit)
	if err != nil {
		return nil, fmt.Errorf("list expired export leases: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return scanExportRows(rows)
}

// ListDueExpiredExports returns ready packages past their lifetime and held packages whose hold
// was released before the lifetime elapsed, so the ordinary TTL still applies to them.
func (e *exportRepo) ListDueExpiredExports(ctx context.Context,
	now domain.Timestamp, limit int) ([]domain.Export, error) {
	limit = exportLimit(limit)
	rows, err := e.r.read().QueryContext(ctx, `SELECT `+exportColumns+`
FROM exports
WHERE expires_at <= ? AND (status = 'ready' OR (status = 'held' AND hold_active = 0))
ORDER BY expires_at ASC LIMIT ?`, formatTime(now), limit)
	if err != nil {
		return nil, fmt.Errorf("list due export expiries: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return scanExportRows(rows)
}

// UpdateExportHold writes only the Legal Hold guard and its review clock.
//
// The compare-and-set covers the lifecycle status, the previous hold flag and the previous review
// instant, so a second release, a stale reminder or a hold that races a deletion cannot commit a
// stale value. A package whose artifact was already removed (or logically deleted) is refused when
// the caller is placing a hold: a hold cannot resurrect bytes that no longer exist.
func (e *exportRepo) UpdateExportHold(ctx context.Context, export domain.Export,
	expectedStatus domain.ExportStatus, expectedHoldActive bool,
	expectedNextReview *domain.Timestamp, requireArtifact bool, now domain.Timestamp) error {
	if now.IsZero() {
		return fmt.Errorf("%w: an export hold update requires an instant", persistence.ErrInvalidRecord)
	}
	if !contract.ExportLifecycleIsKnown(expectedStatus) ||
		!contract.ExportLifecycleIsKnown(export.Status()) {
		return fmt.Errorf("%w: undeclared export status in hold update", persistence.ErrInvalidRecord)
	}
	if export.Hold.Active {
		if export.Hold.HeldAt == nil || export.Hold.HeldBy == nil ||
			export.Hold.Reason == "" || export.Hold.NextReviewAt == nil {
			return fmt.Errorf("%w: an active hold requires who, when, why and a review instant",
				persistence.ErrInvalidRecord)
		}
		if !export.Hold.HeldBy.IsHuman() {
			return fmt.Errorf("%w: a legal hold requires a human principal",
				persistence.ErrInvalidRecord)
		}
	}
	err := e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, execErr := tx.ExecContext(ctx, `
UPDATE exports SET
	status = ?, hold_active = ?, hold_held_at = ?, hold_held_by_kind = ?, hold_held_by_id = ?,
	hold_reason = ?, hold_next_review_at = ?, hold_last_review_reminded_at = ?, updated_at = ?
WHERE id = ? AND status = ? AND hold_active = ?
	AND ((? IS NULL AND hold_next_review_at IS NULL) OR hold_next_review_at = ?)
	AND (? = 0 OR (deleted_at IS NULL AND artifact_deleted_at IS NULL))`,
			string(export.Status()), boolToInt(export.Hold.Active),
			formatTimePtr(export.Hold.HeldAt), exportHoldByKind(export.Hold),
			exportHoldByID(export.Hold), export.Hold.Reason,
			formatTimePtr(export.Hold.NextReviewAt),
			formatTimePtr(export.Hold.LastReviewRemindedAt), formatTime(now),
			export.ID, string(expectedStatus), boolToInt(expectedHoldActive),
			formatTimePtr(expectedNextReview), formatTimePtr(expectedNextReview),
			boolToInt(requireArtifact))
		if execErr != nil {
			return fmt.Errorf("update export legal hold: %w", execErr)
		}
		changed, rowsErr := result.RowsAffected()
		if rowsErr != nil {
			return fmt.Errorf("read export hold update result: %w", rowsErr)
		}
		if changed == 0 {
			return persistence.ErrConflict
		}
		return nil
	})
	return err
}

// ListDueHoldReviews returns active holds whose 90-day review is due and not yet reminded.
func (e *exportRepo) ListDueHoldReviews(ctx context.Context,
	now domain.Timestamp, limit int) ([]domain.Export, error) {
	limit = exportLimit(limit)
	rows, err := e.r.read().QueryContext(ctx, `SELECT `+exportColumns+`
FROM exports
WHERE hold_active = 1 AND hold_next_review_at IS NOT NULL AND hold_next_review_at <= ?
  AND (hold_last_review_reminded_at IS NULL OR hold_last_review_reminded_at < hold_next_review_at)
ORDER BY hold_next_review_at ASC, id ASC LIMIT ?`, formatTime(now), limit)
	if err != nil {
		return nil, fmt.Errorf("list due legal hold reviews: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return scanExportRows(rows)
}

// MarkExportHoldReminded records one reminder for the current review cycle.
func (e *exportRepo) MarkExportHoldReminded(ctx context.Context, id domain.ExportID,
	expectedNextReview domain.Timestamp, now domain.Timestamp) error {
	if expectedNextReview.IsZero() || now.IsZero() {
		return fmt.Errorf("%w: a hold reminder requires an instant", persistence.ErrInvalidRecord)
	}
	err := e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, execErr := tx.ExecContext(ctx, `
UPDATE exports SET hold_last_review_reminded_at = ?, updated_at = ?
WHERE id = ? AND hold_active = 1 AND hold_next_review_at = ?`,
			formatTime(now), formatTime(now), id, formatTime(expectedNextReview))
		if execErr != nil {
			return fmt.Errorf("mark export hold reminded: %w", execErr)
		}
		changed, rowsErr := result.RowsAffected()
		if rowsErr != nil {
			return fmt.Errorf("read hold reminder result: %w", rowsErr)
		}
		if changed == 0 {
			return persistence.ErrConflict
		}
		return nil
	})
	return err
}

// scanExportRows reads a result set of exportColumns.
func scanExportRows(rows *sql.Rows) ([]domain.Export, error) {
	items := make([]domain.Export, 0, 8)
	for rows.Next() {
		export, err := scanExport(rows)
		if err != nil {
			return nil, fmt.Errorf("scan export: %w", err)
		}
		items = append(items, export)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate exports: %w", err)
	}
	return items, nil
}

// exportLimit bounds a sweep query.
func exportLimit(limit int) int {
	if limit <= 0 {
		return 100
	}
	if limit > 1000 {
		return 1000
	}
	return limit
}

// FinishExportAttempt records the outcome of one attempt row.
func (e *exportRepo) FinishExportAttempt(ctx context.Context, id domain.ExportID, attempt int,
	outcome string, errorCode string, now domain.Timestamp) error {
	err := e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, execErr := tx.ExecContext(ctx, `
UPDATE export_attempts SET outcome = ?, error_code = ?, finished_at = ?
WHERE export_id = ? AND attempt = ?`, outcome, errorCode, formatTime(now), id, attempt)
		if execErr != nil {
			return fmt.Errorf("finish export attempt: %w", execErr)
		}
		changed, rowsErr := result.RowsAffected()
		if rowsErr != nil {
			return fmt.Errorf("read export attempt result: %w", rowsErr)
		}
		if changed == 0 {
			return persistence.ErrNotFound
		}
		return nil
	})
	return err
}

// CreateExportManifest stores the immutable manifest of a sealed package.
func (e *exportRepo) CreateExportManifest(ctx context.Context,
	manifest domain.EvidenceManifest) error {
	if err := manifest.Validate(manifest.ExportID); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	document, err := marshalJSON(manifest, "{}")
	if err != nil {
		return fmt.Errorf("%w: encode export manifest: %w", persistence.ErrInvalidRecord, err)
	}
	return e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO export_manifests (
	export_id, schema_version, exporter_version, core_complete, package_sha256,
	package_size_bytes, document, created_at
) VALUES (?, ?, ?, 1, ?, ?, ?, ?)`,
			manifest.ExportID, manifest.SchemaVersion, manifest.ExporterVersion,
			manifest.Integrity.SHA256, manifest.Integrity.SizeBytes, document,
			formatTime(manifest.GeneratedAt))
		if err != nil {
			return fmt.Errorf("create export manifest: %w", err)
		}
		return nil
	})
}

// GetExportManifest returns the stored manifest.
func (e *exportRepo) GetExportManifest(ctx context.Context,
	id domain.ExportID) (domain.EvidenceManifest, error) {
	var document string
	err := e.r.read().QueryRowContext(ctx,
		`SELECT document FROM export_manifests WHERE export_id = ?`, id).Scan(&document)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.EvidenceManifest{}, persistence.ErrNotFound
	}
	if err != nil {
		return domain.EvidenceManifest{}, fmt.Errorf("read export manifest: %w", err)
	}
	var manifest domain.EvidenceManifest
	if err := unmarshalJSON(document, &manifest); err != nil {
		return domain.EvidenceManifest{}, fmt.Errorf("%w: decode export manifest: %w",
			persistence.ErrCorrupt, err)
	}
	if err := manifest.Validate(id); err != nil {
		return domain.EvidenceManifest{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	return manifest, nil
}

// RecordExportDownload appends one authorized download and advances the export counters.
func (e *exportRepo) RecordExportDownload(ctx context.Context,
	record persistence.ExportDownloadRecord) error {
	if record.ID == "" || record.ExportID == "" || record.RequestedAt.IsZero() ||
		record.RequestedBy.ID == "" || record.SHA256 == "" {
		return fmt.Errorf("%w: incomplete export download record", persistence.ErrInvalidRecord)
	}
	return e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO export_downloads (
	id, export_id, requested_by_kind, requested_by_id, requesting_agent_id, requested_at,
	range_start, range_end, status, error_code, sha256
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			record.ID, record.ExportID, string(record.RequestedBy.Kind), record.RequestedBy.ID,
			nullStringPtr(record.RequestingAgentID), formatTime(record.RequestedAt),
			nullInt64(record.RangeStart), nullInt64(record.RangeEnd), record.Status,
			record.ErrorCode, record.SHA256); err != nil {
			return fmt.Errorf("create export download: %w", err)
		}
		result, err := tx.ExecContext(ctx, `
UPDATE exports SET download_count = download_count + 1, last_downloaded_at = ?, updated_at = ?
WHERE id = ?`, formatTime(record.RequestedAt), formatTime(record.RequestedAt), record.ExportID)
		if err != nil {
			return fmt.Errorf("update export download counter: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read export download counter result: %w", err)
		}
		if changed == 0 {
			return persistence.ErrNotFound
		}
		return nil
	})
}

// nullInt64 renders an optional integer column.
func nullInt64(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}

// EnqueueExportCleanup inserts one idempotent cleanup job.
func (e *exportRepo) EnqueueExportCleanup(ctx context.Context,
	job persistence.ExportCleanupJob) error {
	if job.ID == "" || job.ExportID == "" || !persistence.ValidExportCleanupKind(job.Kind) {
		return fmt.Errorf("%w: invalid export cleanup job", persistence.ErrInvalidRecord)
	}
	if job.NextAttemptAt.IsZero() || job.CreatedAt.IsZero() {
		return fmt.Errorf("%w: a cleanup job requires an instant", persistence.ErrInvalidRecord)
	}
	return e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO export_cleanup_queue (
	id, export_id, kind, state, attempts, next_attempt_at, created_at, updated_at
) VALUES (?, ?, ?, 'pending', 0, ?, ?, ?)
ON CONFLICT (export_id, kind) DO UPDATE SET
	next_attempt_at = MIN(export_cleanup_queue.next_attempt_at, excluded.next_attempt_at),
	state = CASE
		WHEN export_cleanup_queue.state = 'done' THEN 'done'
		WHEN export_cleanup_queue.state = 'failed' THEN 'pending'
		ELSE export_cleanup_queue.state END,
	attempts = CASE
		WHEN export_cleanup_queue.state = 'failed' THEN 0
		ELSE export_cleanup_queue.attempts END,
	last_error_code = CASE
		WHEN export_cleanup_queue.state = 'failed' THEN ''
		ELSE export_cleanup_queue.last_error_code END,
	completed_at = CASE
		WHEN export_cleanup_queue.state = 'failed' THEN NULL
		ELSE export_cleanup_queue.completed_at END,
	updated_at = excluded.updated_at`,
			job.ID, job.ExportID, job.Kind, formatTime(job.NextAttemptAt),
			formatTime(job.CreatedAt), formatTime(job.CreatedAt))
		if err != nil {
			return fmt.Errorf("create export cleanup job: %w", err)
		}
		return nil
	})
}

// ClaimExportCleanup leases due cleanup jobs.
func (e *exportRepo) ClaimExportCleanup(ctx context.Context, workerID string,
	now domain.Timestamp, lease time.Duration, limit int) ([]persistence.ExportCleanupJob, error) {
	if workerID == "" || now.IsZero() || lease <= 0 {
		return nil, fmt.Errorf("%w: invalid cleanup claim", persistence.ErrInvalidRecord)
	}
	limit = exportLimit(limit)
	claimed := make([]persistence.ExportCleanupJob, 0, limit)
	err := e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		rows, err := tx.QueryContext(ctx, `
SELECT id, export_id, kind, state, attempts, next_attempt_at, lease_owner, lease_expires_at,
	last_error_code, created_at, updated_at, completed_at
FROM export_cleanup_queue
WHERE (state = 'pending' AND next_attempt_at <= ?)
   OR (state = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
ORDER BY next_attempt_at ASC, id ASC LIMIT ?`,
			formatTime(now), formatTime(now), limit)
		if err != nil {
			return fmt.Errorf("select export cleanup jobs: %w", err)
		}
		jobs := make([]persistence.ExportCleanupJob, 0, limit)
		for rows.Next() {
			job, scanErr := scanExportCleanupJob(rows)
			if scanErr != nil {
				_ = rows.Close()
				return fmt.Errorf("scan export cleanup job: %w", scanErr)
			}
			jobs = append(jobs, job)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close export cleanup jobs: %w", err)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate export cleanup jobs: %w", err)
		}
		expires := now.Add(lease)
		for _, job := range jobs {
			result, err := tx.ExecContext(ctx, `
UPDATE export_cleanup_queue
SET state = 'running', attempts = attempts + 1, lease_owner = ?, lease_expires_at = ?,
	updated_at = ?
WHERE id = ? AND (state = 'pending'
	OR (state = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?))`,
				workerID, formatTime(expires), formatTime(now), job.ID, formatTime(now))
			if err != nil {
				return fmt.Errorf("claim export cleanup job: %w", err)
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("read cleanup claim result: %w", err)
			}
			if changed == 0 {
				continue
			}
			job.State = persistence.ExportCleanupRunning
			job.Attempts++
			job.LeaseOwner = workerID
			job.LeaseExpiresAt = &expires
			job.UpdatedAt = now
			claimed = append(claimed, job)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return claimed, nil
}

// scanExportCleanupJob reads one cleanup row.
func scanExportCleanupJob(scanner interface{ Scan(...any) error }) (persistence.ExportCleanupJob, error) {
	var (
		job         persistence.ExportCleanupJob
		next        string
		leaseOwner  string
		leaseExpiry sql.NullString
		lastError   string
		created     string
		updated     string
		completed   sql.NullString
	)
	if err := scanner.Scan(&job.ID, &job.ExportID, &job.Kind, &job.State, &job.Attempts,
		&next, &leaseOwner, &leaseExpiry, &lastError, &created, &updated, &completed); err != nil {
		return persistence.ExportCleanupJob{}, err
	}
	parsedNext, err := parseTime(next)
	if err != nil {
		return persistence.ExportCleanupJob{}, err
	}
	job.NextAttemptAt = parsedNext
	job.LeaseOwner = leaseOwner
	job.LeaseExpiresAt = nilTime(leaseExpiry)
	job.LastErrorCode = lastError
	job.CreatedAt, err = parseTime(created)
	if err != nil {
		return persistence.ExportCleanupJob{}, err
	}
	job.UpdatedAt, err = parseTime(updated)
	if err != nil {
		return persistence.ExportCleanupJob{}, err
	}
	job.CompletedAt = nilTime(completed)
	return job, nil
}

// CompleteExportCleanup marks one cleanup job done.
func (e *exportRepo) CompleteExportCleanup(ctx context.Context, id string,
	now domain.Timestamp) error {
	err := e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, execErr := tx.ExecContext(ctx, `
UPDATE export_cleanup_queue
SET state = 'done', lease_owner = '', lease_expires_at = NULL, completed_at = ?,
	updated_at = ?, last_error_code = ''
WHERE id = ?`, formatTime(now), formatTime(now), id)
		if execErr != nil {
			return fmt.Errorf("complete export cleanup: %w", execErr)
		}
		changed, rowsErr := result.RowsAffected()
		if rowsErr != nil {
			return fmt.Errorf("read cleanup completion result: %w", rowsErr)
		}
		if changed == 0 {
			return persistence.ErrNotFound
		}
		return nil
	})
	return err
}

// FailExportCleanup records a retryable or terminal cleanup failure.
func (e *exportRepo) FailExportCleanup(ctx context.Context, id string, code string,
	next domain.Timestamp, terminal bool, now domain.Timestamp) error {
	if next.IsZero() {
		return fmt.Errorf("%w: a cleanup retry requires an instant", persistence.ErrInvalidRecord)
	}
	state := persistence.ExportCleanupPending
	if terminal {
		state = persistence.ExportCleanupFailed
	}
	err := e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, execErr := tx.ExecContext(ctx, `
UPDATE export_cleanup_queue
SET state = ?, next_attempt_at = ?, lease_owner = '', lease_expires_at = NULL,
	last_error_code = ?, updated_at = ?
WHERE id = ?`, state, formatTime(next), code, formatTime(now), id)
		if execErr != nil {
			return fmt.Errorf("fail export cleanup: %w", execErr)
		}
		changed, rowsErr := result.RowsAffected()
		if rowsErr != nil {
			return fmt.Errorf("read cleanup failure result: %w", rowsErr)
		}
		if changed == 0 {
			return persistence.ErrNotFound
		}
		return nil
	})
	return err
}

// DeferExportCleanup returns a claimed job to the queue without consuming an attempt.
//
// It is the Legal Hold and not-yet-due path: the row stays pending and keeps its history, so a
// hold that lasts months cannot exhaust the bounded deletion-failure budget.
func (e *exportRepo) DeferExportCleanup(ctx context.Context, id string, code string,
	next domain.Timestamp, now domain.Timestamp) error {
	if next.IsZero() || now.IsZero() {
		return fmt.Errorf("%w: a cleanup deferral requires an instant", persistence.ErrInvalidRecord)
	}
	err := e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, execErr := tx.ExecContext(ctx, `
UPDATE export_cleanup_queue
SET state = 'pending', next_attempt_at = ?, lease_owner = '', lease_expires_at = NULL,
	last_error_code = ?, updated_at = ?
WHERE id = ?`, formatTime(next), code, formatTime(now), id)
		if execErr != nil {
			return fmt.Errorf("defer export cleanup: %w", execErr)
		}
		changed, rowsErr := result.RowsAffected()
		if rowsErr != nil {
			return fmt.Errorf("read cleanup deferral result: %w", rowsErr)
		}
		if changed == 0 {
			return persistence.ErrNotFound
		}
		return nil
	})
	return err
}

// ListExportCleanup returns one cursor page of cleanup jobs.
func (e *exportRepo) ListExportCleanup(ctx context.Context,
	filter persistence.ExportCleanupFilter, page persistence.Page) (persistence.ExportCleanupPage, error) {
	limit := clampLimit(page.Limit)
	var (
		query strings.Builder
		args  []any
	)
	query.WriteString(`SELECT id, export_id, kind, state, attempts, next_attempt_at, lease_owner,
	lease_expires_at, last_error_code, created_at, updated_at, completed_at
FROM export_cleanup_queue WHERE 1 = 1`)
	if filter.State != nil {
		query.WriteString(" AND state = ?")
		args = append(args, *filter.State)
	}
	if filter.ExportID != nil {
		query.WriteString(" AND export_id = ?")
		args = append(args, *filter.ExportID)
	}
	if page.Cursor != "" {
		decoded, err := decodeCursor(page.Cursor)
		if err != nil {
			return persistence.ExportCleanupPage{}, err
		}
		parts := strings.SplitN(decoded, "|", 2)
		if len(parts) != 2 {
			return persistence.ExportCleanupPage{}, persistence.ErrEmptyPage
		}
		query.WriteString(" AND (created_at < ? OR (created_at = ? AND id < ?))")
		args = append(args, parts[0], parts[0], parts[1])
	}
	query.WriteString(" ORDER BY created_at DESC, id DESC LIMIT ?")
	args = append(args, limit+1)
	rows, err := e.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.ExportCleanupPage{}, fmt.Errorf("list export cleanup jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	result := persistence.ExportCleanupPage{
		Items: make([]persistence.ExportCleanupJob, 0, limit),
	}
	for rows.Next() {
		job, err := scanExportCleanupJob(rows)
		if err != nil {
			return persistence.ExportCleanupPage{}, fmt.Errorf("scan export cleanup job: %w", err)
		}
		result.Items = append(result.Items, job)
	}
	if err := rows.Err(); err != nil {
		return persistence.ExportCleanupPage{}, fmt.Errorf("iterate export cleanup jobs: %w", err)
	}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		result.HasMore = true
		last := result.Items[len(result.Items)-1]
		result.NextCursor = encodeCursor(formatTime(last.CreatedAt) + "|" + last.ID)
	}
	return result, nil
}

// ListLiveArtifactKeys returns every storage key whose bytes are still protected.
func (e *exportRepo) ListLiveArtifactKeys(ctx context.Context) ([]string, error) {
	rows, err := e.r.read().QueryContext(ctx,
		`SELECT storage_key FROM exports WHERE storage_key <> '' AND artifact_deleted_at IS NULL`)
	if err != nil {
		return nil, fmt.Errorf("list live export artifacts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	keys := make([]string, 0, 16)
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, fmt.Errorf("scan export artifact key: %w", err)
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate export artifact keys: %w", err)
	}
	return keys, nil
}

// ListExports returns one scope-filtered cursor page, newest first.
func (e *exportRepo) ListExports(ctx context.Context,
	filter persistence.ExportFilter, page persistence.Page) (persistence.ExportPage, error) {
	limit := clampLimit(page.Limit)
	var (
		query strings.Builder
		args  []any
	)
	query.WriteString(`SELECT ` + exportColumns + ` FROM exports e WHERE 1 = 1`)
	appendExportFilters(&query, &args, filter)
	appendExportScope(&query, &args, filter)
	if page.Cursor != "" {
		decoded, err := decodeCursor(page.Cursor)
		if err != nil {
			return persistence.ExportPage{}, err
		}
		parts := strings.SplitN(decoded, "|", 2)
		if len(parts) != 2 {
			return persistence.ExportPage{}, persistence.ErrEmptyPage
		}
		query.WriteString(" AND (e.created_at < ? OR (e.created_at = ? AND e.id < ?))")
		args = append(args, parts[0], parts[0], parts[1])
	}
	query.WriteString(" ORDER BY e.created_at DESC, e.id DESC LIMIT ?")
	args = append(args, limit+1)

	partiallyVisible, err := e.countPartiallyVisibleExports(ctx, filter)
	if err != nil {
		return persistence.ExportPage{}, err
	}
	rows, err := e.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.ExportPage{}, fmt.Errorf("list exports: %w", err)
	}
	defer func() { _ = rows.Close() }()
	result := persistence.ExportPage{
		Items:            make([]domain.Export, 0, limit),
		PartiallyVisible: partiallyVisible,
	}
	for rows.Next() {
		export, err := scanExport(rows)
		if err != nil {
			return persistence.ExportPage{}, fmt.Errorf("scan export: %w", err)
		}
		result.Items = append(result.Items, export)
	}
	if err := rows.Err(); err != nil {
		return persistence.ExportPage{}, fmt.Errorf("iterate exports: %w", err)
	}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		result.HasMore = true
		last := result.Items[len(result.Items)-1]
		result.NextCursor = encodeCursor(formatTime(last.CreatedAt) + "|" + last.ID)
	}
	return result, nil
}

// appendExportFilters renders the non-scope filters.
func appendExportFilters(query *strings.Builder, args *[]any, filter persistence.ExportFilter) {
	if len(filter.Statuses) > 0 {
		query.WriteString(" AND status IN (")
		for index, status := range filter.Statuses {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			*args = append(*args, string(status))
		}
		query.WriteString(")")
	}
	if filter.TaskID != nil {
		query.WriteString(" AND task_id = ?")
		*args = append(*args, *filter.TaskID)
	}
	if filter.LegalHold != nil {
		query.WriteString(" AND hold_active = ?")
		*args = append(*args, boolToInt(*filter.LegalHold))
	}
	if filter.From != nil {
		query.WriteString(" AND created_at >= ?")
		*args = append(*args, formatTime(*filter.From))
	}
	if filter.To != nil {
		query.WriteString(" AND created_at <= ?")
		*args = append(*args, formatTime(*filter.To))
	}
}

// appendExportScope renders the all-or-nothing scope predicate.
func appendExportScope(query *strings.Builder, args *[]any, filter persistence.ExportFilter) {
	if filter.Unrestricted {
		return
	}
	if !filter.Scoped && len(filter.AllowedNodeIDs) == 0 && len(filter.AllowedNodeGroupIDs) == 0 {
		return
	}
	if len(filter.AllowedNodeIDs) == 0 && len(filter.AllowedNodeGroupIDs) == 0 {
		query.WriteString(" AND 0 = 1")
		return
	}
	query.WriteString(" AND scope_instance = 0")
	query.WriteString(" AND EXISTS (SELECT 1 FROM export_scope_nodes n WHERE n.export_id = e.id)")
	query.WriteString(" AND NOT EXISTS (SELECT 1 FROM export_scope_nodes n WHERE n.export_id = e.id AND NOT (")
	appendExportGrant(query, args, filter, "n.node_id")
	query.WriteString("))")
}

// countPartiallyVisibleExports counts rows a scoped caller only partly covers.
func (e *exportRepo) countPartiallyVisibleExports(ctx context.Context,
	filter persistence.ExportFilter) (int, error) {
	if filter.Unrestricted || (!filter.Scoped && len(filter.AllowedNodeIDs) == 0 &&
		len(filter.AllowedNodeGroupIDs) == 0) {
		return 0, nil
	}
	if len(filter.AllowedNodeIDs) == 0 && len(filter.AllowedNodeGroupIDs) == 0 {
		return 0, nil
	}
	var (
		query strings.Builder
		args  []any
	)
	query.WriteString(`SELECT COUNT(*) FROM exports e WHERE 1 = 1`)
	appendExportFilters(&query, &args, filter)
	query.WriteString(" AND (scope_instance = 1 OR (")
	query.WriteString("EXISTS (SELECT 1 FROM export_scope_nodes n WHERE n.export_id = e.id AND ")
	appendExportGrant(&query, &args, filter, "n.node_id")
	query.WriteString(") AND EXISTS (SELECT 1 FROM export_scope_nodes n WHERE n.export_id = e.id AND NOT ")
	appendExportGrant(&query, &args, filter, "n.node_id")
	query.WriteString(")))")
	var count int
	if err := e.r.read().QueryRowContext(ctx, query.String(), args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("count partially visible exports: %w", err)
	}
	return count, nil
}

// appendExportGrant renders the granted-node predicate for one column.
func appendExportGrant(query *strings.Builder, args *[]any, filter persistence.ExportFilter, column string) {
	query.WriteString("(")
	wrote := false
	if len(filter.AllowedNodeIDs) > 0 {
		query.WriteString(column + " IN (")
		for index, nodeID := range filter.AllowedNodeIDs {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			*args = append(*args, nodeID)
		}
		query.WriteString(")")
		wrote = true
	}
	if len(filter.AllowedNodeGroupIDs) > 0 {
		if wrote {
			query.WriteString(" OR ")
		}
		query.WriteString(column + " IN (SELECT id FROM nodes WHERE node_group_id IN (")
		for index, groupID := range filter.AllowedNodeGroupIDs {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			*args = append(*args, groupID)
		}
		query.WriteString("))")
	}
	query.WriteString(")")
}
