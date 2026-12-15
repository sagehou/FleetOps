package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// exportAuthorizationRepo implements the MCP export preauthorization surface of Issue #48.
//
// The table stores one frozen grant. The repository never updates scope, expiry, grantee or the
// category whitelist: the only accepted mutation is the one-way revocation, and migration 0038
// enforces that with a trigger. Expiry is derived by the domain model, so reading a grant never
// rewrites it just because the clock moved.
type exportAuthorizationRepo struct {
	r *repos
}

var _ persistence.ExportAuthorizationRepository = (*exportAuthorizationRepo)(nil)

const exportAuthorizationColumns = `
	id, grantee_kind, grantee_id, owning_user_id, scope_json, categories_json, format,
	allow_unscanned, note, created_by_kind, created_by_id, created_at, expires_at,
	expiry_reminded_at, revoked_at, revoked_by_kind, revoked_by_id, revoke_reason`

// CreatePreauthorization stores one frozen grant.
func (e *exportAuthorizationRepo) CreatePreauthorization(ctx context.Context,
	grant domain.ExportPreauthorization) error {
	if err := grant.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	scopeJSON, err := json.Marshal(exportScopeJSON(grant.Scope))
	if err != nil {
		return fmt.Errorf("encode export preauthorization scope: %w", err)
	}
	categoriesJSON, err := json.Marshal(exportCategoriesJSON(grant.Categories))
	if err != nil {
		return fmt.Errorf("encode export preauthorization categories: %w", err)
	}
	revokedByKind, revokedByID := "", ""
	if grant.RevokedBy != nil {
		revokedByKind = string(grant.RevokedBy.Kind)
		revokedByID = grant.RevokedBy.ID
	}
	return e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO evidence_export_preauthorizations (
	id, grantee_kind, grantee_id, owning_user_id, scope_json, categories_json, format,
	allow_unscanned, note, created_by_kind, created_by_id, created_at, expires_at,
	expiry_reminded_at, revoked_at, revoked_by_kind, revoked_by_id, revoke_reason
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			grant.ID, grant.GranteeKind, grant.GranteeID, nullableUserID(grant.OwningUserID),
			string(scopeJSON), string(categoriesJSON), grant.Format, boolToInt(grant.AllowUnscanned),
			grant.Note, grant.CreatedBy.Kind, grant.CreatedBy.ID, formatTime(grant.CreatedAt),
			formatTime(grant.ExpiresAt), formatTimePtr(grant.ExpiryRemindedAt), formatTimePtr(grant.RevokedAt),
			nullableText(revokedByKind), nullableText(revokedByID), nullableText(grant.RevokeReason),
		); err != nil {
			return fmt.Errorf("create export preauthorization: %w", mapError(err))
		}
		return nil
	})
}

// GetPreauthorization returns one grant.
func (e *exportAuthorizationRepo) GetPreauthorization(ctx context.Context,
	id string) (domain.ExportPreauthorization, error) {
	if strings.TrimSpace(id) == "" {
		return domain.ExportPreauthorization{}, fmt.Errorf("%w: an export preauthorization id is required",
			persistence.ErrInvalidRecord)
	}
	grant, err := scanExportAuthorization(e.r.read().QueryRowContext(ctx, `
SELECT `+exportAuthorizationColumns+`
  FROM evidence_export_preauthorizations
 WHERE id = ?`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ExportPreauthorization{}, persistence.ErrNotFound
		}
		return domain.ExportPreauthorization{}, fmt.Errorf("read export preauthorization: %w", err)
	}
	return grant, nil
}

// GetActivePreauthorization returns the newest unrevoked, unexpired grant for one grantee.
func (e *exportAuthorizationRepo) GetActivePreauthorization(ctx context.Context,
	kind domain.PrincipalKind, id string, now domain.Timestamp) (domain.ExportPreauthorization, error) {
	if strings.TrimSpace(id) == "" || now.IsZero() {
		return domain.ExportPreauthorization{}, persistence.ErrNotFound
	}
	grant, err := scanExportAuthorization(e.r.read().QueryRowContext(ctx, `
SELECT `+exportAuthorizationColumns+`
  FROM evidence_export_preauthorizations
 WHERE grantee_kind = ? AND grantee_id = ? AND revoked_at IS NULL AND expires_at > ?
 ORDER BY created_at DESC, id DESC
 LIMIT 1`, kind, id, formatTime(now)))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ExportPreauthorization{}, persistence.ErrNotFound
		}
		return domain.ExportPreauthorization{}, fmt.Errorf("read active export preauthorization: %w", err)
	}
	if !grant.ActiveAt(now) {
		return domain.ExportPreauthorization{}, persistence.ErrNotFound
	}
	return grant, nil
}

// ListPreauthorizations returns one cursor page, newest first.
func (e *exportAuthorizationRepo) ListPreauthorizations(ctx context.Context,
	filter persistence.ExportAuthorizationFilter, page persistence.Page) (persistence.ExportAuthorizationPage, error) {
	limit := clampLimit(page.Limit)
	cursorKey, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.ExportAuthorizationPage{}, err
	}
	query := strings.Builder{}
	query.WriteString(`SELECT ` + exportAuthorizationColumns + `
  FROM evidence_export_preauthorizations
 WHERE 1 = 1`)
	args := make([]any, 0, 8)
	if filter.GranteeKind != nil {
		query.WriteString(" AND grantee_kind = ?")
		args = append(args, string(*filter.GranteeKind))
	}
	if filter.GranteeID != "" {
		query.WriteString(" AND grantee_id = ?")
		args = append(args, filter.GranteeID)
	}
	if filter.Status != nil {
		switch *filter.Status {
		case domain.ExportPreauthorizationActive:
			if filter.Now.IsZero() {
				return persistence.ExportAuthorizationPage{}, fmt.Errorf(
					"%w: an active preauthorization filter requires an instant", persistence.ErrInvalidRecord)
			}
			query.WriteString(" AND revoked_at IS NULL AND expires_at > ?")
			args = append(args, formatTime(filter.Now))
		case domain.ExportPreauthorizationRevoked:
			query.WriteString(" AND revoked_at IS NOT NULL")
		case domain.ExportPreauthorizationExpired:
			if filter.Now.IsZero() {
				return persistence.ExportAuthorizationPage{}, fmt.Errorf(
					"%w: an expired preauthorization filter requires an instant", persistence.ErrInvalidRecord)
			}
			query.WriteString(" AND revoked_at IS NULL AND expires_at <= ?")
			args = append(args, formatTime(filter.Now))
		default:
			return persistence.ExportAuthorizationPage{}, fmt.Errorf(
				"%w: undeclared preauthorization status %q", persistence.ErrInvalidRecord, *filter.Status)
		}
	}
	if cursorKey != "" {
		parts := strings.SplitN(cursorKey, "|", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return persistence.ExportAuthorizationPage{}, persistence.ErrEmptyPage
		}
		query.WriteString(" AND (created_at < ? OR (created_at = ? AND id < ?))")
		args = append(args, parts[0], parts[0], parts[1])
	}
	query.WriteString(" ORDER BY created_at DESC, id DESC LIMIT ?")
	args = append(args, limit+1)

	rows, err := e.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.ExportAuthorizationPage{}, fmt.Errorf("list export preauthorizations: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]domain.ExportPreauthorization, 0, limit)
	for rows.Next() {
		grant, scanErr := scanExportAuthorization(rows)
		if scanErr != nil {
			return persistence.ExportAuthorizationPage{}, scanErr
		}
		items = append(items, grant)
	}
	if err := rows.Err(); err != nil {
		return persistence.ExportAuthorizationPage{}, fmt.Errorf("iterate export preauthorizations: %w", err)
	}
	result := persistence.ExportAuthorizationPage{}
	if len(items) > limit {
		items = items[:limit]
		result.HasMore = true
		last := items[len(items)-1]
		result.NextCursor = encodeCursor(formatTime(last.CreatedAt) + "|" + last.ID)
	}
	result.Items = items
	return result, nil
}

// RevokePreauthorization records the one-way revocation and returns the updated grant.
func (e *exportAuthorizationRepo) RevokePreauthorization(ctx context.Context, id string,
	revokedAt domain.Timestamp, revokedBy domain.Principal,
	reason string) (domain.ExportPreauthorization, error) {
	if strings.TrimSpace(id) == "" {
		return domain.ExportPreauthorization{}, fmt.Errorf("%w: an export preauthorization id is required",
			persistence.ErrInvalidRecord)
	}
	var revoked domain.ExportPreauthorization
	err := e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		grant, err := scanExportAuthorization(tx.QueryRowContext(ctx, `
SELECT `+exportAuthorizationColumns+`
  FROM evidence_export_preauthorizations
 WHERE id = ?`, id))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return persistence.ErrNotFound
			}
			return err
		}
		if err := grant.Revoke(revokedBy, reason, revokedAt); err != nil {
			if grant.RevokedAt != nil {
				return persistence.ErrConflict
			}
			return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
		}
		result, err := tx.ExecContext(ctx, `
UPDATE evidence_export_preauthorizations
   SET revoked_at = ?, revoked_by_kind = ?, revoked_by_id = ?, revoke_reason = ?
 WHERE id = ? AND revoked_at IS NULL`,
			formatTime(*grant.RevokedAt), grant.RevokedBy.Kind, grant.RevokedBy.ID,
			grant.RevokeReason, grant.ID)
		if err != nil {
			return fmt.Errorf("revoke export preauthorization: %w", mapError(err))
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read export preauthorization revocation result: %w", err)
		}
		if affected == 0 {
			return persistence.ErrConflict
		}
		revoked = grant
		return nil
	})
	if err != nil {
		return domain.ExportPreauthorization{}, err
	}
	return revoked, nil
}

// ListPreauthorizationsDueForExpiryReminder returns active grants inside the reminder window.
func (e *exportAuthorizationRepo) ListPreauthorizationsDueForExpiryReminder(ctx context.Context,
	now, before domain.Timestamp, limit int) ([]domain.ExportPreauthorization, error) {
	if now.IsZero() || before.IsZero() || !before.After(now) {
		return nil, fmt.Errorf("%w: a reminder window requires a positive interval",
			persistence.ErrInvalidRecord)
	}
	if limit <= 0 {
		limit = persistence.DefaultPageLimit
	}
	rows, err := e.r.read().QueryContext(ctx, `
SELECT `+exportAuthorizationColumns+`
  FROM evidence_export_preauthorizations
 WHERE revoked_at IS NULL
   AND expiry_reminded_at IS NULL
   AND expires_at > ?
   AND expires_at <= ?
 ORDER BY expires_at ASC, id ASC
 LIMIT ?`, formatTime(now), formatTime(before), limit)
	if err != nil {
		return nil, fmt.Errorf("list export preauthorizations due for reminder: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]domain.ExportPreauthorization, 0, limit)
	for rows.Next() {
		grant, scanErr := scanExportAuthorization(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, grant)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate export preauthorizations due for reminder: %w", err)
	}
	return items, nil
}

// MarkPreauthorizationReminded writes the one-shot expiry marker with a compare-and-set on the
// frozen expiry instant. It never changes scope, expiry, revocation or Q294 policy.
func (e *exportAuthorizationRepo) MarkPreauthorizationReminded(ctx context.Context, id string,
	expectedExpiresAt, remindedAt domain.Timestamp) error {
	if strings.TrimSpace(id) == "" || expectedExpiresAt.IsZero() || remindedAt.IsZero() {
		return fmt.Errorf("%w: a preauthorization id and instants are required",
			persistence.ErrInvalidRecord)
	}
	return e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `
UPDATE evidence_export_preauthorizations
   SET expiry_reminded_at = ?
 WHERE id = ?
   AND revoked_at IS NULL
   AND expiry_reminded_at IS NULL
   AND expires_at = ?`,
			formatTime(remindedAt), id, formatTime(expectedExpiresAt))
		if err != nil {
			return fmt.Errorf("mark export preauthorization reminded: %w", mapError(err))
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read export preauthorization reminder result: %w", err)
		}
		if affected == 0 {
			return persistence.ErrConflict
		}
		return nil
	})
}

// exportScopeJSON is the stored scope shape. Field names are lower_snake_case so a direct SQL
// reader can inspect the document without a second mapping.
type storedExportScope struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
}

// exportScopeJSON converts a validated scope list for storage.
func exportScopeJSON(scope []domain.ResourceScope) []storedExportScope {
	out := make([]storedExportScope, 0, len(scope))
	for _, entry := range scope {
		out = append(out, storedExportScope{Type: string(entry.Type), ID: entry.ID})
	}
	return out
}

// exportCategoriesJSON converts a validated category whitelist for storage.
func exportCategoriesJSON(categories []domain.EvidenceKind) []string {
	out := make([]string, 0, len(categories))
	for _, category := range categories {
		out = append(out, string(category))
	}
	return out
}

// scanExportAuthorization reads one row and re-validates it through the domain model.
func scanExportAuthorization(scanner interface{ Scan(...any) error }) (domain.ExportPreauthorization, error) {
	var (
		grant            domain.ExportPreauthorization
		granteeKind      string
		owningUserID     sql.NullString
		scopeJSON        string
		categoriesJSON   string
		format           string
		allowUnscanned   int
		createdByKind    string
		createdAt        string
		expiresAt        string
		expiryRemindedAt sql.NullString
		revokedAt        sql.NullString
		revokedByKind    sql.NullString
		revokedByID      sql.NullString
		revokeReason     sql.NullString
	)
	if err := scanner.Scan(
		&grant.ID, &granteeKind, &grant.GranteeID, &owningUserID, &scopeJSON, &categoriesJSON,
		&format, &allowUnscanned, &grant.Note, &createdByKind, &grant.CreatedBy.ID, &createdAt,
		&expiresAt, &expiryRemindedAt, &revokedAt, &revokedByKind, &revokedByID, &revokeReason,
	); err != nil {
		return domain.ExportPreauthorization{}, err
	}
	grant.GranteeKind = domain.PrincipalKind(granteeKind)
	grant.CreatedBy.Kind = domain.PrincipalKind(createdByKind)
	if owningUserID.Valid {
		owner := owningUserID.String
		grant.OwningUserID = &owner
	}
	var scope []storedExportScope
	if err := json.Unmarshal([]byte(scopeJSON), &scope); err != nil {
		return domain.ExportPreauthorization{}, fmt.Errorf("%w: decode export preauthorization scope: %w",
			persistence.ErrCorrupt, err)
	}
	for _, entry := range scope {
		validated, err := domain.NewResourceScope(domain.ScopeType(entry.Type), entry.ID)
		if err != nil {
			return domain.ExportPreauthorization{}, fmt.Errorf("%w: export preauthorization scope: %w",
				persistence.ErrCorrupt, err)
		}
		grant.Scope = append(grant.Scope, validated)
	}
	var categories []string
	if err := json.Unmarshal([]byte(categoriesJSON), &categories); err != nil {
		return domain.ExportPreauthorization{}, fmt.Errorf("%w: decode export preauthorization categories: %w",
			persistence.ErrCorrupt, err)
	}
	for _, category := range categories {
		grant.Categories = append(grant.Categories, domain.EvidenceKind(category))
	}
	grant.Format = domain.ExportFormat(format)
	grant.AllowUnscanned = allowUnscanned == 1
	var err error
	if grant.CreatedAt, err = parseTime(createdAt); err != nil {
		return domain.ExportPreauthorization{}, fmt.Errorf("%w: export preauthorization created_at: %w",
			persistence.ErrCorrupt, err)
	}
	if grant.ExpiresAt, err = parseTime(expiresAt); err != nil {
		return domain.ExportPreauthorization{}, fmt.Errorf("%w: export preauthorization expires_at: %w",
			persistence.ErrCorrupt, err)
	}
	if expiryRemindedAt.Valid {
		instant, err := parseTime(expiryRemindedAt.String)
		if err != nil {
			return domain.ExportPreauthorization{}, fmt.Errorf("%w: export preauthorization expiry_reminded_at: %w",
				persistence.ErrCorrupt, err)
		}
		grant.ExpiryRemindedAt = &instant
	}
	if revokedAt.Valid {
		instant, err := parseTime(revokedAt.String)
		if err != nil {
			return domain.ExportPreauthorization{}, fmt.Errorf("%w: export preauthorization revoked_at: %w",
				persistence.ErrCorrupt, err)
		}
		grant.RevokedAt = &instant
		revokedBy := domain.Principal{Kind: domain.PrincipalKind(revokedByKind.String), ID: revokedByID.String}
		grant.RevokedBy = &revokedBy
		grant.RevokeReason = revokeReason.String
	}
	if err := grant.Validate(); err != nil {
		return domain.ExportPreauthorization{}, fmt.Errorf("%w: export preauthorization %q is invalid: %w",
			persistence.ErrCorrupt, grant.ID, err)
	}
	return grant, nil
}

// nullableString renders an optional identity for storage.
func nullableUserID(value *domain.UserID) any {
	if value == nil || strings.TrimSpace(*value) == "" {
		return nil
	}
	return *value
}

// nullableText renders an optional non-empty string for storage.
func nullableText(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}
