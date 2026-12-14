package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// redactionRepo implements the two-stage redaction and quarantine storage owned by Issue #45.
//
// The repository only creates and reads runs, decisions and quarantine records. Write-once is
// enforced twice: there is no update or delete method on this type, and migration 0029 installs
// BEFORE UPDATE/DELETE triggers so a direct statement fails too. A read re-verifies the stored run
// against its frozen digest before it hands the run to a service.
type redactionRepo struct {
	r *repos
}

var _ persistence.EvidenceRedactionRepository = (*redactionRepo)(nil)

// defaultQuarantineLimit bounds a quarantine report page.
const (
	defaultQuarantineLimit = 50
	maxQuarantineLimit     = 200
)

// redactionRunColumns is the projection shared by every run read.
const redactionRunColumns = `
	id, snapshot_id, task_id, format, allow_unscanned, rule_set_version, profile,
	collection_pass, export_pass, content_digest, document_count, attachment_count,
	quarantined_count, excluded_count, created_by_kind, created_by_id, created_by_agent_id, created_at`

// CreateRun stores one frozen run and everything it decided in one transaction.
func (e *redactionRepo) CreateRun(ctx context.Context, run domain.EvidenceRedactionRun) error {
	// Re-verify before writing: an in-memory run whose digest does not cover its content must never
	// reach storage, because a reader could not tell the difference afterwards.
	if err := run.Verify(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if err := run.Redaction.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	for _, attachment := range run.Attachments {
		if err := attachment.Validate(); err != nil {
			return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
		}
	}
	for _, entry := range run.Quarantine {
		if err := entry.Validate(); err != nil {
			return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
		}
	}
	collection, err := marshalJSON(newRedactionPassDocument(run.Redaction.Passes[0]), "{}")
	if err != nil {
		return fmt.Errorf("%w: encode collection pass: %w", persistence.ErrInvalidRecord, err)
	}
	export, err := marshalJSON(newRedactionPassDocument(run.Redaction.Passes[1]), "{}")
	if err != nil {
		return fmt.Errorf("%w: encode export pass: %w", persistence.ErrInvalidRecord, err)
	}
	return e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO evidence_redaction_runs (
	id, snapshot_id, task_id, format, allow_unscanned, rule_set_version, profile,
	collection_pass, export_pass, content_digest, document_count, attachment_count,
	quarantined_count, excluded_count, created_by_kind, created_by_id, created_by_agent_id,
	created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			run.ID, run.SnapshotID, run.TaskID, string(run.Format), boolToInt(run.AllowUnscanned),
			run.Redaction.RuleSetVersion, string(run.Redaction.Profile), collection, export,
			run.ContentDigest, len(run.Documents), len(run.Attachments),
			len(run.Quarantine), run.ExcludedCount(),
			string(run.CreatedBy.Kind), run.CreatedBy.ID, nullStringPtr(run.CreatedByAgentID),
			formatTime(run.CreatedAt),
		)
		if err != nil {
			return fmt.Errorf("create evidence redaction run: %w", err)
		}
		for _, document := range run.Documents {
			if _, err := tx.ExecContext(ctx, `
INSERT INTO evidence_redaction_documents (
	run_id, name, input_digest, output_digest, field_count, changed
) VALUES (?, ?, ?, ?, ?, ?)`,
				run.ID, document.Name, document.InputDigest, document.OutputDigest,
				document.FieldCount, boolToInt(document.Changed)); err != nil {
				return fmt.Errorf("create redacted document %q: %w", document.Name, err)
			}
		}
		for _, attachment := range run.Attachments {
			if err := insertAttachmentDecision(ctx, tx, run.ID, attachment); err != nil {
				return err
			}
		}
		for _, entry := range run.Quarantine {
			if _, err := tx.ExecContext(ctx, `
INSERT INTO evidence_quarantine (
	run_id, attachment_id, path, reason, detection, content_digest, size_bytes,
	detected_type, quarantined_at, expires_at, original_signature_version
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				run.ID, entry.AttachmentID, entry.Path, string(entry.Reason), entry.Detection,
				entry.ContentDigest, entry.SizeBytes, entry.DetectedType,
				formatTime(entry.QuarantinedAt), formatTime(entry.ExpiresAt),
				entry.OriginalSignatureVersion); err != nil {
				return fmt.Errorf("create quarantine entry %q: %w", entry.AttachmentID, err)
			}
		}
		return nil
	})
}

// redactionPassDocument is the stored form of one pass.
//
// The domain type has no JSON tags on purpose: an internal value should not be pinned to a wire or
// column shape by accident. This document is the storage shape, with the lower_snake_case field
// names the schema's CHECK constraints extract, so a direct SQL reader and this repository agree on
// one spelling.
type redactionPassDocument struct {
	Stage              string         `json:"stage"`
	RuleSetVersion     string         `json:"rule_set_version"`
	Profile            string         `json:"profile"`
	Rules              []string       `json:"rules"`
	CategoryCounts     map[string]int `json:"category_counts"`
	RedactedFieldCount int            `json:"redacted_field_count"`
	Changed            bool           `json:"changed"`
	At                 string         `json:"at"`
}

// newRedactionPassDocument renders one pass for storage.
func newRedactionPassDocument(pass domain.RedactionPass) redactionPassDocument {
	rules := make([]string, 0, len(pass.Rules))
	for _, rule := range pass.Rules {
		rules = append(rules, string(rule))
	}
	counts := make(map[string]int, len(pass.CategoryCounts))
	for category, count := range pass.CategoryCounts {
		counts[string(category)] = count
	}
	return redactionPassDocument{
		Stage:              string(pass.Stage),
		RuleSetVersion:     pass.RuleSetVersion,
		Profile:            string(pass.Profile),
		Rules:              rules,
		CategoryCounts:     counts,
		RedactedFieldCount: pass.RedactedFieldCount,
		Changed:            pass.Changed,
		At:                 formatTime(pass.At),
	}
}

// decodeRedactionPass reads one stored pass back into the domain value.
func decodeRedactionPass(raw string) (domain.RedactionPass, error) {
	var document redactionPassDocument
	if err := unmarshalJSON(raw, &document); err != nil {
		return domain.RedactionPass{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	at, err := parseTime(document.At)
	if err != nil {
		return domain.RedactionPass{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	pass := domain.RedactionPass{
		Stage:              domain.RedactionStage(document.Stage),
		RuleSetVersion:     document.RuleSetVersion,
		Profile:            domain.RedactionProfile(document.Profile),
		Rules:              make([]domain.RedactionRule, 0, len(document.Rules)),
		CategoryCounts:     make(map[domain.RedactionCategory]int, len(document.CategoryCounts)),
		RedactedFieldCount: document.RedactedFieldCount,
		Changed:            document.Changed,
		At:                 at,
	}
	for _, rule := range document.Rules {
		pass.Rules = append(pass.Rules, domain.RedactionRule(rule))
	}
	for category, count := range document.CategoryCounts {
		pass.CategoryCounts[domain.RedactionCategory(category)] = count
	}
	if err := pass.Validate(); err != nil {
		return domain.RedactionPass{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	return pass, nil
}

// insertAttachmentDecision stores one attachment decision and its scan report.
func insertAttachmentDecision(ctx context.Context, tx dbTX, runID string,
	attachment domain.AttachmentScan) error {
	archive, err := marshalJSON(attachment.Scan.Archive, "null")
	if err != nil {
		return fmt.Errorf("%w: encode archive report: %w", persistence.ErrInvalidRecord, err)
	}
	var signatureDate any
	if attachment.Scan.SignatureDate != nil {
		signatureDate = formatTime(*attachment.Scan.SignatureDate)
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO evidence_redaction_attachments (
	run_id, attachment_id, path, declared_type, detected_type, size_bytes, content_digest,
	status, scan_status, scan_engine, scan_engine_version, signature_version, signature_date,
	signature_stale, detection, detail, archive_report, scanned_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		runID, attachment.ID, attachment.Path, attachment.DeclaredType, attachment.DetectedType,
		attachment.SizeBytes, attachment.ContentDigest, string(attachment.Status),
		string(attachment.Scan.Status), attachment.Scan.Engine, attachment.Scan.EngineVersion,
		attachment.Scan.SignatureVersion, signatureDate, boolToInt(attachment.Scan.SignatureStale),
		attachment.Scan.Detection, attachment.Scan.Detail, archive,
		formatTime(attachment.Scan.ScannedAt))
	if err != nil {
		return fmt.Errorf("create attachment decision %q: %w", attachment.ID, err)
	}
	return nil
}

// GetRun returns one stored run with its documents, decisions and quarantine rows.
func (e *redactionRepo) GetRun(ctx context.Context, id string) (domain.EvidenceRedactionRun, error) {
	if strings.TrimSpace(id) == "" {
		return domain.EvidenceRedactionRun{}, fmt.Errorf("%w: a redaction run id is required",
			persistence.ErrInvalidRecord)
	}
	run, err := readRedactionRun(e.r.read().QueryRowContext(ctx,
		`SELECT`+redactionRunColumns+` FROM evidence_redaction_runs WHERE id = ?`, id))
	if err != nil {
		return domain.EvidenceRedactionRun{}, err
	}
	if err := e.loadRunContent(ctx, e.r.read(), &run); err != nil {
		return domain.EvidenceRedactionRun{}, err
	}
	if err := run.Verify(); err != nil {
		return domain.EvidenceRedactionRun{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	return run, nil
}

// ListRuns returns every run of one snapshot, newest first.
func (e *redactionRepo) ListRuns(ctx context.Context,
	snapshotID domain.EvidenceSnapshotID) ([]domain.EvidenceRedactionRun, error) {
	if strings.TrimSpace(snapshotID) == "" {
		return nil, fmt.Errorf("%w: a snapshot id is required", persistence.ErrInvalidRecord)
	}
	rows, err := e.r.read().QueryContext(ctx,
		`SELECT`+redactionRunColumns+` FROM evidence_redaction_runs
		  WHERE snapshot_id = ? ORDER BY created_at DESC, id DESC`, snapshotID)
	if err != nil {
		return nil, fmt.Errorf("list evidence redaction runs: %w", err)
	}
	runs := make([]domain.EvidenceRedactionRun, 0, 2)
	for rows.Next() {
		run, err := scanRedactionRun(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		runs = append(runs, run)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate evidence redaction runs: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close evidence redaction runs: %w", err)
	}
	for index := range runs {
		if err := e.loadRunContent(ctx, e.r.read(), &runs[index]); err != nil {
			return nil, err
		}
		if err := runs[index].Verify(); err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
	}
	return runs, nil
}

// loadRunContent attaches documents, attachment decisions and quarantine entries to one run header.
func (e *redactionRepo) loadRunContent(ctx context.Context, reader dbTX,
	run *domain.EvidenceRedactionRun) error {
	documents, err := readRedactedDocuments(ctx, reader, run.ID)
	if err != nil {
		return err
	}
	run.Documents = documents
	attachments, err := readAttachmentDecisions(ctx, reader, run.ID)
	if err != nil {
		return err
	}
	run.Attachments = attachments
	quarantine, err := readQuarantineEntries(ctx, reader, run.ID)
	if err != nil {
		return err
	}
	run.Quarantine = quarantine
	return nil
}

// readRedactionRun scans one run header.
func readRedactionRun(row scanRow) (domain.EvidenceRedactionRun, error) {
	var (
		run              domain.EvidenceRedactionRun
		format           string
		allowUnscanned   int
		ruleSetVersion   string
		profile          string
		collectionPass   string
		exportPass       string
		createdByKind    string
		createdByAgentID sql.NullString
		createdAt        string
	)
	if err := row.Scan(
		&run.ID, &run.SnapshotID, &run.TaskID, &format, &allowUnscanned, &ruleSetVersion,
		&profile, &collectionPass, &exportPass, &run.ContentDigest, new(int), new(int),
		new(int), new(int), &createdByKind, &run.CreatedBy.ID, &createdByAgentID, &createdAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.EvidenceRedactionRun{}, persistence.ErrNotFound
		}
		return domain.EvidenceRedactionRun{}, fmt.Errorf("read evidence redaction run: %w", err)
	}
	run.Format = domain.ExportFormat(format)
	run.AllowUnscanned = allowUnscanned == 1
	run.Redaction.RuleSetVersion = ruleSetVersion
	run.Redaction.Profile = domain.RedactionProfile(profile)
	run.Redaction.Passes = make([]domain.RedactionPass, 0, 2)
	collection, err := decodeRedactionPass(collectionPass)
	if err != nil {
		return domain.EvidenceRedactionRun{}, err
	}
	export, err := decodeRedactionPass(exportPass)
	if err != nil {
		return domain.EvidenceRedactionRun{}, err
	}
	run.Redaction.Passes = append(run.Redaction.Passes, collection, export)
	run.CreatedBy.Kind = domain.PrincipalKind(createdByKind)
	run.CreatedByAgentID = stringPtr(createdByAgentID)
	parsedAt, err := parseTime(createdAt)
	if err != nil {
		return domain.EvidenceRedactionRun{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	run.CreatedAt = parsedAt
	return run, nil
}

// scanRedactionRun reads one run from a multi-row query.
func scanRedactionRun(rows *sql.Rows) (domain.EvidenceRedactionRun, error) {
	var (
		run              domain.EvidenceRedactionRun
		format           string
		allowUnscanned   int
		ruleSetVersion   string
		profile          string
		collectionPass   string
		exportPass       string
		createdByKind    string
		createdByAgentID sql.NullString
		createdAt        string
	)
	if err := rows.Scan(
		&run.ID, &run.SnapshotID, &run.TaskID, &format, &allowUnscanned, &ruleSetVersion,
		&profile, &collectionPass, &exportPass, &run.ContentDigest, new(int), new(int),
		new(int), new(int), &createdByKind, &run.CreatedBy.ID, &createdByAgentID, &createdAt,
	); err != nil {
		return domain.EvidenceRedactionRun{}, fmt.Errorf("scan evidence redaction run: %w", err)
	}
	run.Format = domain.ExportFormat(format)
	run.AllowUnscanned = allowUnscanned == 1
	run.Redaction.RuleSetVersion = ruleSetVersion
	run.Redaction.Profile = domain.RedactionProfile(profile)
	collection, err := decodeRedactionPass(collectionPass)
	if err != nil {
		return domain.EvidenceRedactionRun{}, err
	}
	export, err := decodeRedactionPass(exportPass)
	if err != nil {
		return domain.EvidenceRedactionRun{}, err
	}
	run.Redaction.Passes = []domain.RedactionPass{collection, export}
	run.CreatedBy.Kind = domain.PrincipalKind(createdByKind)
	run.CreatedByAgentID = stringPtr(createdByAgentID)
	parsedAt, err := parseTime(createdAt)
	if err != nil {
		return domain.EvidenceRedactionRun{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	run.CreatedAt = parsedAt
	return run, nil
}

// readRedactedDocuments reads one run's document records.
func readRedactedDocuments(ctx context.Context, reader dbTX,
	runID string) ([]domain.RedactedDocumentRecord, error) {
	rows, err := reader.QueryContext(ctx, `
SELECT name, input_digest, output_digest, field_count, changed
FROM evidence_redaction_documents WHERE run_id = ? ORDER BY name ASC`, runID)
	if err != nil {
		return nil, fmt.Errorf("read redacted documents: %w", err)
	}
	defer func() { _ = rows.Close() }()
	documents := make([]domain.RedactedDocumentRecord, 0, 4)
	for rows.Next() {
		var (
			document domain.RedactedDocumentRecord
			changed  int
		)
		if err := rows.Scan(&document.Name, &document.InputDigest, &document.OutputDigest,
			&document.FieldCount, &changed); err != nil {
			return nil, fmt.Errorf("scan redacted document: %w", err)
		}
		document.Changed = changed == 1
		documents = append(documents, document)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate redacted documents: %w", err)
	}
	return documents, nil
}

// readAttachmentDecisions reads one run's attachment decisions.
func readAttachmentDecisions(ctx context.Context, reader dbTX,
	runID string) ([]domain.AttachmentScan, error) {
	rows, err := reader.QueryContext(ctx, `
SELECT attachment_id, path, declared_type, detected_type, size_bytes, content_digest,
	status, scan_status, scan_engine, scan_engine_version, signature_version, signature_date,
	signature_stale, detection, detail, archive_report, scanned_at
FROM evidence_redaction_attachments WHERE run_id = ? ORDER BY path ASC`, runID)
	if err != nil {
		return nil, fmt.Errorf("read attachment decisions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	attachments := make([]domain.AttachmentScan, 0, 4)
	for rows.Next() {
		var (
			attachment     domain.AttachmentScan
			status         string
			scanStatus     string
			signatureDate  sql.NullString
			signatureStale int
			archiveReport  string
			scannedAt      string
		)
		if err := rows.Scan(
			&attachment.ID, &attachment.Path, &attachment.DeclaredType, &attachment.DetectedType,
			&attachment.SizeBytes, &attachment.ContentDigest, &status, &scanStatus,
			&attachment.Scan.Engine, &attachment.Scan.EngineVersion,
			&attachment.Scan.SignatureVersion, &signatureDate, &signatureStale,
			&attachment.Scan.Detection, &attachment.Scan.Detail, &archiveReport, &scannedAt,
		); err != nil {
			return nil, fmt.Errorf("scan attachment decision: %w", err)
		}
		attachment.Status = contract.ManifestEntryStatus(status)
		attachment.Scan.Status = domain.ScanStatus(scanStatus)
		attachment.Scan.SignatureStale = signatureStale == 1
		if signatureDate.Valid && signatureDate.String != "" {
			parsed, err := parseTime(signatureDate.String)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
			}
			attachment.Scan.SignatureDate = &parsed
		}
		if err := unmarshalJSON(archiveReport, &attachment.Scan.Archive); err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		parsedAt, err := parseTime(scannedAt)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		attachment.Scan.ScannedAt = parsedAt
		attachments = append(attachments, attachment)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate attachment decisions: %w", err)
	}
	return attachments, nil
}

// readQuarantineEntries reads one run's quarantine rows.
func readQuarantineEntries(ctx context.Context, reader dbTX,
	runID string) ([]domain.QuarantineEntry, error) {
	rows, err := reader.QueryContext(ctx, `
SELECT run_id, attachment_id, path, reason, detection, content_digest, size_bytes,
	detected_type, quarantined_at, expires_at, original_signature_version
FROM evidence_quarantine WHERE run_id = ? ORDER BY attachment_id ASC`, runID)
	if err != nil {
		return nil, fmt.Errorf("read quarantine entries: %w", err)
	}
	defer func() { _ = rows.Close() }()
	entries := make([]domain.QuarantineEntry, 0, 2)
	for rows.Next() {
		var (
			entry         domain.QuarantineEntry
			reason        string
			quarantinedAt string
			expiresAt     string
		)
		if err := rows.Scan(
			&entry.RunID, &entry.AttachmentID, &entry.Path, &reason, &entry.Detection,
			&entry.ContentDigest, &entry.SizeBytes, &entry.DetectedType, &quarantinedAt,
			&expiresAt, &entry.OriginalSignatureVersion,
		); err != nil {
			return nil, fmt.Errorf("scan quarantine entry: %w", err)
		}
		entry.Reason = domain.QuarantineReason(reason)
		parsedQuarantined, err := parseTime(quarantinedAt)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		parsedExpires, err := parseTime(expiresAt)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		entry.QuarantinedAt = parsedQuarantined
		entry.ExpiresAt = parsedExpires
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate quarantine entries: %w", err)
	}
	return entries, nil
}

// ListQuarantine returns one scope-filtered cursor page of quarantine entries, newest first.
//
// Visibility is derived from the snapshot the run belongs to: a quarantine entry names no node of
// its own, so the scope predicate joins through the run to the snapshot's node index. A run whose
// snapshot covers a node outside the caller's grant is withheld whole, and PartiallyVisible says
// how many such rows matched.
func (e *redactionRepo) ListQuarantine(ctx context.Context, filter persistence.QuarantineFilter,
	page persistence.Page) (persistence.QuarantinePage, error) {
	limit := page.Limit
	switch {
	case limit <= 0:
		limit = defaultQuarantineLimit
	case limit > maxQuarantineLimit:
		limit = maxQuarantineLimit
	}
	var (
		query strings.Builder
		args  []any
	)
	query.WriteString(`SELECT q.run_id, q.attachment_id, q.path, q.reason, q.detection,
	q.content_digest, q.size_bytes, q.detected_type, q.quarantined_at, q.expires_at,
	q.original_signature_version
	FROM evidence_quarantine q
	JOIN evidence_redaction_runs r ON r.id = q.run_id
	WHERE 1 = 1`)
	if filter.RunID != nil {
		query.WriteString(" AND q.run_id = ?")
		args = append(args, *filter.RunID)
	}
	if filter.SnapshotID != nil {
		query.WriteString(" AND r.snapshot_id = ?")
		args = append(args, *filter.SnapshotID)
	}
	if filter.ActiveAt != nil {
		query.WriteString(" AND q.expires_at >= ?")
		args = append(args, formatTime(*filter.ActiveAt))
	}
	if !filter.IncludeReleased {
		query.WriteString(` AND NOT EXISTS (
			SELECT 1 FROM evidence_quarantine_releases rel
			WHERE rel.run_id = q.run_id AND rel.attachment_id = q.attachment_id)`)
	}
	appendQuarantineScope(&query, &args, filter)
	if cursor, err := decodeEvidenceCursor(page.Cursor); err != nil {
		return persistence.QuarantinePage{}, err
	} else if cursor != nil {
		query.WriteString(` AND (q.quarantined_at < ? OR (q.quarantined_at = ? AND q.attachment_id < ?))`)
		args = append(args, formatTime(cursor.instant), formatTime(cursor.instant), cursor.id)
	}
	query.WriteString(" ORDER BY q.quarantined_at DESC, q.attachment_id DESC LIMIT ?")
	args = append(args, limit+1)

	partiallyVisible, err := e.countPartiallyVisibleQuarantine(ctx, filter)
	if err != nil {
		return persistence.QuarantinePage{}, err
	}
	rows, err := e.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.QuarantinePage{}, fmt.Errorf("list quarantine entries: %w", err)
	}
	defer func() { _ = rows.Close() }()
	result := persistence.QuarantinePage{
		Items:            make([]domain.QuarantineEntry, 0, limit),
		PartiallyVisible: partiallyVisible,
	}
	for rows.Next() {
		var (
			entry         domain.QuarantineEntry
			reason        string
			quarantinedAt string
			expiresAt     string
		)
		if err := rows.Scan(
			&entry.RunID, &entry.AttachmentID, &entry.Path, &reason, &entry.Detection,
			&entry.ContentDigest, &entry.SizeBytes, &entry.DetectedType, &quarantinedAt,
			&expiresAt, &entry.OriginalSignatureVersion,
		); err != nil {
			return persistence.QuarantinePage{}, fmt.Errorf("scan quarantine entry: %w", err)
		}
		entry.Reason = domain.QuarantineReason(reason)
		parsedQuarantined, err := parseTime(quarantinedAt)
		if err != nil {
			return persistence.QuarantinePage{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		parsedExpires, err := parseTime(expiresAt)
		if err != nil {
			return persistence.QuarantinePage{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		entry.QuarantinedAt = parsedQuarantined
		entry.ExpiresAt = parsedExpires
		result.Items = append(result.Items, entry)
	}
	if err := rows.Err(); err != nil {
		return persistence.QuarantinePage{}, fmt.Errorf("iterate quarantine entries: %w", err)
	}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		result.HasMore = true
		last := result.Items[len(result.Items)-1]
		result.NextCursor = encodeEvidenceCursor(last.QuarantinedAt, last.AttachmentID)
	}
	return result, nil
}

// ReleaseQuarantine appends a false-positive release after validating its conditions.
func (e *redactionRepo) ReleaseQuarantine(ctx context.Context, release domain.QuarantineRelease) error {
	if err := release.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		// The release must point at a real quarantine row. The foreign key enforces it too, but a
		// clear ErrNotFound is friendlier than a constraint error for an adapter to map.
		var existing int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM evidence_quarantine WHERE run_id = ? AND attachment_id = ?`,
			release.RunID, release.AttachmentID).Scan(&existing); err != nil {
			return fmt.Errorf("check quarantine entry: %w", err)
		}
		if existing == 0 {
			return persistence.ErrNotFound
		}
		_, err := tx.ExecContext(ctx, `
INSERT INTO evidence_quarantine_releases (
	id, run_id, attachment_id, released_at, released_by_kind, released_by_id,
	reason, mfa_verified, rescan_status, rescan_signature_version, rescan_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			release.ID, release.RunID, release.AttachmentID, formatTime(release.ReleasedAt),
			string(release.ReleasedBy.Kind), release.ReleasedBy.ID, release.Reason,
			boolToInt(release.MFAVerified), string(release.RescanStatus),
			release.RescanSignatureVersion, formatTime(release.RescanAt))
		if err != nil {
			return fmt.Errorf("create quarantine release: %w", err)
		}
		return nil
	})
}

// appendQuarantineScope applies the caller's node scope to a quarantine query.
//
// The rule mirrors evidence snapshots: a row is visible only when every node its snapshot
// references is inside the caller's grant. An unrestricted caller sees everything; a scoped caller
// with no grant sees nothing; a snapshot that references no node is invisible to a node-scoped
// caller, because there is nothing to authorize the read against.
func appendQuarantineScope(query *strings.Builder, args *[]any, filter persistence.QuarantineFilter) {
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
	query.WriteString(" AND EXISTS (SELECT 1 FROM evidence_snapshot_nodes n WHERE n.snapshot_id = r.snapshot_id)")
	query.WriteString(" AND NOT EXISTS (SELECT 1 FROM evidence_snapshot_nodes n WHERE n.snapshot_id = r.snapshot_id AND NOT (")
	appendQuarantineGrant(query, args, filter, "n.node_id")
	query.WriteString("))")
}

// appendQuarantineGrant renders the node-grant predicate the quarantine scope uses.
func appendQuarantineGrant(query *strings.Builder, args *[]any,
	filter persistence.QuarantineFilter, column string) {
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

// countPartiallyVisibleQuarantine counts rows the filter matched that the caller's grant covers
// only in part. They are never returned; a non-zero count makes the service refuse the request
// instead of returning a page that looks complete.
func (e *redactionRepo) countPartiallyVisibleQuarantine(ctx context.Context,
	filter persistence.QuarantineFilter) (int, error) {
	if filter.Unrestricted {
		return 0, nil
	}
	if len(filter.AllowedNodeIDs) == 0 && len(filter.AllowedNodeGroupIDs) == 0 {
		return 0, nil
	}
	var (
		query strings.Builder
		args  []any
	)
	query.WriteString(`SELECT COUNT(*) FROM evidence_quarantine q
	JOIN evidence_redaction_runs r ON r.id = q.run_id
	WHERE 1 = 1`)
	if filter.RunID != nil {
		query.WriteString(" AND q.run_id = ?")
		args = append(args, *filter.RunID)
	}
	if filter.SnapshotID != nil {
		query.WriteString(" AND r.snapshot_id = ?")
		args = append(args, *filter.SnapshotID)
	}
	if filter.ActiveAt != nil {
		query.WriteString(" AND q.expires_at >= ?")
		args = append(args, formatTime(*filter.ActiveAt))
	}
	if !filter.IncludeReleased {
		query.WriteString(` AND NOT EXISTS (
			SELECT 1 FROM evidence_quarantine_releases rel
			WHERE rel.run_id = q.run_id AND rel.attachment_id = q.attachment_id)`)
	}
	query.WriteString(" AND EXISTS (SELECT 1 FROM evidence_snapshot_nodes n WHERE n.snapshot_id = r.snapshot_id AND (")
	appendQuarantineGrant(&query, &args, filter, "n.node_id")
	query.WriteString("))")
	query.WriteString(" AND EXISTS (SELECT 1 FROM evidence_snapshot_nodes n WHERE n.snapshot_id = r.snapshot_id AND NOT (")
	appendQuarantineGrant(&query, &args, filter, "n.node_id")
	query.WriteString("))")
	var count int
	if err := e.r.read().QueryRowContext(ctx, query.String(), args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("count partially visible quarantine entries: %w", err)
	}
	return count, nil
}

// ListQuarantineReleases reads the releases of one quarantine entry, oldest first.
//
// It is read-only and used by the service's report; the repository exposes no method to change a
// release, so the append-only rule holds at the API surface too.
func (e *redactionRepo) ListQuarantineReleases(ctx context.Context, runID, attachmentID string) ([]domain.QuarantineRelease, error) {
	rows, err := e.r.read().QueryContext(ctx, `
SELECT id, attachment_id, released_at, released_by_kind, released_by_id, reason,
	mfa_verified, rescan_status, rescan_signature_version, rescan_at
FROM evidence_quarantine_releases
WHERE run_id = ? AND attachment_id = ? ORDER BY released_at ASC, id ASC`, runID, attachmentID)
	if err != nil {
		return nil, fmt.Errorf("read quarantine releases: %w", err)
	}
	defer func() { _ = rows.Close() }()
	releases := make([]domain.QuarantineRelease, 0, 1)
	for rows.Next() {
		var (
			release     domain.QuarantineRelease
			releasedAt  string
			releasedBy  string
			mfaVerified int
			rescanState string
			rescanAt    string
		)
		if err := rows.Scan(&release.ID, &release.AttachmentID, &releasedAt, &releasedBy,
			&release.ReleasedBy.ID, &release.Reason, &mfaVerified, &rescanState,
			&release.RescanSignatureVersion, &rescanAt); err != nil {
			return nil, fmt.Errorf("scan quarantine release: %w", err)
		}
		release.RunID = runID
		release.ReleasedAt, err = parseTime(releasedAt)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		release.ReleasedBy.Kind = domain.PrincipalKind(releasedBy)
		release.MFAVerified = mfaVerified == 1
		release.RescanStatus = domain.ScanStatus(rescanState)
		release.RescanAt, err = parseTime(rescanAt)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		releases = append(releases, release)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate quarantine releases: %w", err)
	}
	return releases, nil
}
