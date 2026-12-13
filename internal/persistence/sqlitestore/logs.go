package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// logsRepo implements the registered-file allowlist owned by Issue #19.
//
// It stores configuration only. A log excerpt is never written here: the read path is
// interactive, bounded and redacted in memory, so this repository has no column that could
// retain a message.
type logsRepo struct {
	r *repos
}

var _ persistence.LogRepository = (*logsRepo)(nil)

// CreateLogSource inserts one registration.
func (l *logsRepo) CreateLogSource(ctx context.Context, source domain.LogSource) (domain.LogSource, error) {
	if err := validateLogSourceRecord(source); err != nil {
		return domain.LogSource{}, err
	}
	err := l.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		// A missing node is reported as not-found rather than as a foreign-key error, so the
		// service can distinguish "unknown node" from "duplicate path".
		var exists int
		if err := tx.QueryRowContext(ctx,
			`SELECT 1 FROM nodes WHERE id = ?`, source.NodeID).Scan(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return persistence.ErrNotFound
			}
			return fmt.Errorf("read node: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO log_sources (id, node_id, kind, target, display_name, created_by, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
			source.ID, source.NodeID, string(source.Kind), source.Target,
			source.DisplayName, source.CreatedBy, formatTime(source.CreatedAt)); err != nil {
			if isLogSourceConflict(err) {
				return persistence.ErrLogSourceConflict
			}
			return fmt.Errorf("insert log source: %w", err)
		}
		return nil
	})
	if err != nil {
		return domain.LogSource{}, err
	}
	return l.GetLogSource(ctx, source.NodeID, source.ID)
}

// isLogSourceConflict reports a unique (node, kind, target) violation.
//
// The database is the authority; the service re-reads the target after this error, so a
// concurrent duplicate is replayed instead of surfacing a driver detail.
func isLogSourceConflict(err error) bool {
	return errors.Is(err, persistence.ErrConflict) || errors.Is(err, persistence.ErrLogSourceConflict)
}

// ListLogSources returns one node's registrations.
func (l *logsRepo) ListLogSources(ctx context.Context, nodeID domain.NodeID) ([]domain.LogSource, error) {
	if nodeID == "" {
		return nil, fmt.Errorf("%w: node id is required", persistence.ErrInvalidRecord)
	}
	const query = `
SELECT id, node_id, kind, target, display_name, created_by, created_at
  FROM log_sources
 WHERE node_id = ?
 ORDER BY display_name ASC, id ASC`
	rows, err := l.r.read().QueryContext(ctx, query, nodeID)
	if err != nil {
		return nil, fmt.Errorf("list log sources: %w", err)
	}
	defer func() { _ = rows.Close() }()

	sources := make([]domain.LogSource, 0, 16)
	for rows.Next() {
		source, scanErr := scanLogSource(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("scan log source: %w", scanErr)
		}
		sources = append(sources, source)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate log sources: %w", err)
	}
	return sources, nil
}

// GetLogSource returns one registration scoped to its node.
func (l *logsRepo) GetLogSource(ctx context.Context, nodeID domain.NodeID, id string) (domain.LogSource, error) {
	if nodeID == "" || id == "" {
		return domain.LogSource{}, fmt.Errorf("%w: node id and source id are required", persistence.ErrInvalidRecord)
	}
	const query = `
SELECT id, node_id, kind, target, display_name, created_by, created_at
  FROM log_sources
 WHERE node_id = ? AND id = ?`
	source, err := scanLogSource(l.r.read().QueryRowContext(ctx, query, nodeID, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.LogSource{}, persistence.ErrNotFound
		}
		return domain.LogSource{}, fmt.Errorf("read log source: %w", err)
	}
	return source, nil
}

// FindLogSourceByTarget returns one registration by its node and relative target.
func (l *logsRepo) FindLogSourceByTarget(ctx context.Context, nodeID domain.NodeID, target string) (domain.LogSource, error) {
	if nodeID == "" || target == "" {
		return domain.LogSource{}, fmt.Errorf("%w: node id and target are required", persistence.ErrInvalidRecord)
	}
	const query = `
SELECT id, node_id, kind, target, display_name, created_by, created_at
  FROM log_sources
 WHERE node_id = ? AND target = ?`
	source, err := scanLogSource(l.r.read().QueryRowContext(ctx, query, nodeID, target))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.LogSource{}, persistence.ErrNotFound
		}
		return domain.LogSource{}, fmt.Errorf("find log source: %w", err)
	}
	return source, nil
}

// DeleteLogSource removes one registration scoped to its node.
func (l *logsRepo) DeleteLogSource(ctx context.Context, nodeID domain.NodeID, id string) error {
	if nodeID == "" || id == "" {
		return fmt.Errorf("%w: node id and source id are required", persistence.ErrInvalidRecord)
	}
	return l.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`DELETE FROM log_sources WHERE node_id = ? AND id = ?`, nodeID, id)
		if err != nil {
			return fmt.Errorf("delete log source: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read deleted row count: %w", err)
		}
		if affected == 0 {
			return persistence.ErrNotFound
		}
		return nil
	})
}

// validateLogSourceRecord rejects a value the table cannot represent.
func validateLogSourceRecord(source domain.LogSource) error {
	if source.ID == "" || source.NodeID == "" || source.Target == "" || source.CreatedBy == "" {
		return fmt.Errorf("%w: incomplete log source", persistence.ErrInvalidRecord)
	}
	if source.Kind != domain.LogSourceKindFile {
		return fmt.Errorf("%w: only file sources are registrable", persistence.ErrInvalidRecord)
	}
	if source.CreatedAt.IsZero() {
		return fmt.Errorf("%w: created_at is required", persistence.ErrInvalidRecord)
	}
	if len(source.Target) > 512 || len(source.DisplayName) > 128 || len(source.CreatedBy) > 256 {
		return fmt.Errorf("%w: a log source field exceeds its bound", persistence.ErrInvalidRecord)
	}
	if err := domain.ValidateLogTarget(source.Kind, source.Target); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return nil
}

// scanLogSource reads one row.
func scanLogSource(row rowScanner) (domain.LogSource, error) {
	var (
		source    domain.LogSource
		kind      string
		createdAt string
	)
	if err := row.Scan(&source.ID, &source.NodeID, &kind, &source.Target,
		&source.DisplayName, &source.CreatedBy, &createdAt); err != nil {
		return domain.LogSource{}, err
	}
	source.Kind = domain.LogSourceKind(kind)
	parsed, err := parseTime(createdAt)
	if err != nil {
		return domain.LogSource{}, fmt.Errorf("parse created_at: %w", err)
	}
	source.CreatedAt = parsed
	return source, nil
}
