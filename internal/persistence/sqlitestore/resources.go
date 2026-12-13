package sqlitestore

import (
	"context"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// ListResources returns one cursor page of current resources.
//
// Issue #40 owns the Resource Graph. This method reads the current snapshot the inventory path
// (#10/#18) already writes, so a caller can verify what a node reported. It deliberately does
// not expose relationships, provenance history or cross-node traversal: those are graph
// questions and they belong to the Issue that owns the graph tables.
//
// Ordering is (node_id, kind, id) so a page boundary is stable while snapshots are applied. A
// resource with no node sorts under an empty node id, which keeps an unscoped resource visible
// to an instance-scoped caller instead of silently dropping it.
func (t *telemetryRepo) ListResources(ctx context.Context, filter persistence.ResourceFilter, page persistence.Page) (persistence.ResourcePage, error) {
	limit := clampLimit(page.Limit)
	cursorKey, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.ResourcePage{}, err
	}
	comparison, order := orderDirection(page.Descending)

	query := strings.Builder{}
	query.WriteString(`
SELECT id, kind, node_id, display_name, visibility, discovery_state,
       provenance_source, provenance_observed_at, provenance_confidence
  FROM resources
 WHERE 1 = 1`)
	args := make([]any, 0, 16)

	if len(filter.Kinds) > 0 {
		query.WriteString(" AND kind IN (")
		for index, kind := range filter.Kinds {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			args = append(args, string(kind))
		}
		query.WriteString(")")
	}
	if filter.NodeID != nil {
		query.WriteString(" AND node_id = ?")
		args = append(args, *filter.NodeID)
	}
	// The scope predicate is the authorization boundary. A scoped caller with no node and no
	// group grant sees nothing rather than everything: an empty set is the fail-closed answer.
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
		// The cursor is the full sort tuple of the last returned row, so a page boundary cannot
		// repeat or skip a row when another resource is written in between.
		nodePart, kindPart, idPart, ok := splitResourceCursor(cursorKey)
		if !ok {
			return persistence.ResourcePage{}, persistence.ErrEmptyPage
		}
		fmt.Fprintf(&query,
			" AND (COALESCE(node_id, '') %s ? OR (COALESCE(node_id, '') = ? AND (kind %s ? OR (kind = ? AND id %s ?))))",
			comparison, comparison, comparison)
		args = append(args, nodePart, nodePart, kindPart, kindPart, idPart)
	}
	fmt.Fprintf(&query, " ORDER BY COALESCE(node_id, '') %s, kind %s, id %s LIMIT ?",
		order, order, order)
	args = append(args, limit+1)

	rows, err := t.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.ResourcePage{}, fmt.Errorf("list resources: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]domain.Resource, 0, limit)
	for rows.Next() {
		resource, err := scanResource(rows)
		if err != nil {
			return persistence.ResourcePage{}, err
		}
		items = append(items, resource)
	}
	if err := rows.Err(); err != nil {
		return persistence.ResourcePage{}, fmt.Errorf("iterate resources: %w", err)
	}

	result := persistence.ResourcePage{}
	if len(items) > limit {
		items = items[:limit]
		result.HasMore = true
		last := items[len(items)-1]
		nodePart := ""
		if last.NodeID != nil {
			nodePart = *last.NodeID
		}
		result.NextCursor = encodeCursor(joinResourceCursor(nodePart, string(last.Kind), last.ID))
	}
	result.Items = items
	return result, nil
}

// GetResource returns one current resource by identity.
//
// The query reads exactly the columns ListResources projects, so the two read paths cannot
// disagree about a resource's kind, node or provenance. A row that no longer exists is
// ErrNotFound: an operation must not be planned against a resource the inventory no longer
// reports.
func (t *telemetryRepo) GetResource(ctx context.Context, id domain.ResourceID) (domain.Resource, error) {
	if strings.TrimSpace(id) == "" {
		return domain.Resource{}, fmt.Errorf("%w: resource id is required", persistence.ErrInvalidRecord)
	}
	resource, err := scanResource(t.r.read().QueryRowContext(ctx, `
SELECT id, kind, node_id, display_name, visibility, discovery_state,
       provenance_source, provenance_observed_at, provenance_confidence
  FROM resources
 WHERE id = ?`, id))
	if err != nil {
		return domain.Resource{}, mapError(err)
	}
	return resource, nil
}

// resourceScanner is the common Scan surface of *sql.Row and *sql.Rows.
type resourceScanner interface {
	Scan(dest ...any) error
}

// scanResource reads one resource row and validates the stored enums.
//
// An undeclared stored value is reported as corruption instead of being coerced: a resource kind
// or visibility the build does not know about means the row was written by a newer build or
// edited outside the application, and silently mapping it would hide both.
func scanResource(rows resourceScanner) (domain.Resource, error) {
	var (
		resourceID     string
		kind           string
		nodeID         *string
		displayName    string
		visibility     string
		discoveryState string
		source         string
		observedAt     string
		confidence     float64
	)
	if err := rows.Scan(&resourceID, &kind, &nodeID, &displayName, &visibility,
		&discoveryState, &source, &observedAt, &confidence); err != nil {
		return domain.Resource{}, fmt.Errorf("scan resource: %w", err)
	}
	parsedKind, err := contract.ParseResourceKind(kind)
	if err != nil {
		return domain.Resource{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedVisibility, err := contract.ParseResourceVisibility(visibility)
	if err != nil {
		return domain.Resource{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedSource, err := contract.ParseRelationshipSource(source)
	if err != nil {
		return domain.Resource{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedDiscoveryState, err := contract.ParseDiscoveryState(discoveryState)
	if err != nil {
		return domain.Resource{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	observed, err := parseTime(observedAt)
	if err != nil {
		return domain.Resource{}, err
	}
	resource := domain.Resource{
		ID:             resourceID,
		Kind:           parsedKind,
		DisplayName:    displayName,
		Visibility:     parsedVisibility,
		DiscoveryState: parsedDiscoveryState,
		Provenance: domain.ResourceProvenance{
			Source:     parsedSource,
			ObservedAt: observed,
			Confidence: confidence,
		},
	}
	if nodeID != nil {
		value := *nodeID
		resource.NodeID = &value
	}
	return resource, nil
}

// resourceCursorSeparator separates the three sort columns inside a cursor.
//
// A unit separator cannot appear in a resource id, a node id or a kind: all three are
// contract-constrained identifiers, and the byte is refused by the JSON transport anyway.
const resourceCursorSeparator = "\x1f"

// joinResourceCursor encodes one sort tuple.
func joinResourceCursor(nodePart, kindPart, idPart string) string {
	return nodePart + resourceCursorSeparator + kindPart + resourceCursorSeparator + idPart
}

// splitResourceCursor decodes one sort tuple.
func splitResourceCursor(cursor string) (nodePart, kindPart, idPart string, ok bool) {
	parts := strings.Split(cursor, resourceCursorSeparator)
	if len(parts) != 3 {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}
