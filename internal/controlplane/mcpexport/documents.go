package mcpexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// buildDocuments turns a frozen snapshot into the documents Issue #47 redacts and packages.
//
// The metadata document is always present. A log-fragment reference is expanded through #19's
// bounded, already-redacted read path when Logs is wired; a deployment without a log reader keeps
// the reference as metadata. Attachments are supplied separately by AttachmentSource because the
// MCP surface has no attachment-upload tool.
func (s *Service) buildDocuments(ctx context.Context, actor app.Actor,
	snapshot domain.EvidenceSnapshot, categories []domain.EvidenceKind) ([]domain.EvidenceDocument, error) {
	allowed := make(map[domain.EvidenceKind]struct{}, len(categories))
	for _, category := range categories {
		allowed[category] = struct{}{}
	}
	items := make([]domain.EvidenceItem, 0, len(snapshot.Items))
	for _, item := range snapshot.Items {
		if _, ok := allowed[item.Kind]; ok {
			items = append(items, item)
		}
	}
	metadata, err := json.Marshal(map[string]any{
		"schema_version": 1,
		"snapshot_id":    snapshot.ID,
		"task_id":        snapshot.TaskID,
		"plan_id":        snapshot.PlanID,
		"scope":          snapshot.Scope,
		"cutoff_at":      snapshot.CutoffAt,
		"collected_at":   snapshot.CollectedAt,
		"content_digest": snapshot.ContentDigest,
		"categories":     categoryStrings(categories),
		"items":          items,
		"missing":        snapshot.Missing,
		"conflicts":      snapshot.Conflicts,
		"audit_chain":    snapshot.AuditChain,
	})
	if err != nil {
		return nil, fmt.Errorf("encode snapshot metadata document: %w", err)
	}
	documents := []domain.EvidenceDocument{{
		Name:    "metadata/snapshot.json",
		Content: metadata,
		Metadata: domain.AttachmentMetadata{
			Name:      "snapshot.json",
			SizeBytes: int64(len(metadata)),
			Encoding:  "utf-8",
		},
	}}
	if s.logs == nil {
		return documents, nil
	}
	logs, err := s.logDocuments(ctx, actor, snapshot, items)
	if err != nil {
		return nil, err
	}
	return append(documents, logs...), nil
}

// logDocuments expands every permitted log-fragment reference into one bounded text document.
func (s *Service) logDocuments(ctx context.Context, actor app.Actor, snapshot domain.EvidenceSnapshot,
	items []domain.EvidenceItem) ([]domain.EvidenceDocument, error) {
	documents := make([]domain.EvidenceDocument, 0)
	for index, item := range items {
		if item.Kind != domain.EvidenceKindLogFragment || item.LogFragment == nil {
			continue
		}
		reference := item.LogFragment
		source, err := contractParseLogSource(reference.Source)
		if err != nil {
			continue
		}
		lines := reference.LineCount
		if lines <= 0 {
			lines = 1000
		}
		since := reference.From
		until := reference.To
		result, err := s.logs.Query(ctx, actor, reference.NodeID, app.LogQueryInput{
			Source: source,
			Target: reference.Target,
			Lines:  lines,
			Since:  &since,
			Until:  &until,
		})
		if err != nil {
			return nil, app.NewExportFailure(app.ExportReasonRedactionIncomplete,
				fmt.Errorf("read log fragment for export: %w", err))
		}
		var content bytes.Buffer
		for _, line := range result.Lines {
			content.WriteString(line.Timestamp.UTC().Format(time.RFC3339Nano))
			content.WriteByte(' ')
			content.WriteString(string(line.Stream))
			content.WriteByte(' ')
			content.WriteString(line.Message)
			content.WriteByte('\n')
		}
		node := reference.NodeID
		name := fmt.Sprintf("logs/%s/%03d-%s-%s.txt", safeSegment(node),
			index, safeSegment(string(source)), safeSegment(reference.Target))
		documents = append(documents, domain.EvidenceDocument{
			Name:    name,
			Content: content.Bytes(),
			Metadata: domain.AttachmentMetadata{
				Name:      name,
				SizeBytes: int64(content.Len()),
				Encoding:  "utf-8",
				NodeID:    &node,
			},
		})
	}
	return documents, nil
}

// contractParseLogSource keeps the generated parser out of the export service's imports.
func contractParseLogSource(raw string) (domain.LogSourceKind, error) {
	return contract.ParseLogSourceKind(raw)
}

// digestHex renders one lowercase SHA-256 digest.
func digestHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// safeSegment makes one bounded package path segment from an untrusted identity.
func safeSegment(raw string) string {
	raw = strings.TrimSpace(raw)
	var builder strings.Builder
	for _, value := range raw {
		switch {
		case value >= 'a' && value <= 'z', value >= 'A' && value <= 'Z',
			value >= '0' && value <= '9', value == '-', value == '_', value == '.':
			builder.WriteRune(value)
		default:
			builder.WriteByte('-')
		}
	}
	cleaned := strings.Trim(builder.String(), "-.")
	if cleaned == "" {
		cleaned = "item"
	}
	if len(cleaned) > 64 {
		cleaned = cleaned[:64]
	}
	return cleaned
}
