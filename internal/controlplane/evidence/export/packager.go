package export

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// ErrPackagingUnavailable reports a format whose production builder has not been wired. #46 owns
// the normative AES-256 ZIP writer; this build refuses that format instead of emitting an
// unencrypted file under an encrypted format's name. AES-256 Web delivery and its one-time
// passphrase are not implemented; #48 is the MCP-only surface.
var ErrPackagingUnavailable = errors.New("export packaging is unavailable for this format")

// BundlePackager is the issue-local artifact container.
//
// It produces a deterministic ZIP of the derived documents and the accepted attachments plus a
// README. The manifest is returned alongside the bytes and stored in `export_manifests`. #46's
// `internal/evidencepkg` is merged, but it is not wired here: AES-256 Web delivery and its
// one-time passphrase remain unwired, and #48 is the MCP resource path, not an HTTPS route. This
// container keeps the queue, storage, TTL and cleanup operable until that integration, and the
// Packager port is the seam. It carries only attachments admitted by #45, including the confirmed
// Q294 archive unchanged and marked Unscanned.
type BundlePackager struct {
	// MaxBytes bounds the in-memory build. The service applies the same limit again before
	// accepting the result.
	MaxBytes int64
}

// NewBundlePackager builds the issue-local packager.
func NewBundlePackager(maxBytes int64) *BundlePackager {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxPackageBytes
	}
	return &BundlePackager{MaxBytes: maxBytes}
}

var _ Packager = (*BundlePackager)(nil)

// Build writes one deterministic strict-redacted ZIP.
func (p *BundlePackager) Build(ctx context.Context, request PackageRequest) (Package, error) {
	if err := ctx.Err(); err != nil {
		return Package{}, err
	}
	if request.Export.Format != contract.ExportFormatStrictRedactedZip {
		return Package{}, fmt.Errorf("%w: %s", ErrPackagingUnavailable, request.Export.Format)
	}
	if request.Export.ID == "" || request.Snapshot.ID == "" {
		return Package{}, errors.New("export: a package requires an export and a snapshot")
	}
	documents := append([]domain.EvidenceDocument(nil), request.Documents...)
	sort.Slice(documents, func(i, j int) bool { return documents[i].Name < documents[j].Name })
	attachments := append([]PackageAttachment(nil), request.Attachments...)
	sort.Slice(attachments, func(i, j int) bool { return attachments[i].Path < attachments[j].Path })
	seen := map[string]struct{}{"README.txt": {}, "manifest.json": {}}
	for _, document := range documents {
		if err := validatePackageName(document.Name); err != nil {
			return Package{}, err
		}
		if _, duplicate := seen[document.Name]; duplicate {
			return Package{}, fmt.Errorf("export: package path %q is repeated", document.Name)
		}
		seen[document.Name] = struct{}{}
	}
	for _, attachment := range attachments {
		if err := validatePackageName(attachment.Path); err != nil {
			return Package{}, err
		}
		if _, duplicate := seen[attachment.Path]; duplicate {
			return Package{}, fmt.Errorf("export: package path %q is repeated", attachment.Path)
		}
		seen[attachment.Path] = struct{}{}
	}

	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	fixed := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	readme := buildReadme(request)
	if err := writeZipEntry(archive, "README.txt", []byte(readme), fixed); err != nil {
		return Package{}, err
	}
	files := make([]domain.ManifestFileEntry, 0, len(documents)+len(attachments)+1)
	files = append(files, domain.ManifestFileEntry{
		Path: "README.txt", SizeBytes: int64(len(readme)), DetectedType: "text/plain",
		Status: contract.ManifestEntryStatusIncluded,
	})
	for _, document := range documents {
		if err := writeZipEntry(archive, document.Name, document.Content, fixed); err != nil {
			return Package{}, err
		}
		var nodeID *domain.NodeID
		if document.Metadata.NodeID != nil {
			value := *document.Metadata.NodeID
			nodeID = &value
		}
		collected := request.Export.CreatedAt
		files = append(files, domain.ManifestFileEntry{
			Path: document.Name, SizeBytes: int64(len(document.Content)),
			DetectedType: "text/plain", Status: contract.ManifestEntryStatusIncluded,
			NodeID: nodeID, CollectedAt: &collected,
			RedactedFields: redactedFieldCount(request.Run, document.Name),
		})
	}
	for _, attachment := range attachments {
		if contract.ManifestEntryStatus(attachment.Status) == contract.ManifestEntryStatusUnscanned &&
			(!request.Run.AllowUnscanned || !confirmedEncryptedArchive(request.Run, attachment.ID)) {
			return Package{}, fmt.Errorf(
				"export: attachment %q is unscanned without a confirmed passphrase-protected archive",
				attachment.Path)
		}
		if err := writeZipEntry(archive, attachment.Path, attachment.Content, fixed); err != nil {
			return Package{}, err
		}
		files = append(files, domain.ManifestFileEntry{
			Path: attachment.Path, SizeBytes: int64(len(attachment.Content)),
			DetectedType: attachment.DetectedType,
			Status:       contract.ManifestEntryStatus(attachment.Status),
		})
	}
	if err := archive.Close(); err != nil {
		return Package{}, fmt.Errorf("export: close package archive: %w", err)
	}
	if int64(buffer.Len()) > p.MaxBytes {
		return Package{}, ErrArtifactTooLarge
	}
	content := append([]byte(nil), buffer.Bytes()...)
	digest := digestBytes(content)
	manifest := domain.EvidenceManifest{
		SchemaVersion:   "1.0",
		ExporterVersion: "fleetops-exportjobs/1",
		ExportID:        request.Export.ID,
		Format:          request.Export.Format,
		GeneratedAt:     request.GeneratedAt,
		CutoffAt:        request.Export.CutoffAt,
		Core:            manifestCore(request.Snapshot),
		Redaction:       manifestRedaction(request.Run),
		Files:           files,
		Integrity: domain.PackageIntegrity{
			SHA256:                 digest,
			SizeBytes:              int64(len(content)),
			SidecarSHA256Available: true,
			RangeRequestsSupported: true,
		},
		Hold:            request.Export.Hold,
	}
	manifest.MissingEvidence = append(manifestMissing(request.Snapshot),
		missingAttachmentEvidence(request.Run, request.GeneratedAt)...)
	if err := manifest.Validate(request.Export.ID); err != nil {
		return Package{}, fmt.Errorf("export: manifest is invalid: %w", err)
	}
	return Package{
		Content: content, SHA256: digest, SizeBytes: int64(len(content)), Manifest: manifest,
	}, nil
}

// confirmedEncryptedArchive reports whether the run recorded one attachment as the Q294
// passphrase-protected-archive exception.
func confirmedEncryptedArchive(run domain.EvidenceRedactionRun, attachmentID string) bool {
	for _, attachment := range run.Attachments {
		if attachment.ID != attachmentID {
			continue
		}
		return attachment.Scan.Status == domain.ScanStatusUnscanned &&
			attachment.Scan.Archive != nil && attachment.Scan.Archive.Encrypted
	}
	return false
}

// missingAttachmentEvidence records attachments the run excluded or quarantined. Their bytes are
// never written; only the declared absence and its stable reason enter the manifest.
func missingAttachmentEvidence(run domain.EvidenceRedactionRun,
	generatedAt domain.Timestamp) []domain.MissingEvidence {
	missing := make([]domain.MissingEvidence, 0)
	for _, attachment := range run.Attachments {
		switch attachment.Status {
		case contract.ManifestEntryStatusExcluded:
			missing = append(missing, domain.MissingEvidence{
				Source:     "attachment:" + attachment.ID,
				Reason:     "excluded_by_policy",
				RecordedAt: generatedAt,
				Detail:     "the #45 scan decision for this format excludes the attachment",
			})
		case contract.ManifestEntryStatusQuarantined:
			missing = append(missing, domain.MissingEvidence{
				Source:     "attachment:" + attachment.ID,
				Reason:     "quarantined",
				RecordedAt: generatedAt,
				Detail:     "the attachment is quarantined and excluded from every package",
			})
		default:
			continue
		}
	}
	return missing
}

// validatePackageName refuses unsafe, empty and reserved package paths.
func validatePackageName(name string) error {
	if err := domain.ValidateAttachmentPath(name); err != nil {
		return fmt.Errorf("export: package path %q: %w", name, err)
	}
	switch strings.ToLower(name) {
	case "readme.txt", "manifest.json":
		return fmt.Errorf("export: %q is reserved for the package envelope", name)
	}
	return nil
}

// writeZipEntry adds one deterministic entry.
func writeZipEntry(archive *zip.Writer, name string, content []byte, modified time.Time) error {
	header := &zip.FileHeader{Name: name, Method: zip.Deflate}
	header.Modified = modified
	writer, err := archive.CreateHeader(header)
	if err != nil {
		return fmt.Errorf("export: create package entry %q: %w", name, err)
	}
	if _, err := writer.Write(content); err != nil {
		return fmt.Errorf("export: write package entry %q: %w", name, err)
	}
	return nil
}

// buildReadme renders objective package facts. It carries no speculative conclusion.
func buildReadme(request PackageRequest) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "FleetOps evidence export\n")
	fmt.Fprintf(&builder, "export_id: %s\n", request.Export.ID)
	fmt.Fprintf(&builder, "task_id: %s\n", request.Snapshot.TaskID)
	fmt.Fprintf(&builder, "format: %s\n", request.Export.Format)
	fmt.Fprintf(&builder, "redaction_profile: %s\n", request.Export.Redaction.Profile)
	fmt.Fprintf(&builder, "cutoff_at: %s\n", request.Export.CutoffAt.UTC().Format(time.RFC3339Nano))
	fmt.Fprintf(&builder, "generated_at: %s\n", request.GeneratedAt.UTC().Format(time.RFC3339Nano))
	fmt.Fprintf(&builder, "documents: %d\n", len(request.Documents))
	fmt.Fprintf(&builder, "attachments: %d\n", len(request.Attachments))
	if len(request.Snapshot.Missing) > 0 {
		fmt.Fprintf(&builder, "missing_evidence: %d\n", len(request.Snapshot.Missing))
	}
	return builder.String()
}

// manifestCore derives the mandatory manifest facts from the frozen snapshot.
func manifestCore(snapshot domain.EvidenceSnapshot) domain.ManifestCoreEvidence {
	core := domain.ManifestCoreEvidence{
		TaskID:          snapshot.TaskID,
		PlanID:          snapshot.PlanID,
		PlanFingerprint: snapshot.PlanFingerprint,
		ApprovalIDs:     make([]domain.ApprovalID, 0),
		AuditEventIDs:   make([]domain.AuditEventID, 0),
		Complete:        true,
	}
	for _, item := range snapshot.Items {
		if item.Approval != nil && item.Approval.ApprovalID != "" {
			core.ApprovalIDs = append(core.ApprovalIDs, item.Approval.ApprovalID)
		}
	}
	if snapshot.AuditChain.FirstSequence > 0 {
		// The frozen item references the audit interval, not a copied event list. The interval is
		// the stable identity a reader can resolve against the #33 chain after retention.
		core.AuditEventIDs = append(core.AuditEventIDs,
			fmt.Sprintf("audit:%d..%d",
				snapshot.AuditChain.FirstSequence, snapshot.AuditChain.LastSequence))
	}
	if len(core.AuditEventIDs) == 0 {
		// Validate refuses an empty list. A snapshot is frozen only with an audit position, so
		// this fallback can only occur for a hand-built fixture; name it rather than invent event
		// identities.
		core.AuditEventIDs = append(core.AuditEventIDs, "audit:unavailable")
	}
	return core
}

// manifestRedaction projects the two-pass evidence record onto the manifest's redaction record.
func manifestRedaction(run domain.EvidenceRedactionRun) domain.RedactionRecord {
	rules := make([]contract.RedactionRule, 0)
	seen := make(map[contract.RedactionRule]struct{})
	count := 0
	for _, pass := range run.Redaction.Passes {
		count += pass.RedactedFieldCount
		for _, rule := range pass.Rules {
			if _, duplicate := seen[rule]; duplicate {
				continue
			}
			seen[rule] = struct{}{}
			rules = append(rules, rule)
		}
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i] < rules[j] })
	return domain.RedactionRecord{
		Profile:            run.Redaction.Profile,
		RulesApplied:       rules,
		RedactedFields:     []string{},
		RedactedFieldCount: count,
	}
}

// manifestMissing copies declared gaps into the manifest.
func manifestMissing(snapshot domain.EvidenceSnapshot) []domain.MissingEvidence {
	missing := make([]domain.MissingEvidence, 0, len(snapshot.Missing))
	for _, gap := range snapshot.Missing {
		missing = append(missing, domain.MissingEvidence{
			Source:     gap.Source,
			Reason:     string(gap.Reason),
			RecordedAt: gap.RecordedAt,
			Detail:     gap.Detail,
		})
	}
	return missing
}

// redactedFieldCount returns the run's field count for one document.
func redactedFieldCount(run domain.EvidenceRedactionRun, name string) int {
	for _, document := range run.Documents {
		if document.Name == name {
			return document.FieldCount
		}
	}
	return 0
}
