package evidencepkg

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/redaction"
)

// Package construction.
//
// Build is the one entry point. It refuses before writing a single byte when the material is not
// admitted: a document that is not in the #45 run, an attachment whose bytes do not match the
// digest the run recorded, a quarantined attachment, an unscanned attachment without the
// explicit confirmation, or an AES package without a valid password. Only after every entry is
// admitted does it write the archive, so a refusal can never leave a half package behind.

// Request is one packaging request.
type Request struct {
	// ExportID is the immutable export this package belongs to.
	ExportID domain.ExportID
	// Format is the delivery format; it must equal the format the redaction run was prepared for.
	Format domain.ExportFormat
	// GeneratedAt is when the package was written.
	GeneratedAt domain.Timestamp
	// CutoffAt is the frozen evidence cutoff of the snapshot.
	CutoffAt domain.Timestamp
	// Scope is the frozen authorization scope.
	Scope []domain.ResourceScope
	// RelatedLogWindow optionally records the log window actually used.
	RelatedLogWindow *LogWindow
	// Core is the mandatory core evidence. It must be complete.
	Core domain.ManifestCoreEvidence
	// Missing declares optional evidence that is absent, with its reason.
	Missing []domain.MissingEvidence
	// Hold is the Legal Hold state at packaging time.
	Hold domain.LegalHold
	// ExporterVersion overrides DefaultExporterVersion when set.
	ExporterVersion string
	// Run is the frozen #45 redaction run. Both passes and every attachment decision come from
	// it, and its content digest is re-verified here rather than trusted.
	Run domain.EvidenceRedactionRun
	// Documents are the #45 derived copies, exactly as PrepareRedaction returned them.
	Documents []domain.EvidenceDocument
	// Attachments are the attachment bytes the run admitted, keyed by attachment id.
	Attachments []Attachment
	// AllowUnscanned is the explicit confirmation that admits an unscanned file. It must equal
	// the value the run recorded.
	AllowUnscanned bool
	// Passphrase is the per-package AES-256 password. It is required for the AES format and
	// refused for the strict-redacted format.
	Passphrase string
}

// Attachment is one attachment payload supplied for packaging.
type Attachment struct {
	ID      string
	Content []byte
}

// Package is a written evidence package.
//
// It carries the archive, its complete-file digest and the sidecar text. It deliberately has no
// field able to carry the password: the caller that generated it shows it once, and nothing
// downstream of Build can persist it by accident.
type Package struct {
	Format domain.ExportFormat
	// Data is the complete archive.
	Data []byte
	// SHA256 is the digest of the complete archive, the value the sidecar and the API report.
	SHA256 string
	// SizeBytes is the complete archive size.
	SizeBytes int64
	// ArchiveName is the suggested filename the sidecar names.
	ArchiveName string
	// Sidecar is the `.sha256` sidecar text. It is never stored inside the archive.
	Sidecar []byte
	// SidecarName is the suggested sidecar filename.
	SidecarName string
	// Manifest is the document written into the archive.
	Manifest Manifest
	// EntryNames lists every archive entry in write order.
	EntryNames []string
}

// Build validates the request and writes the package.
func Build(request Request) (Package, error) {
	prepared, err := prepare(request)
	if err != nil {
		return Package{}, err
	}
	writer := newZIPWriter(request.Passphrase)
	for _, entry := range prepared.entries {
		if err := addEntry(writer, entry); err != nil {
			return Package{}, err
		}
	}
	// The manifest records the digest of everything before it. It cannot record the digest of
	// the complete archive: it is inside that archive. The complete-file digest is the sidecar.
	payloadSHA256, payloadSize := writer.payloadDigest()
	prepared.manifest.Package = PackageIntegrity{
		SizeBytes:              payloadSize,
		SidecarSHA256Available: true,
		RangeRequestsSupported: true,
		PayloadSHA256:          payloadSHA256,
		DigestScope:            DigestScopePackagePayload,
	}
	if err := prepared.manifest.Validate(); err != nil {
		return Package{}, refuseCause(ReasonManifestInvalid, err)
	}
	manifestBytes, err := prepared.manifest.Encode()
	if err != nil {
		return Package{}, err
	}
	manifestEntry := zipEntry{
		Name:     ManifestName,
		Content:  manifestBytes,
		Modified: prepared.generatedAt,
	}
	if err := addEntry(writer, manifestEntry); err != nil {
		return Package{}, err
	}
	data, err := writer.finish()
	if err != nil {
		return Package{}, err
	}
	digest := sha256Hex(data)
	archiveName := request.ExportID + ".zip"
	return Package{
		Format:      request.Format,
		Data:        data,
		SHA256:      digest,
		SizeBytes:   int64(len(data)),
		ArchiveName: archiveName,
		Sidecar:     SidecarText(archiveName, digest),
		SidecarName: archiveName + ".sha256",
		Manifest:    prepared.manifest,
		EntryNames:  prepared.names,
	}, nil
}

// addEntry writes one entry, reporting a ZIP-format ceiling as its own refusal reason.
func addEntry(writer *zipWriter, entry zipEntry) error {
	if err := writer.add(entry); err != nil {
		if errors.Is(err, ErrLimit) {
			return refuseCause(ReasonPackageTooLarge, err)
		}
		return err
	}
	return nil
}

// preparedPackage is everything admitted before the archive is written.
type preparedPackage struct {
	manifest    Manifest
	entries     []zipEntry
	names       []string
	generatedAt time.Time
}

// prepare validates the request and assembles the manifest and entries.
func prepare(request Request) (preparedPackage, error) {
	generatedAt := request.GeneratedAt.UTC()
	if err := validateRequestHeader(request, generatedAt); err != nil {
		return preparedPackage{}, err
	}
	if err := checkRun(request); err != nil {
		return preparedPackage{}, err
	}
	candidates, err := collectDocuments(request)
	if err != nil {
		return preparedPackage{}, err
	}
	attachmentCandidates, gaps, err := collectAttachments(request)
	if err != nil {
		return preparedPackage{}, err
	}
	candidates = append(candidates, attachmentCandidates...)
	if len(candidates) == 0 {
		// README.txt and manifest.json are always written, but they are not deliverable evidence.
		// A package whose every attachment was quarantined or excluded has nothing to deliver, so
		// it fails instead of shipping an empty shell that looks like a successful export.
		return preparedPackage{}, refuse(ReasonNoDeliverableEntries,
			"the package has no deliverable entry: no evidence document was supplied and every attachment was quarantined or excluded")
	}

	// Names are assigned in source-path order so a collision is resolved the same way on every
	// run, independent of the order the caller supplied the documents in.
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].sourcePath < candidates[j].sourcePath
	})
	used := make(map[string]struct{}, len(candidates))
	files := make([]FileEntry, 0, len(candidates))
	entries := make([]zipEntry, 0, len(candidates))
	names := make([]string, 0, len(candidates))
	for index := range candidates {
		name := uniqueEntryName(candidates[index].entry.Name, used)
		candidates[index].entry.Name = name
		candidates[index].file.Path = name
		files = append(files, candidates[index].file)
		entries = append(entries, candidates[index].entry)
		names = append(names, name)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	sort.Strings(names)

	missing := append(append([]domain.MissingEvidence(nil), request.Missing...), gaps...)
	manifest := buildManifest(request, generatedAt, files, missing)
	readme := renderReadme(request, manifest)
	// README.txt is always the first entry, so a reader that inspects the archive start sees the
	// human summary before any evidence.
	entries = append([]zipEntry{{
		Name:     ReadmeName,
		Content:  readme,
		Modified: generatedAt,
	}}, entries...)
	names = append([]string{ReadmeName}, names...)
	names = append(names, ManifestName)
	manifest.Readme = ReadmeMetadata{
		ContainsObjectiveFactsOnly: true,
		Encoding:                   "utf-8",
		NewlinePreserved:           true,
	}
	return preparedPackage{
		manifest:    manifest,
		entries:     entries,
		names:       names,
		generatedAt: generatedAt,
	}, nil
}

// validateRequestHeader checks the fields that do not depend on the redaction run.
func validateRequestHeader(request Request, generatedAt time.Time) error {
	if strings.TrimSpace(request.ExportID) == "" {
		return refuse(ReasonRequestInvalid, "an export id is required")
	}
	if !isKnownFormat(request.Format) {
		return refuse(ReasonFormatUndeclared, "undeclared export format %q", request.Format)
	}
	if generatedAt.IsZero() || request.CutoffAt.IsZero() {
		return refuse(ReasonRequestInvalid, "generated_at and cutoff_at are required")
	}
	if generatedAt.Before(request.CutoffAt.UTC()) {
		return refuse(ReasonRequestInvalid,
			"generated_at %s is before the frozen cutoff %s",
			generatedAt.Format(time.RFC3339), request.CutoffAt.UTC().Format(time.RFC3339))
	}
	if len(request.Scope) == 0 {
		return refuse(ReasonRequestInvalid, "the frozen scope is empty")
	}
	if !request.Core.Complete {
		return refuse(ReasonRequestInvalid,
			"core evidence is incomplete; packaging is blocked rather than partial")
	}
	if strings.TrimSpace(request.Core.TaskID) == "" || len(request.Core.AuditEventIDs) == 0 {
		return refuse(ReasonRequestInvalid, "core evidence requires a task id and audit events")
	}
	if err := validateMissing(request.Missing); err != nil {
		return err
	}
	switch request.Format {
	case contract.ExportFormatAES256Zip:
		if err := ValidatePassword(request.Passphrase); err != nil {
			return refuse(ReasonPasswordInvalid, "%v", err)
		}
	case contract.ExportFormatStrictRedactedZip:
		if request.Passphrase != "" {
			// Silently ignoring a password would let a caller believe the ordinary ZIP was
			// encrypted. It is not: redaction is not encryption.
			return refuse(ReasonPasswordUnexpected,
				"the strict-redacted ZIP is not encrypted and must not be given a password")
		}
	}
	return nil
}

// validateMissing checks every declared absence is explainable.
func validateMissing(missing []domain.MissingEvidence) error {
	for _, entry := range missing {
		if err := validateMissingEntry(entry.Source, entry.Reason, entry.Detail, entry.RecordedAt); err != nil {
			return refuseCause(ReasonMissingEvidence, err)
		}
	}
	return nil
}

// checkRun verifies the frozen redaction run and the format it was prepared for.
func checkRun(request Request) error {
	// The run's own digest is recomputed, so a caller cannot add an attachment decision, a
	// document record or a pass count and still present the run as the one #45 froze.
	if err := request.Run.Verify(); err != nil {
		return refuse(ReasonRunIntegrity, "the redaction run failed its integrity check: %v", err)
	}
	if request.Run.Format != request.Format {
		return refuse(ReasonFormatRunMismatch,
			"the redaction run was prepared for %q but this package is %q",
			request.Run.Format, request.Format)
	}
	if request.Run.AllowUnscanned != request.AllowUnscanned {
		return refuse(ReasonRunIntegrity,
			"the redaction run recorded allow_unscanned=%t but the request says %t",
			request.Run.AllowUnscanned, request.AllowUnscanned)
	}
	if err := request.Run.Redaction.Validate(); err != nil {
		return refuse(ReasonRedactionIncomplete, "the redaction record is incomplete: %v", err)
	}
	if request.Format == contract.ExportFormatStrictRedactedZip &&
		request.Run.Redaction.Profile != contract.RedactionProfileStrict {
		return refuse(ReasonProfileMismatch,
			"the strict-redacted ZIP requires the strict profile, not %q",
			request.Run.Redaction.Profile)
	}
	return nil
}

// entryCandidate is one file the package will contain, before names are finalised.
type entryCandidate struct {
	// sourcePath is the validated #45 source path, used only for deterministic ordering.
	sourcePath string
	entry      zipEntry
	file       FileEntry
}

// collectDocuments verifies every derived copy against the run and turns it into a candidate.
func collectDocuments(request Request) ([]entryCandidate, error) {
	records := make(map[string]domain.RedactedDocumentRecord, len(request.Run.Documents))
	for _, record := range request.Run.Documents {
		records[record.Name] = record
	}
	if len(records) != len(request.Documents) {
		return nil, refuse(ReasonDocumentMissing,
			"the package supplies %d documents but the redaction run froze %d",
			len(request.Documents), len(records))
	}
	candidates := make([]entryCandidate, 0, len(request.Documents))
	seen := make(map[string]struct{}, len(request.Documents))
	for _, document := range request.Documents {
		record, known := records[document.Name]
		if !known {
			return nil, refuse(ReasonDocumentUnredacted,
				"document %q is not part of the redaction run; raw content never enters a package",
				document.Name)
		}
		if _, duplicate := seen[document.Name]; duplicate {
			return nil, refuse(ReasonEntryDuplicate, "document %q appears twice", document.Name)
		}
		seen[document.Name] = struct{}{}
		digest := redaction.DigestBytes(document.Content)
		if digest != record.OutputDigest {
			return nil, refuse(ReasonDocumentDigestMismatch,
				"document %q carries %s but the redaction run recorded %s",
				document.Name, digest, record.OutputDigest)
		}
		if err := document.Metadata.Validate(); err != nil {
			return nil, refuse(ReasonRequestInvalid, "document %q: %v", document.Name, err)
		}
		modified := generatedAtOr(document.Metadata.ModifiedAt, request.GeneratedAt)
		detected := detectDocumentType(document.Content)
		stableID := ""
		if document.Metadata.ResourceID != nil {
			stableID = *document.Metadata.ResourceID
		}
		name, err := entryName(document.Name, document.Metadata.NodeID, stableID, modified, detected)
		if err != nil {
			return nil, err
		}
		sourceName, sourceMode := describeSourceName(document.Name, request.Run.Redaction.Profile)
		status := string(contract.ManifestEntryStatusIncluded)
		if record.Changed {
			status = string(contract.ManifestEntryStatusRedacted)
		}
		candidates = append(candidates, entryCandidate{
			sourcePath: document.Name,
			entry: zipEntry{
				Name:     name,
				Content:  document.Content,
				Modified: modified,
			},
			file: FileEntry{
				SizeBytes:          int64(len(document.Content)),
				DetectedType:       detected,
				Status:             status,
				SourceName:         sourceName,
				SourceNameMode:     sourceMode,
				SourceNodeID:       optionalString(document.Metadata.NodeID),
				SourceResourceID:   optionalString(document.Metadata.ResourceID),
				SourceModifiedAt:   optionalTime(document.Metadata.ModifiedAt),
				Encoding:           describeEncoding(document.Content),
				RedactionProfile:   string(request.Run.Redaction.Profile),
				RedactedFieldCount: record.FieldCount,
			},
		})
	}
	return candidates, nil
}

// collectAttachments re-derives every attachment decision and verifies the supplied bytes.
//
// A quarantined or excluded attachment is not an error: the file is left out and the manifest
// records the absence with its stable reason, so the rest of the evidence still travels. Only a
// package with nothing deliverable fails.
func collectAttachments(request Request) ([]entryCandidate, []domain.MissingEvidence, error) {
	supplied := make(map[string][]byte, len(request.Attachments))
	for _, attachment := range request.Attachments {
		if strings.TrimSpace(attachment.ID) == "" {
			return nil, nil, refuse(ReasonRequestInvalid, "an attachment id is required")
		}
		if _, duplicate := supplied[attachment.ID]; duplicate {
			return nil, nil, refuse(ReasonEntryDuplicate,
				"attachment %q is supplied twice", attachment.ID)
		}
		supplied[attachment.ID] = attachment.Content
	}
	known := make(map[string]struct{}, len(request.Run.Attachments))
	for _, attachment := range request.Run.Attachments {
		known[attachment.ID] = struct{}{}
	}
	for id := range supplied {
		if _, ok := known[id]; !ok {
			return nil, nil, refuse(ReasonAttachmentStatus,
				"attachment %q is not part of the redaction run", id)
		}
	}

	recordedAt := request.GeneratedAt.UTC()
	candidates := make([]entryCandidate, 0, len(request.Run.Attachments))
	gaps := make([]domain.MissingEvidence, 0, len(request.Run.Attachments))
	for _, attachment := range request.Run.Attachments {
		if err := attachment.Validate(); err != nil {
			return nil, nil, refuse(ReasonAttachmentStatus, "attachment %q: %v", attachment.ID, err)
		}
		// The decision is re-derived, not read: a stored status that disagrees with the scan it
		// records is refused instead of packaged.
		decision, err := attachment.Decision(request.Format, request.AllowUnscanned)
		if err != nil {
			return nil, nil, refuse(ReasonAttachmentStatus, "attachment %q: %v", attachment.ID, err)
		}
		if decision != attachment.Status {
			return nil, nil, refuse(ReasonRunIntegrity,
				"attachment %q is recorded as %q but its scan requires %q",
				attachment.ID, attachment.Status, decision)
		}
		switch attachment.Status {
		case contract.ManifestEntryStatusQuarantined:
			// The baseline quarantines the file and continues with the rest of the evidence. The
			// original stays in quarantine; only the absence is recorded here, never its content.
			gaps = append(gaps, missingAttachment(attachment, "quarantined", recordedAt,
				"the scanner quarantined this attachment; it is excluded from every package"))
			continue
		case contract.ManifestEntryStatusExcluded:
			// Excluded by the run's own decision for this format, for example an unscanned file in
			// the strict-redacted ZIP. Its bytes may still be supplied; the decision wins.
			gaps = append(gaps, missingAttachment(attachment, "excluded_by_policy", recordedAt,
				"the scan decision for this format excludes the attachment"))
			continue
		case contract.ManifestEntryStatusIncluded, contract.ManifestEntryStatusRedacted:
		case contract.ManifestEntryStatusUnscanned:
			if !request.AllowUnscanned {
				return nil, nil, refuse(ReasonAttachmentUnscanned,
					"attachment %q was not scanned and needs an explicit confirmation", attachment.ID)
			}
			if request.Format == contract.ExportFormatStrictRedactedZip &&
				(attachment.Scan.Archive == nil || !attachment.Scan.Archive.Encrypted) {
				// The ordinary ZIP is the "already inspected" delivery. The one exception the
				// baseline names is a passphrase-protected archive, whose contents were never
				// going to be inspected and which is marked unscanned for the reader.
				return nil, nil, refuse(ReasonAttachmentUnscanned,
					"only a passphrase-protected archive may enter the strict-redacted ZIP unscanned")
			}
		default:
			return nil, nil, refuse(ReasonAttachmentStatus,
				"attachment %q has the undeclared status %q", attachment.ID, attachment.Status)
		}
		content, present := supplied[attachment.ID]
		if !present {
			return nil, nil, refuse(ReasonAttachmentMissing,
				"attachment %q was admitted but its bytes were not supplied", attachment.ID)
		}
		if int64(len(content)) != attachment.SizeBytes {
			return nil, nil, refuse(ReasonAttachmentDigestMismatch,
				"attachment %q carries %d bytes but the run recorded %d",
				attachment.ID, len(content), attachment.SizeBytes)
		}
		digest := redaction.DigestBytes(content)
		if digest != attachment.ContentDigest {
			return nil, nil, refuse(ReasonAttachmentDigestMismatch,
				"attachment %q carries %s but the run recorded %s",
				attachment.ID, digest, attachment.ContentDigest)
		}
		modified := generatedAtOr(nil, request.GeneratedAt)
		name, err := entryName(attachment.Path, nil, attachment.ID, modified, attachment.DetectedType)
		if err != nil {
			return nil, nil, err
		}
		sourceName, sourceMode := describeSourceName(attachment.Path, request.Run.Redaction.Profile)
		candidates = append(candidates, entryCandidate{
			sourcePath: attachment.Path,
			entry: zipEntry{
				Name:     name,
				Content:  content,
				Modified: modified,
			},
			file: FileEntry{
				SizeBytes:        attachment.SizeBytes,
				DetectedType:     attachment.DetectedType,
				Status:           string(attachment.Status),
				SourceName:       sourceName,
				SourceNameMode:   sourceMode,
				RedactionProfile: string(request.Run.Redaction.Profile),
			},
		})
	}
	return candidates, gaps, nil
}

// missingAttachment records one withheld attachment as a declared absence.
func missingAttachment(attachment domain.AttachmentScan, reason string, recordedAt time.Time, detail string) domain.MissingEvidence {
	return domain.MissingEvidence{
		Source:     "attachment:" + attachment.ID,
		Reason:     reason,
		RecordedAt: recordedAt,
		Detail:     detail,
	}
}

// describeSourceName reduces the original path for the manifest by redaction profile.
//
// Standard keeps the relative path, Privacy drops the directories (they can name hosts or mount
// points) and Strict keeps only a digest, so the package never records a name the profile exists
// to hide.
func describeSourceName(original string, profile contract.RedactionProfile) (string, string) {
	switch profile {
	case contract.RedactionProfileStandard:
		return original, SourceNameModePath
	case contract.RedactionProfilePrivacy:
		if index := strings.LastIndex(original, "/"); index >= 0 {
			return original[index+1:], SourceNameModeName
		}
		return original, SourceNameModeName
	default:
		sum := sha256.Sum256([]byte(original))
		return sourceNameHashPrefix + hex.EncodeToString(sum[:]), SourceNameModeHash
	}
}

// buildManifest assembles the manifest without the package-integrity block, which is filled in
// after the payload has been written.
func buildManifest(request Request, generatedAt time.Time, files []FileEntry,
	missing []domain.MissingEvidence) Manifest {
	manifest := Manifest{
		SchemaVersion:    ManifestSchemaVersion,
		ExporterVersion:  exporterVersion(request.ExporterVersion),
		ExportID:         request.ExportID,
		Format:           string(request.Format),
		GeneratedAt:      generatedAt,
		CutoffAt:         request.CutoffAt.UTC(),
		SourceSnapshotID: request.Run.SnapshotID,
		RelatedLogWindow: request.RelatedLogWindow,
		Core:             coreEvidence(request.Core),
		Missing:          missingEvidence(missing),
		Redaction:        redactionSummary(request.Run),
		Files:            files,
		LegalHold:        legalHold(request.Hold),
	}
	manifest.Scope = make([]ScopeEntry, 0, len(request.Scope))
	for _, scope := range request.Scope {
		manifest.Scope = append(manifest.Scope, ScopeEntry{Type: string(scope.Type), ID: scope.ID})
	}
	return manifest
}

// coreEvidence converts the domain core block into the manifest shape.
func coreEvidence(core domain.ManifestCoreEvidence) CoreEvidence {
	out := CoreEvidence{
		TaskID:          core.TaskID,
		PlanFingerprint: core.PlanFingerprint,
		Complete:        core.Complete,
	}
	if core.PlanID != nil {
		plan := *core.PlanID
		out.PlanID = &plan
	}
	out.ApprovalIDs = append(out.ApprovalIDs, core.ApprovalIDs...)
	out.AuditEventIDs = append(out.AuditEventIDs, core.AuditEventIDs...)
	return out
}

// missingEvidence converts declared absences into the manifest shape.
func missingEvidence(missing []domain.MissingEvidence) []MissingEvidence {
	if len(missing) == 0 {
		return nil
	}
	out := make([]MissingEvidence, 0, len(missing))
	for _, entry := range missing {
		out = append(out, MissingEvidence{
			Source:     entry.Source,
			Reason:     entry.Reason,
			RecordedAt: entry.RecordedAt.UTC(),
			Detail:     entry.Detail,
		})
	}
	return out
}

// redactionSummary reports what both #45 passes did, never a removed value.
func redactionSummary(run domain.EvidenceRedactionRun) RedactionSummary {
	export, _ := run.Redaction.Pass(domain.RedactionStageExport)
	summary := RedactionSummary{
		Profile:             string(run.Redaction.Profile),
		RuleSetVersion:      run.Redaction.RuleSetVersion,
		RulesApplied:        make([]string, 0, len(export.Rules)),
		SecondPassCompleted: true,
		ScanFailures:        scanFailureCount(run.Attachments),
	}
	for _, rule := range export.Rules {
		summary.RulesApplied = append(summary.RulesApplied, string(rule))
	}
	summary.RedactedFieldCount = run.Redaction.TotalFieldCount()
	if len(export.CategoryCounts) > 0 {
		summary.CategoryCounts = make(map[string]int, len(export.CategoryCounts))
		for category, count := range export.CategoryCounts {
			summary.CategoryCounts[string(category)] = count
		}
	}
	return summary
}

// scanFailureCount counts attachments a scanner did not clear.
func scanFailureCount(attachments []domain.AttachmentScan) int {
	failures := 0
	for _, attachment := range attachments {
		switch attachment.Scan.Status {
		case domain.ScanStatusFailed, domain.ScanStatusTimeout, domain.ScanStatusUnscanned:
			failures++
		case domain.ScanStatusClean, domain.ScanStatusInfected, domain.ScanStatusUnavailable,
			domain.ScanStatusDisabled:
		}
	}
	return failures
}

// legalHold converts the domain hold state into the manifest shape.
func legalHold(hold domain.LegalHold) LegalHold {
	out := LegalHold{Active: hold.Active, Reason: hold.Reason}
	if hold.HeldAt != nil {
		heldAt := hold.HeldAt.UTC()
		out.HeldAt = &heldAt
	}
	if hold.HeldBy != nil {
		out.HeldBy = &HeldBy{Kind: string(hold.HeldBy.Kind), ID: hold.HeldBy.ID}
	}
	if hold.NextReviewAt != nil {
		review := hold.NextReviewAt.UTC()
		out.NextReviewAt = &review
	}
	return out
}

// exporterVersion applies the default exporter version.
func exporterVersion(value string) string {
	if trimmed := strings.TrimSpace(value); trimmed != "" {
		return trimmed
	}
	return DefaultExporterVersion
}

// optionalString converts an optional identity into an optional string.
func optionalString(value *string) *string {
	if value == nil {
		return nil
	}
	out := *value
	return &out
}

// optionalTime copies one optional instant in UTC.
func optionalTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	out := value.UTC()
	return &out
}

// generatedAtOr prefers the source instant when one is recorded.
func generatedAtOr(value *time.Time, fallback domain.Timestamp) time.Time {
	if value != nil && !value.IsZero() {
		return value.UTC()
	}
	return fallback.UTC()
}

// detectDocumentType names the media type of one redacted document.
//
// It is a shape check, not an allowlist decision: a document is already admitted by #45. JSON is
// reported for a well-formed object or array, text for valid UTF-8 without NUL bytes, and
// binary otherwise, so the manifest describes what the bytes are rather than what the name
// suggests.
func detectDocumentType(content []byte) string {
	trimmed := bytes.TrimSpace(content)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		return "application/json"
	}
	if utf8.Valid(content) && bytes.IndexByte(content, 0) < 0 {
		return "text/plain"
	}
	return "application/octet-stream"
}

// describeEncoding records whether the bytes are UTF-8 text or binary.
func describeEncoding(content []byte) string {
	if utf8.Valid(content) && bytes.IndexByte(content, 0) < 0 {
		return "utf-8"
	}
	return "binary"
}

// sha256Hex renders the lowercase hex SHA-256 of a payload.
func sha256Hex(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// countStatus counts manifest files in one status.
func countStatus(files []FileEntry, status contract.ManifestEntryStatus) int {
	count := 0
	for _, file := range files {
		if file.Status == string(status) {
			count++
		}
	}
	return count
}
