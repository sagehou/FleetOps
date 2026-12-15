package evidencepkg

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// The manifest document.
//
// It mirrors the contract's EvidenceManifest/ExportPackageIntegrity/ManifestFileEntry schemas.
// Two fields are additive on purpose and documented in docs/EVIDENCE-ZIP.md:
//
//   - `source_snapshot_id` names the frozen snapshot the package was built from, which the
//     contract's core block has no field for.
//   - `redaction.rule_set_version` records the rule catalogue both #45 passes used.
//
// Files carry no digest. The baseline and the contract both forbid per-file hashes: integrity is
// the package digest recorded once under `package`. That digest covers every byte before
// manifest.json (the manifest cannot contain the hash of the archive it lives in); the
// complete-file SHA-256 is delivered in the external `.sha256` sidecar.

// ManifestSchemaVersion is the manifest schema this build writes.
const ManifestSchemaVersion = "1.0"

// DefaultExporterVersion is the exporter version written when a caller does not override it.
const DefaultExporterVersion = "fleetops-exporter-1.0.0"

// manifestSchemaPattern is the contract's `^\d+\.\d+$` schema-version shape.
var manifestSchemaPattern = regexp.MustCompile(`^\d+\.\d+$`)

// sha256Pattern is the contract's lowercase hex digest shape.
var sha256Pattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// ScopeEntry is one authorization scope in the frozen snapshot.
type ScopeEntry struct {
	Type string `json:"scope_type"`
	ID   string `json:"scope_id,omitempty"`
}

// LogWindow is the related-log window actually used.
type LogWindow struct {
	BeforeSeconds      int  `json:"before_seconds"`
	AfterSeconds       int  `json:"after_seconds"`
	BoundedByRetention bool `json:"bounded_by_retention"`
}

// CoreEvidence is the mandatory part of a package.
type CoreEvidence struct {
	TaskID          string   `json:"task_id"`
	PlanID          *string  `json:"plan_id,omitempty"`
	PlanFingerprint string   `json:"plan_fingerprint,omitempty"`
	ApprovalIDs     []string `json:"approval_ids,omitempty"`
	AuditEventIDs   []string `json:"audit_event_ids"`
	Complete        bool     `json:"complete"`
}

// MissingEvidence records one absent optional source with its stable reason.
type MissingEvidence struct {
	Source     string    `json:"source"`
	Reason     string    `json:"reason"`
	RecordedAt time.Time `json:"recorded_at"`
	Detail     string    `json:"detail,omitempty"`
}

// RedactionSummary is what the two #45 passes did, without any removed value.
type RedactionSummary struct {
	Profile             string         `json:"profile"`
	RuleSetVersion      string         `json:"rule_set_version"`
	RulesApplied        []string       `json:"rules_applied"`
	RedactedFieldCount  int            `json:"redacted_field_count"`
	SecondPassCompleted bool           `json:"second_pass_completed"`
	ScanFailures        int            `json:"scan_failures,omitempty"`
	CategoryCounts      map[string]int `json:"unredacted_category_counts,omitempty"`
}

// The original file name is reduced according to the redaction profile before it reaches the
// manifest: a path, a bare name or a digest. The mode field says which one the value is, so a
// reader never mistakes a hash for a name.
const (
	// SourceNameModePath records the original relative path.
	SourceNameModePath = "path"
	// SourceNameModeName records the original file name without its directories.
	SourceNameModeName = "name"
	// SourceNameModeHash records only a SHA-256 of the original relative path.
	SourceNameModeHash = "hash"
	// sourceNameHashPrefix marks a hashed source name and names the algorithm.
	sourceNameHashPrefix = "sha256:"
)

// FileEntry is one packaged evidence file.
type FileEntry struct {
	Path               string     `json:"path"`
	SizeBytes          int64      `json:"size_bytes"`
	DetectedType       string     `json:"detected_type"`
	Status             string     `json:"status"`
	SourceName         string     `json:"source_name"`
	SourceNameMode     string     `json:"source_name_mode"`
	SourceResourceID   *string    `json:"source_resource_id,omitempty"`
	SourceNodeID       *string    `json:"source_node_id,omitempty"`
	SourceModifiedAt   *time.Time `json:"source_modified_at,omitempty"`
	CollectedAt        *time.Time `json:"collected_at,omitempty"`
	Encoding           string     `json:"encoding,omitempty"`
	RedactionProfile   string     `json:"redaction_profile,omitempty"`
	RedactedFieldCount int        `json:"redacted_field_count,omitempty"`
}

// PackageIntegrity is the whole-package integrity block recorded in the manifest.
//
// The contract defines `sha256` as the digest of the complete ZIP file. That value cannot be
// written inside the archive it describes, so this writer leaves `sha256` empty and records what
// it can compute — the digest of the package payload, every archive byte before manifest.json —
// in the additive `payload_sha256` field, with `digest_scope` naming the region. The complete-file
// digest is delivered in the external `.sha256` sidecar and in the export row. docs/EVIDENCE-ZIP.md
// records the deviation.
type PackageIntegrity struct {
	// SHA256 is the contract's complete-file digest. Empty here; see the type comment.
	SHA256 string `json:"sha256,omitempty"`
	// SizeBytes is the size of the same payload region PayloadSHA256 covers.
	SizeBytes              int64 `json:"size_bytes"`
	SidecarSHA256Available bool  `json:"sidecar_sha256_available"`
	RangeRequestsSupported bool  `json:"range_requests_supported"`
	// PayloadSHA256 is the additive digest of the package payload, before manifest.json.
	PayloadSHA256 string `json:"payload_sha256"`
	// DigestScope names what PayloadSHA256 covers, so a reader is never left to guess.
	DigestScope string `json:"digest_scope"`
}

// DigestScopePackagePayload is the value PackageIntegrity.DigestScope carries.
const DigestScopePackagePayload = "package_payload_before_manifest"

// missingEvidenceReasons is the contract's closed list of absence reasons.
//
// It is a closed enum rather than free text so a reader can branch on it and an audit report can
// count it. A caller-supplied sentence would be untranslatable, unqueryable and unbounded.
var missingEvidenceReasons = map[string]struct{}{
	"not_collected":      {},
	"retention_elapsed":  {},
	"collection_failed":  {},
	"excluded_by_policy": {},
	"permission_denied":  {},
	"quarantined":        {},
	"unsupported_type":   {},
}

// isKnownMissingReason reports whether a reason is on the contract's enum.
func isKnownMissingReason(reason string) bool {
	_, known := missingEvidenceReasons[reason]
	return known
}

// MissingEvidenceReasons returns the declared reasons in documentation order.
func MissingEvidenceReasons() []string {
	return []string{
		"not_collected",
		"retention_elapsed",
		"collection_failed",
		"excluded_by_policy",
		"permission_denied",
		"quarantined",
		"unsupported_type",
	}
}

// HeldBy names the principal that applied a Legal Hold.
type HeldBy struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// LegalHold is the Legal Hold state recorded inside the manifest.
type LegalHold struct {
	Active       bool       `json:"active"`
	HeldAt       *time.Time `json:"held_at,omitempty"`
	HeldBy       *HeldBy    `json:"held_by,omitempty"`
	Reason       string     `json:"reason,omitempty"`
	NextReviewAt *time.Time `json:"next_review_at,omitempty"`
}

// ReadmeMetadata describes README.txt.
type ReadmeMetadata struct {
	ContainsObjectiveFactsOnly bool   `json:"contains_objective_facts_only"`
	Encoding                   string `json:"encoding"`
	NewlinePreserved           bool   `json:"newline_preserved"`
}

// Manifest is the typed `manifest.json` document.
type Manifest struct {
	SchemaVersion    string            `json:"schema_version"`
	ExporterVersion  string            `json:"exporter_version"`
	ExportID         string            `json:"export_id"`
	Format           string            `json:"format"`
	GeneratedAt      time.Time         `json:"generated_at"`
	Scope            []ScopeEntry      `json:"scope"`
	CutoffAt         time.Time         `json:"cutoff_at"`
	SourceSnapshotID string            `json:"source_snapshot_id"`
	RelatedLogWindow *LogWindow        `json:"related_log_window,omitempty"`
	Core             CoreEvidence      `json:"core_evidence"`
	Missing          []MissingEvidence `json:"missing_evidence,omitempty"`
	Redaction        RedactionSummary  `json:"redaction"`
	Files            []FileEntry       `json:"files"`
	Package          PackageIntegrity  `json:"package"`
	LegalHold        LegalHold         `json:"legal_hold"`
	Readme           ReadmeMetadata    `json:"readme"`
}

// Validate checks the manifest invariants the exporter and its readers rely on.
func (m Manifest) Validate() error {
	if !manifestSchemaPattern.MatchString(m.SchemaVersion) {
		return fmt.Errorf("%w: schema version %q is not MAJOR.MINOR", ErrRefused, m.SchemaVersion)
	}
	if strings.TrimSpace(m.ExporterVersion) == "" || len(m.ExporterVersion) > 64 {
		return fmt.Errorf("%w: an exporter version of 1..64 characters is required", ErrRefused)
	}
	if strings.TrimSpace(m.ExportID) == "" {
		return fmt.Errorf("%w: an export id is required", ErrRefused)
	}
	if !isKnownFormat(domain.ExportFormat(m.Format)) {
		return fmt.Errorf("%w: undeclared format %q", ErrRefused, m.Format)
	}
	if m.GeneratedAt.IsZero() || m.CutoffAt.IsZero() {
		return fmt.Errorf("%w: generated_at and cutoff_at are required", ErrRefused)
	}
	if m.GeneratedAt.Before(m.CutoffAt) {
		return fmt.Errorf("%w: generated_at is before cutoff_at", ErrRefused)
	}
	if len(m.Scope) == 0 {
		return fmt.Errorf("%w: the frozen scope is empty", ErrRefused)
	}
	if err := m.Core.validate(); err != nil {
		return err
	}
	if err := m.Redaction.validate(); err != nil {
		return err
	}
	if err := validateFiles(m.Files); err != nil {
		return err
	}
	if m.Package.SHA256 != "" && !sha256Pattern.MatchString(m.Package.SHA256) {
		return fmt.Errorf("%w: the package digest is not a lowercase hex SHA-256", ErrRefused)
	}
	if !sha256Pattern.MatchString(m.Package.PayloadSHA256) {
		return fmt.Errorf("%w: the payload digest is not a lowercase hex SHA-256", ErrRefused)
	}
	if m.Package.SizeBytes <= 0 {
		return fmt.Errorf("%w: the package payload size must be positive", ErrRefused)
	}
	if !m.Package.SidecarSHA256Available {
		return fmt.Errorf("%w: an external .sha256 sidecar is mandatory", ErrRefused)
	}
	if m.Package.DigestScope != DigestScopePackagePayload {
		return fmt.Errorf("%w: the package digest scope %q is not the declared %q",
			ErrRefused, m.Package.DigestScope, DigestScopePackagePayload)
	}
	if m.Readme.Encoding != "utf-8" || !m.Readme.ContainsObjectiveFactsOnly {
		return fmt.Errorf("%w: the README metadata must declare UTF-8 objective facts", ErrRefused)
	}
	if m.LegalHold.Active && m.LegalHold.HeldAt == nil {
		return fmt.Errorf("%w: a legal hold requires a hold instant", ErrRefused)
	}
	for _, missing := range m.Missing {
		if err := validateMissingEntry(missing.Source, missing.Reason, missing.Detail, missing.RecordedAt); err != nil {
			return err
		}
	}
	return nil
}

// validateMissingEntry checks one declared absence against the contract.
//
// The reason is the contract's closed enum, not free text: a caller-supplied sentence would be
// untranslatable and unqueryable, and a typo would turn a counted category into a one-off string.
func validateMissingEntry(source, reason, detail string, recordedAt time.Time) error {
	if strings.TrimSpace(source) == "" || len(source) > 128 {
		return fmt.Errorf("%w: missing evidence requires a source of 1..128 characters", ErrMissingEvidence)
	}
	if !isKnownMissingReason(reason) {
		return fmt.Errorf("%w: missing evidence reason %q is not on the declared enum",
			ErrMissingEvidence, reason)
	}
	if len(detail) > 512 {
		return fmt.Errorf("%w: missing evidence carries more than 512 characters of detail",
			ErrMissingEvidence)
	}
	if recordedAt.IsZero() {
		return fmt.Errorf("%w: missing evidence requires a recorded instant", ErrMissingEvidence)
	}
	return nil
}

// validate checks the mandatory core block.
func (c CoreEvidence) validate() error {
	if !c.Complete {
		return fmt.Errorf("%w: core evidence is incomplete; packaging is blocked", ErrRefused)
	}
	if strings.TrimSpace(c.TaskID) == "" || len(c.AuditEventIDs) == 0 {
		return fmt.Errorf("%w: core evidence requires a task id and audit events", ErrRefused)
	}
	return nil
}

// validate checks the redaction summary.
func (r RedactionSummary) validate() error {
	if !domain.IsKnownRedactionProfile(contract.RedactionProfile(r.Profile)) {
		return fmt.Errorf("%w: undeclared redaction profile %q", ErrRefused, r.Profile)
	}
	if strings.TrimSpace(r.RuleSetVersion) == "" {
		return fmt.Errorf("%w: the redaction rule set version is required", ErrRefused)
	}
	if !r.SecondPassCompleted {
		return fmt.Errorf("%w: the export redaction pass must have run", ErrRefused)
	}
	if r.RedactedFieldCount < 0 {
		return fmt.Errorf("%w: the redacted field count must not be negative", ErrRefused)
	}
	if len(r.RulesApplied) > 32 {
		return fmt.Errorf("%w: more than 32 redaction rules applied", ErrRefused)
	}
	return nil
}

// validateSourceName checks the original-name field matches its declared mode.
//
// A hash mode must carry a `sha256:` prefix and a full digest, so a reader can tell "the name was
// withheld by the strict profile" from "the exporter recorded the name".
func validateSourceName(value, mode string) error {
	if strings.TrimSpace(value) == "" || len(value) > 512 {
		return fmt.Errorf("%w: a source name of 1..512 characters is required", ErrRefused)
	}
	switch mode {
	case SourceNameModePath, SourceNameModeName:
		return nil
	case SourceNameModeHash:
		if !strings.HasPrefix(value, sourceNameHashPrefix) {
			return fmt.Errorf("%w: a hashed source name requires the %q prefix",
				ErrRefused, sourceNameHashPrefix)
		}
		if !sha256Pattern.MatchString(strings.TrimPrefix(value, sourceNameHashPrefix)) {
			return fmt.Errorf("%w: a hashed source name requires a lowercase hex SHA-256", ErrRefused)
		}
		return nil
	default:
		return fmt.Errorf("%w: undeclared source name mode %q", ErrRefused, mode)
	}
}

// validateFiles checks every entry and refuses duplicates.
func validateFiles(files []FileEntry) error {
	seen := make(map[string]struct{}, len(files))
	for _, file := range files {
		if err := domain.ValidateAttachmentPath(file.Path); err != nil {
			return fmt.Errorf("%w: manifest path %q: %w", ErrRefused, file.Path, err)
		}
		directory := strings.SplitN(file.Path, "/", 2)[0]
		if !isStandardDirectory(directory) {
			return fmt.Errorf("%w: manifest path %q is outside the standard directories", ErrRefused, file.Path)
		}
		if file.SizeBytes < 0 || file.SizeBytes > 50<<20 {
			return fmt.Errorf("%w: manifest path %q has an out-of-range size", ErrRefused, file.Path)
		}
		if strings.TrimSpace(file.DetectedType) == "" || len(file.DetectedType) > 128 {
			return fmt.Errorf("%w: manifest path %q has no detected type", ErrRefused, file.Path)
		}
		if err := validateSourceName(file.SourceName, file.SourceNameMode); err != nil {
			return err
		}
		if !domain.IsKnownAttachmentStatus(contract.ManifestEntryStatus(file.Status)) {
			return fmt.Errorf("%w: manifest path %q has an undeclared status %q",
				ErrRefused, file.Path, file.Status)
		}
		if _, duplicate := seen[file.Path]; duplicate {
			return fmt.Errorf("%w: manifest path %q appears twice", ErrRefused, file.Path)
		}
		seen[file.Path] = struct{}{}
	}
	return nil
}

// MarshalJSON renders the manifest.
//
// It returns compact JSON so that callers which indent it (json.MarshalIndent, Encode) decide
// the final layout; the field order is the struct order, so the bytes are deterministic.
func (m Manifest) MarshalJSON() ([]byte, error) {
	type alias Manifest
	return json.Marshal(alias(m))
}

// Encode serializes the manifest for inclusion in the archive.
func (m Manifest) Encode() ([]byte, error) {
	var buffer strings.Builder
	encoded := json.NewEncoder(&buffer)
	encoded.SetEscapeHTML(false)
	encoded.SetIndent("", "  ")
	if err := encoded.Encode(m); err != nil {
		return nil, fmt.Errorf("encode manifest: %w", err)
	}
	return []byte(buffer.String()), nil
}

// isKnownFormat reports whether a value is a declared export format.
func isKnownFormat(format domain.ExportFormat) bool {
	for _, candidate := range contract.ExportFormatValues {
		if candidate == format {
			return true
		}
	}
	return false
}
