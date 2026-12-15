package domain

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Two-stage redaction, attachment validation, scanning and quarantine (Issue #45).
//
// This file owns the model the export pipeline is built on. The rule catalogue, the magic-byte
// checks and the ClamAV adapter live in internal/evidence; they produce these values and never
// invent a second vocabulary for them.
//
// Five rules shape everything here:
//
//  1. Two passes always run. The collection pass runs while evidence is collected and the export
//     pass runs before packaging, both with the same rule set version. A pass that found nothing is
//     still a pass: "already redacted" is never a reason to skip the second scan, because the first
//     pass ran against a different window, a different rule set or a different author.
//  2. The original stays sealed. Redaction produces a derived copy plus a record of the rules and
//     counts; the removed value is never stored, so the record cannot become the leak it prevents.
//  3. Attachments are validated on path, declared type and size, and the declared type is checked
//     against the bytes. An unknown type is refused, never admitted by default.
//  4. A scan result is explicit. Clean, infected, failed, timed out, unavailable, disabled and
//     unscanned are different facts, and only `clean` may be reported as scanned. A scanner that is
//     unavailable blocks the export instead of letting unscanned content through.
//  5. A quarantined attachment is never packaged. It keeps its digest, its metadata and its
//     reason, and releasing it requires a clean rescan with updated signatures, fresh MFA and a
//     reason.

// CurrentRedactionRuleSetVersion identifies the rule catalogue this build applies.
//
// Both passes must carry the same version. A stored run whose version is not this one is refused
// rather than reinterpreted, so changing a pattern without bumping the version cannot silently
// change what an old record means.
const CurrentRedactionRuleSetVersion = "redaction-rules-v1"

// RedactionStage is one of the two mandatory redaction passes.
type RedactionStage string

// Declared stages. The order is the order they run in.
const (
	// RedactionStageCollection runs while evidence is collected, before it is stored.
	RedactionStageCollection RedactionStage = "collection"
	// RedactionStageExport runs immediately before packaging, over the derived evidence.
	RedactionStageExport RedactionStage = "export"
)

// RedactionStageOrder is the mandatory pass order.
var RedactionStageOrder = []RedactionStage{RedactionStageCollection, RedactionStageExport}

// IsKnownRedactionStage reports whether the value is a declared stage.
func IsKnownRedactionStage(stage RedactionStage) bool {
	for _, candidate := range RedactionStageOrder {
		if candidate == stage {
			return true
		}
	}
	return false
}

// RedactionCategory is one kind of sensitive content the catalogue recognises.
//
// The first ten categories map one-to-one onto the contract's `RedactionRule` enum and are hidden
// by every profile. The rest are profile-dependent and are counted only: the contract publishes no
// rule identifier for them, and inventing one would extend a frozen enum (#3 owns that surface).
type RedactionCategory string

// Declared categories.
const (
	RedactionCategoryCredentialKeyName RedactionCategory = "credential_key_name"
	RedactionCategoryBearerToken       RedactionCategory = "bearer_token"
	RedactionCategoryBasicAuth         RedactionCategory = "basic_auth"
	RedactionCategoryPrivateKeyBlock   RedactionCategory = "private_key_block"
	RedactionCategoryCookieHeader      RedactionCategory = "cookie_header"
	RedactionCategoryConnectionString  RedactionCategory = "connection_string"
	RedactionCategoryEnvSecretValue    RedactionCategory = "env_secret_value"
	RedactionCategorySessionToken      RedactionCategory = "session_token"
	RedactionCategoryAPIKeyPattern     RedactionCategory = "api_key_pattern"
	RedactionCategorySecretValueField  RedactionCategory = "secret_value_field"
	RedactionCategoryIPAddress         RedactionCategory = "ip_address"
	RedactionCategoryDomain            RedactionCategory = "domain"
	RedactionCategoryUsername          RedactionCategory = "username"
	RedactionCategoryHostname          RedactionCategory = "hostname"
	RedactionCategoryBusinessID        RedactionCategory = "business_identifier"
	RedactionCategorySensitivePath     RedactionCategory = "sensitive_path"
)

// RedactionCategoryValues lists every legal category once.
var RedactionCategoryValues = []RedactionCategory{
	RedactionCategoryCredentialKeyName,
	RedactionCategoryBearerToken,
	RedactionCategoryBasicAuth,
	RedactionCategoryPrivateKeyBlock,
	RedactionCategoryCookieHeader,
	RedactionCategoryConnectionString,
	RedactionCategoryEnvSecretValue,
	RedactionCategorySessionToken,
	RedactionCategoryAPIKeyPattern,
	RedactionCategorySecretValueField,
	RedactionCategoryIPAddress,
	RedactionCategoryDomain,
	RedactionCategoryUsername,
	RedactionCategoryHostname,
	RedactionCategoryBusinessID,
	RedactionCategorySensitivePath,
}

// IsKnownRedactionCategory reports whether the value is a declared category.
func IsKnownRedactionCategory(category RedactionCategory) bool {
	for _, candidate := range RedactionCategoryValues {
		if candidate == category {
			return true
		}
	}
	return false
}

// IsKnownRedactionProfile reports whether the value is a declared redaction profile.
func IsKnownRedactionProfile(profile RedactionProfile) bool {
	for _, candidate := range contract.RedactionProfileValues {
		if candidate == profile {
			return true
		}
	}
	return false
}

// redactionCategoryProfiles maps each category to the profiles that hide it.
//
// Every category with a contract rule identifier is hidden by all three profiles: the baseline
// requires known passwords, tokens and private keys to be hidden regardless of profile. The
// profile-dependent categories are the ones the baseline adds for Privacy and Strict.
var redactionCategoryProfiles = map[RedactionCategory][]RedactionProfile{
	RedactionCategoryCredentialKeyName: {contract.RedactionProfileStandard, contract.RedactionProfilePrivacy, contract.RedactionProfileStrict},
	RedactionCategoryBearerToken:       {contract.RedactionProfileStandard, contract.RedactionProfilePrivacy, contract.RedactionProfileStrict},
	RedactionCategoryBasicAuth:         {contract.RedactionProfileStandard, contract.RedactionProfilePrivacy, contract.RedactionProfileStrict},
	RedactionCategoryPrivateKeyBlock:   {contract.RedactionProfileStandard, contract.RedactionProfilePrivacy, contract.RedactionProfileStrict},
	RedactionCategoryCookieHeader:      {contract.RedactionProfileStandard, contract.RedactionProfilePrivacy, contract.RedactionProfileStrict},
	RedactionCategoryConnectionString:  {contract.RedactionProfileStandard, contract.RedactionProfilePrivacy, contract.RedactionProfileStrict},
	RedactionCategoryEnvSecretValue:    {contract.RedactionProfileStandard, contract.RedactionProfilePrivacy, contract.RedactionProfileStrict},
	RedactionCategorySessionToken:      {contract.RedactionProfileStandard, contract.RedactionProfilePrivacy, contract.RedactionProfileStrict},
	RedactionCategoryAPIKeyPattern:     {contract.RedactionProfileStandard, contract.RedactionProfilePrivacy, contract.RedactionProfileStrict},
	RedactionCategorySecretValueField:  {contract.RedactionProfileStandard, contract.RedactionProfilePrivacy, contract.RedactionProfileStrict},
	RedactionCategoryIPAddress:         {contract.RedactionProfilePrivacy, contract.RedactionProfileStrict},
	RedactionCategoryDomain:            {contract.RedactionProfilePrivacy, contract.RedactionProfileStrict},
	RedactionCategoryUsername:          {contract.RedactionProfilePrivacy, contract.RedactionProfileStrict},
	RedactionCategoryHostname:          {contract.RedactionProfileStrict},
	RedactionCategoryBusinessID:        {contract.RedactionProfileStrict},
	RedactionCategorySensitivePath:     {contract.RedactionProfileStrict},
}

// redactionCategoryRule maps the categories the contract names onto their rule identifier.
//
// The remaining categories deliberately have no rule identifier. The contract marks its
// `RedactionRule` enum extensible, but publishing a value #3 never declared would make the
// manifest claim a vocabulary this build does not own, so those categories are counted in
// `unredacted_category_counts`-style metadata instead.
var redactionCategoryRule = map[RedactionCategory]RedactionRule{
	RedactionCategoryCredentialKeyName: contract.RedactionRuleCredentialKeyName,
	RedactionCategoryBearerToken:       contract.RedactionRuleBearerToken,
	RedactionCategoryBasicAuth:         contract.RedactionRuleBasicAuth,
	RedactionCategoryPrivateKeyBlock:   contract.RedactionRulePrivateKeyBlock,
	RedactionCategoryCookieHeader:      contract.RedactionRuleCookieHeader,
	RedactionCategoryConnectionString:  contract.RedactionRuleConnectionString,
	RedactionCategoryEnvSecretValue:    contract.RedactionRuleEnvSecretValue,
	RedactionCategorySessionToken:      contract.RedactionRuleSessionToken,
	RedactionCategoryAPIKeyPattern:     contract.RedactionRuleAPIKeyPattern,
	RedactionCategorySecretValueField:  contract.RedactionRuleSecretValueField,
}

// RedactionCategoriesForProfile returns the categories one profile hides, in catalogue order.
//
// An unknown profile yields nothing rather than the baseline, so a caller that forgot to resolve a
// profile cannot end up with "everything hidden" or, worse, an implicit default.
func RedactionCategoriesForProfile(profile RedactionProfile) []RedactionCategory {
	hidden := make([]RedactionCategory, 0, len(RedactionCategoryValues))
	for _, category := range RedactionCategoryValues {
		for _, candidate := range redactionCategoryProfiles[category] {
			if candidate == profile {
				hidden = append(hidden, category)
				break
			}
		}
	}
	return hidden
}

// RedactionRuleForCategory returns the contract rule identifier for a category, when one exists.
func RedactionRuleForCategory(category RedactionCategory) (RedactionRule, bool) {
	rule, found := redactionCategoryRule[category]
	return rule, found
}

// isKnownContractRedactionRule reports whether the value is one the contract declares.
//
// A rule this build cannot name is refused rather than stored: an opaque string in a manifest would
// claim a vocabulary no reader can interpret.
func isKnownContractRedactionRule(rule RedactionRule) bool {
	for _, candidate := range contract.RedactionRuleValues {
		if candidate == rule {
			return true
		}
	}
	return false
}

// IsAlwaysRedactedCategory reports whether every profile hides the category.
//
// It is the invariant the baseline states in one sentence: known passwords, tokens and private
// keys are always hidden, whatever profile the caller chose.
func IsAlwaysRedactedCategory(category RedactionCategory) bool {
	return len(redactionCategoryProfiles[category]) == len(contract.RedactionProfileValues)
}

// RedactionPass is the record of one stage's work.
//
// The counts and rule identifiers are the whole record: no removed value and no unredacted content
// is retained, so the pass cannot leak what it was applied to remove.
type RedactionPass struct {
	Stage          RedactionStage
	RuleSetVersion string
	Profile        RedactionProfile
	// Rules is the sorted union of the contract rule identifiers that matched.
	Rules []RedactionRule
	// CategoryCounts reports how many fields each category removed or rewrote.
	CategoryCounts map[RedactionCategory]int
	// RedactedFieldCount is the total number of removed or rewritten fields.
	RedactedFieldCount int
	// Changed reports whether this pass rewrote anything. A false value does not mean the pass
	// did not run: it means it found nothing, which is exactly what the second pass records when
	// the first one already removed everything.
	Changed bool
	At      Timestamp
}

// Validate checks one pass is interpretable and attributable.
func (p RedactionPass) Validate() error {
	if !IsKnownRedactionStage(p.Stage) {
		return fmt.Errorf("undeclared redaction stage %q", p.Stage)
	}
	if strings.TrimSpace(p.RuleSetVersion) == "" {
		return errors.New("a redaction pass requires a rule set version")
	}
	if len(p.RuleSetVersion) > 64 {
		return errors.New("redaction rule set version exceeds 64 characters")
	}
	if !IsKnownRedactionProfile(p.Profile) {
		return fmt.Errorf("undeclared redaction profile %q", p.Profile)
	}
	if p.RedactedFieldCount < 0 {
		return errors.New("redaction field count must not be negative")
	}
	if p.At.IsZero() {
		return errors.New("a redaction pass requires an instant")
	}
	total := 0
	for _, category := range sortedCategoryKeys(p.CategoryCounts) {
		if !IsKnownRedactionCategory(category) {
			return fmt.Errorf("undeclared redaction category %q", category)
		}
		count := p.CategoryCounts[category]
		if count < 0 {
			return fmt.Errorf("redaction category %q has a negative count", category)
		}
		total += count
	}
	if total != p.RedactedFieldCount {
		return fmt.Errorf("redaction category counts total %d but the pass reports %d fields",
			total, p.RedactedFieldCount)
	}
	for _, rule := range p.Rules {
		if !isKnownContractRedactionRule(rule) {
			return fmt.Errorf("undeclared redaction rule %q", rule)
		}
	}
	return nil
}

// HasRule reports whether the pass applied a contract rule.
func (p RedactionPass) HasRule(rule RedactionRule) bool {
	for _, candidate := range p.Rules {
		if candidate == rule {
			return true
		}
	}
	return false
}

// EvidenceRedaction is the two-pass record of one export preparation.
//
// Both stages must be present, in order, carrying the same rule set version and the profile the
// caller asked for. The model refuses anything less, so "the second pass was skipped because the
// first one found something" cannot be represented at all.
type EvidenceRedaction struct {
	RuleSetVersion string
	Profile        RedactionProfile
	Passes         []RedactionPass
}

// Validate checks both passes are present, ordered and consistent.
func (r EvidenceRedaction) Validate() error {
	if strings.TrimSpace(r.RuleSetVersion) == "" {
		return errors.New("a redaction record requires a rule set version")
	}
	if !IsKnownRedactionProfile(r.Profile) {
		return fmt.Errorf("undeclared redaction profile %q", r.Profile)
	}
	if len(r.Passes) != len(RedactionStageOrder) {
		return fmt.Errorf("%w: redaction requires both passes, got %d",
			ErrRedactionInvalid, len(r.Passes))
	}
	for index, stage := range RedactionStageOrder {
		pass := r.Passes[index]
		if pass.Stage != stage {
			return fmt.Errorf("%w: redaction pass %d is %q, want %q",
				ErrRedactionInvalid, index+1, pass.Stage, stage)
		}
		if err := pass.Validate(); err != nil {
			return fmt.Errorf("%w: %w", ErrRedactionInvalid, err)
		}
		if pass.RuleSetVersion != r.RuleSetVersion {
			return fmt.Errorf("%w: pass %q used rule set %q but the record claims %q",
				ErrRedactionRuleSetMismatch, pass.Stage, pass.RuleSetVersion, r.RuleSetVersion)
		}
		if pass.Profile != r.Profile {
			return fmt.Errorf("%w: pass %q used profile %q but the record claims %q",
				ErrRedactionInvalid, pass.Stage, pass.Profile, r.Profile)
		}
	}
	if r.RuleSetVersion != CurrentRedactionRuleSetVersion {
		return fmt.Errorf("%w: rule set %q is not the current %q",
			ErrRedactionRuleSetMismatch, r.RuleSetVersion, CurrentRedactionRuleSetVersion)
	}
	return nil
}

// Pass returns one stage's record.
func (r EvidenceRedaction) Pass(stage RedactionStage) (RedactionPass, bool) {
	for _, pass := range r.Passes {
		if pass.Stage == stage {
			return pass, true
		}
	}
	return RedactionPass{}, false
}

// TotalFieldCount reports how many fields both passes removed or rewrote together.
func (r EvidenceRedaction) TotalFieldCount() int {
	total := 0
	for _, pass := range r.Passes {
		total += pass.RedactedFieldCount
	}
	return total
}

// AttachmentMetadata is the readable metadata that survives redaction.
//
// It is deliberately separate from the content: redaction rewrites bytes and never touches the
// name, size, instant, encoding or source identity, so a reader can still tell what a document is
// and where it came from after its secret values were removed.
type AttachmentMetadata struct {
	Name       string
	SizeBytes  int64
	ModifiedAt *Timestamp
	Encoding   string
	NodeID     *NodeID
	ResourceID *ResourceID
	SourceTime *EvidenceSourceTime
}

// Validate bounds the metadata a caller can attach to a document.
func (m AttachmentMetadata) Validate() error {
	if strings.TrimSpace(m.Name) == "" {
		return errors.New("document metadata requires a name")
	}
	if len(m.Name) > 512 {
		return errors.New("document metadata name exceeds 512 characters")
	}
	if m.SizeBytes < 0 {
		return errors.New("document metadata size must not be negative")
	}
	if len(m.Encoding) > 32 {
		return errors.New("document metadata encoding exceeds 32 characters")
	}
	if m.SourceTime != nil {
		if err := m.SourceTime.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// EvidenceDocument is one piece of textual evidence before redaction.
//
// Content is untrusted: it may contain a credential, a token or a private key, which is why the
// only way to store it is through a redaction pass.
type EvidenceDocument struct {
	Name     string
	Content  []byte
	Metadata AttachmentMetadata
}

// RedactedDocumentRecord is what is retained about one redacted document.
//
// The derived copy itself is handed to the packaging step (#46) and not stored here; what stays is
// the identity, the before/after digest and the count, so a reader can prove redaction ran without
// keeping the content it removed.
type RedactedDocumentRecord struct {
	Name         string
	InputDigest  string
	OutputDigest string
	FieldCount   int
	Changed      bool
}

// Validate checks one document record is interpretable.
func (d RedactedDocumentRecord) Validate() error {
	if strings.TrimSpace(d.Name) == "" {
		return errors.New("a redacted document requires a name")
	}
	if len(d.Name) > 512 {
		return errors.New("redacted document name exceeds 512 characters")
	}
	if !isHexDigest(d.InputDigest) || !isHexDigest(d.OutputDigest) {
		return errors.New("redacted document digests must be lowercase hex SHA-256 values")
	}
	if d.FieldCount < 0 {
		return errors.New("redacted document field count must not be negative")
	}
	return nil
}

// ScanStatus is the explicit outcome of one attachment scan.
//
// `unscanned` is a claim in its own right: it says the content was not inspected and must not be
// described as clean. `disabled` says no scanner is configured, which is different from a scanner
// that was configured and failed.
type ScanStatus string

// Declared scan statuses.
const (
	// ScanStatusClean reports that a scanner inspected the content and found nothing.
	ScanStatusClean ScanStatus = "clean"
	// ScanStatusInfected reports a malware signature match.
	ScanStatusInfected ScanStatus = "infected"
	// ScanStatusFailed reports that the scanner ran and could not complete the scan.
	ScanStatusFailed ScanStatus = "failed"
	// ScanStatusTimeout reports that the scan exceeded its bounded deadline.
	ScanStatusTimeout ScanStatus = "timeout"
	// ScanStatusUnavailable reports that the scanner could not be reached at all. It blocks export.
	ScanStatusUnavailable ScanStatus = "unavailable"
	// ScanStatusDisabled reports that no scanner is configured. It does not block export, but
	// every attachment it covers is excluded from the ordinary ZIP.
	ScanStatusDisabled ScanStatus = "disabled"
	// ScanStatusUnscanned reports content that is deliberately not inspected, such as a
	// passphrase-protected archive, which is never cracked or decrypted.
	ScanStatusUnscanned ScanStatus = "unscanned"
)

// ScanStatusValues lists every legal scan status once.
var ScanStatusValues = []ScanStatus{
	ScanStatusClean,
	ScanStatusInfected,
	ScanStatusFailed,
	ScanStatusTimeout,
	ScanStatusUnavailable,
	ScanStatusDisabled,
	ScanStatusUnscanned,
}

// IsKnownScanStatus reports whether the value is a declared scan status.
func IsKnownScanStatus(status ScanStatus) bool {
	for _, candidate := range ScanStatusValues {
		if candidate == status {
			return true
		}
	}
	return false
}

// ArchiveScanStats records what a bounded recursive archive walk did.
//
// A limit that was hit is recorded rather than silently truncating the walk: a partially inspected
// archive is Unscanned, and saying so is the only honest option.
type ArchiveScanStats struct {
	Depth         int
	ExpandedBytes int64
	Files         int
	Elapsed       int64
	// Encrypted reports a passphrase-protected archive. Its contents are never cracked, decrypted
	// or scanned, and the archive may only travel unchanged with an explicit confirmation.
	Encrypted bool
	// LimitHit names the bound that stopped the walk: depth, expanded_bytes, files or time.
	LimitHit string
}

// Validate bounds one archive report.
func (a ArchiveScanStats) Validate() error {
	if a.Depth < 0 || a.Depth > 64 {
		return errors.New("archive depth is outside [0, 64]")
	}
	if a.ExpandedBytes < 0 || a.Files < 0 || a.Elapsed < 0 {
		return errors.New("archive counters must not be negative")
	}
	switch a.LimitHit {
	case "", "depth", "expanded_bytes", "files", "time":
	default:
		return fmt.Errorf("undeclared archive limit %q", a.LimitHit)
	}
	return nil
}

// AttachmentScan is the validated, scanned state of one attachment.
//
// Status is a decision, not an input: NewAttachmentScan derives it from the scan status and the
// target format, so an infected attachment cannot be described as included even if a caller asked
// for it.
type AttachmentScan struct {
	ID           string
	Path         string
	DeclaredType string
	DetectedType string
	SizeBytes    int64
	// ContentDigest is the SHA-256 of the attachment bytes. Quarantine keeps it so the original can
	// be identified without keeping its content in the evidence record.
	ContentDigest string
	Status        AttachmentStatus
	Scan          ScanOutcome
}

// ScanOutcome is the scanner's report about one attachment.
type ScanOutcome struct {
	Status           ScanStatus
	Engine           string
	EngineVersion    string
	SignatureVersion string
	SignatureDate    *Timestamp
	SignatureStale   bool
	// Detection is the signature name, never the matched bytes.
	Detection string
	Detail    string
	Archive   *ArchiveScanStats
	ScannedAt Timestamp
}

// Validate checks one scan report is coherent.
func (o ScanOutcome) Validate() error {
	if !IsKnownScanStatus(o.Status) {
		return fmt.Errorf("undeclared scan status %q", o.Status)
	}
	if strings.TrimSpace(o.Engine) == "" {
		return errors.New("a scan report requires an engine name")
	}
	if len(o.Engine) > 64 || len(o.EngineVersion) > 128 || len(o.SignatureVersion) > 128 {
		return errors.New("scan engine metadata exceeds its bound")
	}
	if (o.Status == ScanStatusClean || o.Status == ScanStatusInfected) &&
		(o.Engine == scanEngineNone || o.SignatureVersion == "") {
		// A verdict has to name the engine and the signature database it came from; otherwise
		// "clean" is indistinguishable from "nobody looked", and a detection could not be recorded
		// with the database version a false-positive release compares against.
		return errors.New("a scan verdict requires an engine and a signature version")
	}
	if o.Status == ScanStatusInfected && strings.TrimSpace(o.Detection) == "" {
		return errors.New("an infected scan requires the detection name")
	}
	if len(o.Detection) > 256 || len(o.Detail) > 512 {
		return errors.New("scan report text exceeds its bound")
	}
	if o.Status == ScanStatusClean && o.Detection != "" {
		return errors.New("a clean scan must not name a detection")
	}
	if o.Archive != nil {
		if err := o.Archive.Validate(); err != nil {
			return err
		}
	}
	if o.ScannedAt.IsZero() {
		return errors.New("a scan report requires an instant")
	}
	if o.SignatureDate != nil && o.SignatureDate.IsZero() {
		return errors.New("a scan signature date must not be the zero instant")
	}
	return nil
}

// scanEngineNone names the placeholder engine a non-scanning report uses.
//
// `disabled` and `unscanned` are honest answers from a component that did not scan, so the engine
// field says so instead of naming a scanner that never ran.
const scanEngineNone = "none"

// AttachmentStatus is the per-file inclusion decision.
//
// It mirrors the contract's `ManifestEntryStatus` exactly, so a decision is carried into a manifest
// unchanged.
type AttachmentStatus = contract.ManifestEntryStatus

// Decision derives the inclusion status for one attachment.
//
// The rules are the baseline's, in one place:
//
//   - an infected attachment is quarantined and never enters either ZIP;
//   - a clean attachment is included;
//   - an unavailable scanner blocks the whole export (an error, not a status), because letting
//     unscanned content through would make "we scanned it" unknowable;
//   - a passphrase-protected archive with an explicit confirmation is included as-is in either
//     format, under the specific exception the baseline names (Q294);
//   - anything else unscanned is excluded from the ordinary ZIP, and included as-is in the
//     AES-256 ZIP only with an explicit confirmation.
func (s AttachmentScan) Decision(format ExportFormat, allowUnscanned bool) (AttachmentStatus, error) {
	switch s.Scan.Status {
	case ScanStatusInfected:
		return contract.ManifestEntryStatusQuarantined, nil
	case ScanStatusClean:
		return contract.ManifestEntryStatusIncluded, nil
	case ScanStatusUnavailable:
		return "", fmt.Errorf("%w: attachment %q could not be scanned because the scanner is unavailable",
			ErrScanUnavailable, s.Path)
	case ScanStatusFailed, ScanStatusTimeout, ScanStatusDisabled, ScanStatusUnscanned:
		if allowUnscanned {
			// A passphrase-protected archive is the specific exception the baseline names: it may
			// travel unchanged in either format after an explicit confirmation, because its contents
			// were never going to be inspected and the recipient is told so. Every other unscanned
			// state is confined to the AES-256 ZIP, which is the human-confirmed delivery.
			if s.Scan.Status == ScanStatusUnscanned && s.Scan.Archive != nil && s.Scan.Archive.Encrypted {
				return contract.ManifestEntryStatusUnscanned, nil
			}
			if format == contract.ExportFormatAES256Zip {
				return contract.ManifestEntryStatusUnscanned, nil
			}
		}
		return contract.ManifestEntryStatusExcluded, nil
	default:
		return "", fmt.Errorf("%w: undeclared scan status %q", ErrRedactionInvalid, s.Scan.Status)
	}
}

// Validate checks one attachment decision.
func (s AttachmentScan) Validate() error {
	if strings.TrimSpace(s.ID) == "" {
		return errors.New("an attachment requires an id")
	}
	if err := ValidateAttachmentPath(s.Path); err != nil {
		return err
	}
	if strings.TrimSpace(s.DeclaredType) == "" {
		return errors.New("an attachment requires a declared type")
	}
	if strings.TrimSpace(s.DetectedType) == "" {
		return errors.New("an attachment requires a detected type")
	}
	if s.SizeBytes < 0 {
		return errors.New("attachment size must not be negative")
	}
	if !isHexDigest(s.ContentDigest) {
		return errors.New("attachment content digest must be a lowercase hex SHA-256")
	}
	if !IsKnownAttachmentStatus(s.Status) {
		return fmt.Errorf("undeclared attachment status %q", s.Status)
	}
	if err := s.Scan.Validate(); err != nil {
		return err
	}
	// A decision and its scan cannot disagree: an infected attachment is quarantined and nothing
	// else, and a quarantined attachment is one a scan found infected.
	if (s.Scan.Status == ScanStatusInfected) != (s.Status == contract.ManifestEntryStatusQuarantined) {
		return fmt.Errorf("%w: attachment %q is %q but its scan is %q",
			ErrRedactionInvalid, s.Path, s.Status, s.Scan.Status)
	}
	return nil
}

// IsKnownAttachmentStatus reports whether the value is a declared manifest entry status.
func IsKnownAttachmentStatus(status AttachmentStatus) bool {
	for _, candidate := range contract.ManifestEntryStatusValues {
		if candidate == status {
			return true
		}
	}
	return false
}

// ValidateAttachmentPath validates a relative attachment path.
//
// It is exported because the validator in internal/evidence and the model must agree: a path the
// validator accepted but the model refused would turn a rejected upload into a failed export.
func ValidateAttachmentPath(path string) error {
	if path == "" {
		return errors.New("an attachment path is required")
	}
	if len(path) > 512 {
		return errors.New("an attachment path exceeds 512 characters")
	}
	if strings.ContainsRune(path, 0) {
		return errors.New("an attachment path contains a NUL byte")
	}
	if strings.Contains(path, `\`) {
		return errors.New("an attachment path must use forward slashes")
	}
	if strings.HasPrefix(path, "/") {
		return errors.New("an attachment path must be relative")
	}
	for _, part := range strings.Split(path, "/") {
		switch part {
		case "":
			return errors.New("an attachment path contains an empty segment")
		case ".", "..":
			return fmt.Errorf("an attachment path contains a %q segment", part)
		}
		for _, r := range part {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			case r == '.', r == '-', r == '_':
			default:
				return fmt.Errorf("an attachment path contains the unsupported character %q", r)
			}
		}
	}
	// A Windows drive or an alternate data stream would be interpreted by a later tool, not by
	// this one, so both are refused here rather than trusted to the packager.
	if strings.Contains(path, ":") {
		return errors.New("an attachment path must not contain a colon")
	}
	return nil
}

// QuarantineReason is the stable machine reason an attachment was quarantined.
type QuarantineReason string

// Declared quarantine reasons.
const (
	// QuarantineReasonMalware is a signature match.
	QuarantineReasonMalware QuarantineReason = "malware_detected"
)

// IsKnownQuarantineReason reports whether the value is a declared reason.
func IsKnownQuarantineReason(reason QuarantineReason) bool {
	return reason == QuarantineReasonMalware
}

// QuarantineEntry keeps a quarantined attachment traceable without keeping its content.
//
// The digest identifies the original, the metadata says what it was, and the reason says why it is
// not packaged. The bytes themselves stay in the attachment store owned by #47; this record is what
// an operator reads and what an audit trail points at.
type QuarantineEntry struct {
	AttachmentID  string
	RunID         string
	Path          string
	Reason        QuarantineReason
	Detection     string
	ContentDigest string
	SizeBytes     int64
	DetectedType  string
	QuarantinedAt Timestamp
	ExpiresAt     Timestamp
	// OriginalSignatureVersion is the signature database that produced the detection. A release
	// must rescan with a different (updated) one, so "rescan with the same stale database" cannot
	// clear a false positive.
	OriginalSignatureVersion string
}

// QuarantineRetention is how long a quarantined attachment is kept by default.
const QuarantineRetention = 7 * 24 * 60 * 60 * 1e9

// Validate checks one quarantine record is explainable.
func (q QuarantineEntry) Validate() error {
	if strings.TrimSpace(q.AttachmentID) == "" {
		return errors.New("a quarantine entry requires an attachment id")
	}
	if strings.TrimSpace(q.RunID) == "" {
		return errors.New("a quarantine entry requires a redaction run id")
	}
	if err := ValidateAttachmentPath(q.Path); err != nil {
		return err
	}
	if !IsKnownQuarantineReason(q.Reason) {
		return fmt.Errorf("undeclared quarantine reason %q", q.Reason)
	}
	if strings.TrimSpace(q.Detection) == "" {
		return errors.New("a quarantine entry requires the detection name")
	}
	if !isHexDigest(q.ContentDigest) {
		return errors.New("quarantine content digest must be a lowercase hex SHA-256")
	}
	if q.SizeBytes < 0 {
		return errors.New("quarantine size must not be negative")
	}
	if strings.TrimSpace(q.DetectedType) == "" {
		return errors.New("a quarantine entry requires the detected type")
	}
	if q.QuarantinedAt.IsZero() || q.ExpiresAt.IsZero() {
		return errors.New("a quarantine entry requires both instants")
	}
	if !q.ExpiresAt.After(q.QuarantinedAt) {
		return errors.New("a quarantine entry must expire after it was quarantined")
	}
	if strings.TrimSpace(q.OriginalSignatureVersion) == "" {
		return errors.New("a quarantine entry requires the signature version that produced the detection")
	}
	return nil
}

// QuarantineRelease is the record of a false positive being cleared.
//
// It is append-only: the original detection stays, and the release says who cleared it, why, with
// which signature database and with what rescan result.
type QuarantineRelease struct {
	ID                     string
	RunID                  string
	AttachmentID           string
	ReleasedAt             Timestamp
	ReleasedBy             Principal
	Reason                 string
	MFAVerified            bool
	RescanStatus           ScanStatus
	RescanSignatureVersion string
	RescanAt               Timestamp
}

// MaxQuarantineReleaseReason bounds the operator's reason.
const MaxQuarantineReleaseReason = 1024

// Validate checks a release carries every condition the baseline requires.
func (r QuarantineRelease) Validate() error {
	if strings.TrimSpace(r.ID) == "" {
		return errors.New("a quarantine release requires an id")
	}
	if strings.TrimSpace(r.RunID) == "" {
		return errors.New("a quarantine release requires a redaction run id")
	}
	if strings.TrimSpace(r.AttachmentID) == "" {
		return errors.New("a quarantine release requires an attachment id")
	}
	if r.ReleasedAt.IsZero() {
		return errors.New("a quarantine release requires an instant")
	}
	if !isKnownPrincipalKind(r.ReleasedBy.Kind) || strings.TrimSpace(r.ReleasedBy.ID) == "" {
		return errors.New("a quarantine release requires the releasing principal")
	}
	reason := strings.TrimSpace(r.Reason)
	if reason == "" {
		return fmt.Errorf("%w: a quarantine release requires a reason", ErrQuarantineInvalid)
	}
	if len(reason) > MaxQuarantineReleaseReason {
		return fmt.Errorf("%w: the release reason exceeds %d characters",
			ErrQuarantineInvalid, MaxQuarantineReleaseReason)
	}
	if !r.MFAVerified {
		return fmt.Errorf("%w: a quarantine release requires fresh MFA", ErrQuarantineInvalid)
	}
	if r.RescanStatus != ScanStatusClean {
		return fmt.Errorf("%w: a quarantine release requires a clean rescan, got %q",
			ErrQuarantineInvalid, r.RescanStatus)
	}
	if strings.TrimSpace(r.RescanSignatureVersion) == "" {
		return fmt.Errorf("%w: a quarantine release requires the rescan signature version",
			ErrQuarantineInvalid)
	}
	if r.RescanAt.IsZero() {
		return fmt.Errorf("%w: a quarantine release requires the rescan instant", ErrQuarantineInvalid)
	}
	return nil
}

// EvidenceRedactionRun is one complete export preparation.
//
// It is the artefact #46 packages from: the two-pass redaction record, every attachment decision
// and every quarantine entry, bound to the frozen snapshot and to the principal that asked.
type EvidenceRedactionRun struct {
	ID         string
	SnapshotID EvidenceSnapshotID
	TaskID     TaskID
	Format     ExportFormat
	// AllowUnscanned records the explicit confirmation that lets a passphrase-protected archive
	// into the strict ZIP unchanged as Unscanned (Q294), or an unscanned file into the AES-256 ZIP.
	// It never admits a quarantined attachment or an ordinary unscanned binary into the strict ZIP.
	AllowUnscanned   bool
	Redaction        EvidenceRedaction
	Documents        []RedactedDocumentRecord
	Attachments      []AttachmentScan
	Quarantine       []QuarantineEntry
	CreatedAt        Timestamp
	CreatedBy        Principal
	CreatedByAgentID *AgentIdentityID
	// ContentDigest covers the whole run record, so a tampered decision is detectable.
	ContentDigest string
}

// EvidenceRedactionRunRequest is the input NewEvidenceRedactionRun validates and freezes.
type EvidenceRedactionRunRequest struct {
	ID               string
	SnapshotID       EvidenceSnapshotID
	TaskID           TaskID
	Format           ExportFormat
	AllowUnscanned   bool
	Redaction        EvidenceRedaction
	Documents        []RedactedDocumentRecord
	Attachments      []AttachmentScan
	Quarantine       []QuarantineEntry
	CreatedBy        Principal
	CreatedByAgentID *AgentIdentityID
}

// NewEvidenceRedactionRun validates a run and freezes its digest.
//
// Every attachment decision is re-derived here rather than trusted from the request, so a caller
// cannot describe an infected or unscanned attachment as included.
func NewEvidenceRedactionRun(request EvidenceRedactionRunRequest, now Timestamp) (*EvidenceRedactionRun, error) {
	if strings.TrimSpace(request.ID) == "" {
		return nil, errors.New("a redaction run requires an id")
	}
	if strings.TrimSpace(request.SnapshotID) == "" {
		return nil, errors.New("a redaction run requires a snapshot id")
	}
	if strings.TrimSpace(request.TaskID) == "" {
		return nil, errors.New("a redaction run requires a task id")
	}
	if now.IsZero() {
		return nil, errZeroTimestamp
	}
	if !isKnownExportFormat(request.Format) {
		return nil, fmt.Errorf("undeclared export format %q", request.Format)
	}
	if !isKnownPrincipalKind(request.CreatedBy.Kind) || request.CreatedBy.ID == "" {
		return nil, errors.New("a redaction run requires a valid creator principal")
	}
	if err := request.Redaction.Validate(); err != nil {
		return nil, err
	}

	run := &EvidenceRedactionRun{
		ID:               request.ID,
		SnapshotID:       request.SnapshotID,
		TaskID:           request.TaskID,
		Format:           request.Format,
		AllowUnscanned:   request.AllowUnscanned,
		Redaction:        request.Redaction,
		CreatedAt:        now.UTC(),
		CreatedBy:        request.CreatedBy,
		CreatedByAgentID: request.CreatedByAgentID,
	}
	run.Documents = append([]RedactedDocumentRecord(nil), request.Documents...)
	sort.Slice(run.Documents, func(i, j int) bool { return run.Documents[i].Name < run.Documents[j].Name })
	documentFields := 0
	seenNames := make(map[string]struct{}, len(run.Documents))
	for _, document := range run.Documents {
		if err := document.Validate(); err != nil {
			return nil, err
		}
		if _, duplicate := seenNames[document.Name]; duplicate {
			return nil, fmt.Errorf("redacted document %q is recorded twice", document.Name)
		}
		seenNames[document.Name] = struct{}{}
		documentFields += document.FieldCount
	}
	// The per-document counts are the same work the passes report. A disagreement means one of the
	// two records is describing a different redaction, and neither can be trusted over the other.
	if documentFields != request.Redaction.TotalFieldCount() {
		return nil, fmt.Errorf("%w: documents report %d redacted fields but the passes report %d",
			ErrRedactionInvalid, documentFields, request.Redaction.TotalFieldCount())
	}

	run.Attachments = append([]AttachmentScan(nil), request.Attachments...)
	sort.Slice(run.Attachments, func(i, j int) bool { return run.Attachments[i].Path < run.Attachments[j].Path })
	seenPaths := make(map[string]struct{}, len(run.Attachments))
	seenIDs := make(map[string]struct{}, len(run.Attachments))
	for index, attachment := range run.Attachments {
		if err := attachment.Validate(); err != nil {
			return nil, err
		}
		decision, err := attachment.Decision(request.Format, request.AllowUnscanned)
		if err != nil {
			return nil, err
		}
		if decision != attachment.Status {
			return nil, fmt.Errorf("%w: attachment %q is recorded as %q but its scan requires %q",
				ErrRedactionInvalid, attachment.Path, attachment.Status, decision)
		}
		if _, duplicate := seenPaths[attachment.Path]; duplicate {
			return nil, fmt.Errorf("attachment path %q is recorded twice", attachment.Path)
		}
		if _, duplicate := seenIDs[attachment.ID]; duplicate {
			return nil, fmt.Errorf("attachment id %q is recorded twice", attachment.ID)
		}
		seenPaths[attachment.Path] = struct{}{}
		seenIDs[attachment.ID] = struct{}{}
		run.Attachments[index] = attachment
	}

	run.Quarantine = append([]QuarantineEntry(nil), request.Quarantine...)
	sort.Slice(run.Quarantine, func(i, j int) bool {
		return run.Quarantine[i].AttachmentID < run.Quarantine[j].AttachmentID
	})
	quarantined := make(map[string]AttachmentScan, len(run.Attachments))
	for _, attachment := range run.Attachments {
		if attachment.Status == contract.ManifestEntryStatusQuarantined {
			quarantined[attachment.ID] = attachment
		}
	}
	seenQuarantine := make(map[string]struct{}, len(run.Quarantine))
	for _, entry := range run.Quarantine {
		if err := entry.Validate(); err != nil {
			return nil, err
		}
		if entry.RunID != run.ID {
			return nil, fmt.Errorf("%w: quarantine entry %q belongs to run %q",
				ErrRedactionInvalid, entry.AttachmentID, entry.RunID)
		}
		if _, duplicate := seenQuarantine[entry.AttachmentID]; duplicate {
			return nil, fmt.Errorf("attachment %q is quarantined twice", entry.AttachmentID)
		}
		seenQuarantine[entry.AttachmentID] = struct{}{}
		attachment, found := quarantined[entry.AttachmentID]
		if !found {
			return nil, fmt.Errorf("%w: quarantine entry %q has no quarantined attachment",
				ErrRedactionInvalid, entry.AttachmentID)
		}
		if attachment.ContentDigest != entry.ContentDigest || attachment.SizeBytes != entry.SizeBytes {
			return nil, fmt.Errorf("%w: quarantine entry %q disagrees with the attachment it names",
				ErrRedactionInvalid, entry.AttachmentID)
		}
	}
	for id := range quarantined {
		if _, recorded := seenQuarantine[id]; !recorded {
			return nil, fmt.Errorf("%w: quarantined attachment %q has no quarantine entry",
				ErrRedactionInvalid, id)
		}
	}
	run.ContentDigest = EvidenceRedactionRunDigest(*run)
	if err := run.Verify(); err != nil {
		return nil, err
	}
	return run, nil
}

// Verify recomputes the run digest and compares it with the frozen value.
func (r EvidenceRedactionRun) Verify() error {
	if r.ContentDigest == "" {
		return fmt.Errorf("%w: redaction run has no content digest", ErrRedactionInvalid)
	}
	expected := EvidenceRedactionRunDigest(r)
	if expected != r.ContentDigest {
		return fmt.Errorf("%w: redaction run digest %s does not match its content %s",
			ErrRedactionIntegrity, r.ContentDigest, expected)
	}
	return nil
}

// QuarantinedCount reports how many attachments are quarantined.
func (r EvidenceRedactionRun) QuarantinedCount() int { return len(r.Quarantine) }

// ExcludedCount reports how many attachments are excluded from the package.
func (r EvidenceRedactionRun) ExcludedCount() int {
	excluded := 0
	for _, attachment := range r.Attachments {
		if attachment.Status == contract.ManifestEntryStatusExcluded {
			excluded++
		}
	}
	return excluded
}

// RedactionPreview is the metadata-only summary a Web export preview shows.
//
// It carries counts, categories, scan states and file statuses — and no content, no removed value
// and no pre-redaction bytes. That property is structural rather than a rule the renderer has to
// remember: the run it is derived from never held the content in the first place.
type RedactionPreview struct {
	Profile             RedactionProfile
	RuleSetVersion      string
	SecondPassCompleted bool
	RedactedFieldCount  int
	// CategoryCounts is the union of both passes' per-category counts.
	CategoryCounts map[RedactionCategory]int
	// ScanFailures counts attachments whose scan failed, timed out, was unavailable or was disabled.
	ScanFailures int
	// Unscanned counts attachments that entered the AES ZIP with an explicit confirmation.
	Unscanned int
	// Excluded counts attachments left out of the package.
	Excluded int
	// Quarantined counts attachments withheld as malware.
	Quarantined int
	Files       []AttachmentPreview
}

// AttachmentPreview is one file's status in a preview.
type AttachmentPreview struct {
	Path         string
	Status       AttachmentStatus
	ScanStatus   ScanStatus
	DetectedType string
	SizeBytes    int64
}

// Preview derives the metadata-only export preview.
func (r EvidenceRedactionRun) Preview() RedactionPreview {
	preview := RedactionPreview{
		Profile:             r.Redaction.Profile,
		RuleSetVersion:      r.Redaction.RuleSetVersion,
		SecondPassCompleted: len(r.Redaction.Passes) == len(RedactionStageOrder),
		RedactedFieldCount:  r.Redaction.TotalFieldCount(),
		CategoryCounts:      make(map[RedactionCategory]int),
		Files:               make([]AttachmentPreview, 0, len(r.Attachments)),
	}
	for _, pass := range r.Redaction.Passes {
		for category, count := range pass.CategoryCounts {
			preview.CategoryCounts[category] += count
		}
	}
	for _, attachment := range r.Attachments {
		switch attachment.Scan.Status {
		case ScanStatusFailed, ScanStatusTimeout, ScanStatusUnavailable, ScanStatusDisabled:
			preview.ScanFailures++
		case ScanStatusClean, ScanStatusInfected, ScanStatusUnscanned:
			// A completed scan or a deliberate non-scan is reported by the file's own status.
		}
		switch attachment.Status {
		case contract.ManifestEntryStatusUnscanned:
			preview.Unscanned++
		case contract.ManifestEntryStatusExcluded:
			preview.Excluded++
		case contract.ManifestEntryStatusQuarantined:
			preview.Quarantined++
		case contract.ManifestEntryStatusIncluded, contract.ManifestEntryStatusRedacted:
			// Included files are counted by their presence in Files; nothing to add here.
		}
		preview.Files = append(preview.Files, AttachmentPreview{
			Path:         attachment.Path,
			Status:       attachment.Status,
			ScanStatus:   attachment.Scan.Status,
			DetectedType: attachment.DetectedType,
			SizeBytes:    attachment.SizeBytes,
		})
	}
	return preview
}

// EvidenceRedactionRunDigest is the canonical digest of one run.
//
// It covers the two-pass record, every document digest, every attachment decision and every
// quarantine entry, and it sorts each collection, so the digest depends on content and not on the
// order a caller supplied it in.
func EvidenceRedactionRunDigest(run EvidenceRedactionRun) string {
	var builder strings.Builder
	builder.WriteString(`{"schema":"evidence-redaction-run-v1","id":`)
	writeJSONString(&builder, run.ID)
	builder.WriteString(`,"snapshot_id":`)
	writeJSONString(&builder, run.SnapshotID)
	builder.WriteString(`,"task_id":`)
	writeJSONString(&builder, run.TaskID)
	builder.WriteString(`,"format":`)
	writeJSONString(&builder, string(run.Format))
	builder.WriteString(`,"allow_unscanned":`)
	writeJSONBool(&builder, run.AllowUnscanned)
	builder.WriteString(`,"created_by":{"kind":`)
	writeJSONString(&builder, string(run.CreatedBy.Kind))
	builder.WriteString(`,"id":`)
	writeJSONString(&builder, run.CreatedBy.ID)
	builder.WriteString(`},"created_by_agent_id":`)
	writeOptionalString(&builder, run.CreatedByAgentID)
	builder.WriteString(`,"redaction":{"rule_set_version":`)
	writeJSONString(&builder, run.Redaction.RuleSetVersion)
	builder.WriteString(`,"profile":`)
	writeJSONString(&builder, string(run.Redaction.Profile))
	builder.WriteString(`,"passes":[`)
	for index, pass := range run.Redaction.Passes {
		if index > 0 {
			builder.WriteString(",")
		}
		builder.WriteString(`{"stage":`)
		writeJSONString(&builder, string(pass.Stage))
		builder.WriteString(`,"rule_set_version":`)
		writeJSONString(&builder, pass.RuleSetVersion)
		builder.WriteString(`,"profile":`)
		writeJSONString(&builder, string(pass.Profile))
		builder.WriteString(`,"rules":[`)
		rules := append([]RedactionRule(nil), pass.Rules...)
		sort.Slice(rules, func(i, j int) bool { return rules[i] < rules[j] })
		for ruleIndex, rule := range rules {
			if ruleIndex > 0 {
				builder.WriteString(",")
			}
			writeJSONString(&builder, string(rule))
		}
		builder.WriteString(`],"categories":[`)
		for categoryIndex, category := range sortedCategoryKeys(pass.CategoryCounts) {
			if categoryIndex > 0 {
				builder.WriteString(",")
			}
			builder.WriteString(`{"category":`)
			writeJSONString(&builder, string(category))
			builder.WriteString(`,"count":`)
			builder.WriteString(strconv.Itoa(pass.CategoryCounts[category]))
			builder.WriteString("}")
		}
		builder.WriteString(`],"redacted_field_count":`)
		builder.WriteString(strconv.Itoa(pass.RedactedFieldCount))
		builder.WriteString(`,"changed":`)
		writeJSONBool(&builder, pass.Changed)
		builder.WriteString(`,"at":`)
		writeJSONString(&builder, formatCanonicalInstant(pass.At))
		builder.WriteString("}")
	}
	builder.WriteString(`]},"documents":[`)
	for index, document := range run.Documents {
		if index > 0 {
			builder.WriteString(",")
		}
		builder.WriteString(`{"name":`)
		writeJSONString(&builder, document.Name)
		builder.WriteString(`,"input_digest":`)
		writeJSONString(&builder, document.InputDigest)
		builder.WriteString(`,"output_digest":`)
		writeJSONString(&builder, document.OutputDigest)
		builder.WriteString(`,"field_count":`)
		builder.WriteString(strconv.Itoa(document.FieldCount))
		builder.WriteString(`,"changed":`)
		writeJSONBool(&builder, document.Changed)
		builder.WriteString("}")
	}
	builder.WriteString(`],"attachments":[`)
	for index, attachment := range run.Attachments {
		if index > 0 {
			builder.WriteString(",")
		}
		writeAttachmentScan(&builder, attachment)
	}
	builder.WriteString(`],"quarantine":[`)
	for index, entry := range run.Quarantine {
		if index > 0 {
			builder.WriteString(",")
		}
		builder.WriteString(`{"attachment_id":`)
		writeJSONString(&builder, entry.AttachmentID)
		builder.WriteString(`,"path":`)
		writeJSONString(&builder, entry.Path)
		builder.WriteString(`,"reason":`)
		writeJSONString(&builder, string(entry.Reason))
		builder.WriteString(`,"detection":`)
		writeJSONString(&builder, entry.Detection)
		builder.WriteString(`,"content_digest":`)
		writeJSONString(&builder, entry.ContentDigest)
		builder.WriteString(`,"size_bytes":`)
		builder.WriteString(strconv.FormatInt(entry.SizeBytes, 10))
		builder.WriteString(`,"detected_type":`)
		writeJSONString(&builder, entry.DetectedType)
		builder.WriteString(`,"quarantined_at":`)
		writeJSONString(&builder, formatCanonicalInstant(entry.QuarantinedAt))
		builder.WriteString(`,"expires_at":`)
		writeJSONString(&builder, formatCanonicalInstant(entry.ExpiresAt))
		builder.WriteString(`,"original_signature_version":`)
		writeJSONString(&builder, entry.OriginalSignatureVersion)
		builder.WriteString("}")
	}
	builder.WriteString("]}")
	return hexDigest([]byte(builder.String()))
}

// writeAttachmentScan writes one attachment decision's canonical form.
func writeAttachmentScan(builder *strings.Builder, attachment AttachmentScan) {
	builder.WriteString(`{"id":`)
	writeJSONString(builder, attachment.ID)
	builder.WriteString(`,"path":`)
	writeJSONString(builder, attachment.Path)
	builder.WriteString(`,"declared_type":`)
	writeJSONString(builder, attachment.DeclaredType)
	builder.WriteString(`,"detected_type":`)
	writeJSONString(builder, attachment.DetectedType)
	builder.WriteString(`,"size_bytes":`)
	builder.WriteString(strconv.FormatInt(attachment.SizeBytes, 10))
	builder.WriteString(`,"content_digest":`)
	writeJSONString(builder, attachment.ContentDigest)
	builder.WriteString(`,"status":`)
	writeJSONString(builder, string(attachment.Status))
	builder.WriteString(`,"scan":{"status":`)
	writeJSONString(builder, string(attachment.Scan.Status))
	builder.WriteString(`,"engine":`)
	writeJSONString(builder, attachment.Scan.Engine)
	builder.WriteString(`,"engine_version":`)
	writeJSONString(builder, attachment.Scan.EngineVersion)
	builder.WriteString(`,"signature_version":`)
	writeJSONString(builder, attachment.Scan.SignatureVersion)
	builder.WriteString(`,"signature_date":`)
	writeOptionalInstant(builder, attachment.Scan.SignatureDate)
	builder.WriteString(`,"signature_stale":`)
	writeJSONBool(builder, attachment.Scan.SignatureStale)
	builder.WriteString(`,"detection":`)
	writeJSONString(builder, attachment.Scan.Detection)
	builder.WriteString(`,"detail":`)
	writeJSONString(builder, attachment.Scan.Detail)
	builder.WriteString(`,"archive":`)
	if attachment.Scan.Archive == nil {
		builder.WriteString("null")
	} else {
		builder.WriteString(`{"depth":`)
		builder.WriteString(strconv.Itoa(attachment.Scan.Archive.Depth))
		builder.WriteString(`,"expanded_bytes":`)
		builder.WriteString(strconv.FormatInt(attachment.Scan.Archive.ExpandedBytes, 10))
		builder.WriteString(`,"files":`)
		builder.WriteString(strconv.Itoa(attachment.Scan.Archive.Files))
		builder.WriteString(`,"elapsed":`)
		builder.WriteString(strconv.FormatInt(attachment.Scan.Archive.Elapsed, 10))
		builder.WriteString(`,"encrypted":`)
		writeJSONBool(builder, attachment.Scan.Archive.Encrypted)
		builder.WriteString(`,"limit_hit":`)
		writeJSONString(builder, attachment.Scan.Archive.LimitHit)
		builder.WriteString("}")
	}
	builder.WriteString(`,"scanned_at":`)
	writeJSONString(builder, formatCanonicalInstant(attachment.Scan.ScannedAt))
	builder.WriteString("}}")
}

// sortedCategoryKeys returns the category keys of a count map in a stable order.
func sortedCategoryKeys(counts map[RedactionCategory]int) []RedactionCategory {
	keys := make([]RedactionCategory, 0, len(counts))
	for category := range counts {
		keys = append(keys, category)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}

// Redaction and scan errors. Adapters map them onto stable API codes without reading a message.
var (
	// ErrRedactionInvalid reports a redaction record or run the model refused.
	ErrRedactionInvalid = errors.New("redaction request is invalid")
	// ErrRedactionRuleSetMismatch reports a record produced by a different rule set.
	ErrRedactionRuleSetMismatch = errors.New("redaction rule set does not match")
	// ErrRedactionIntegrity reports a run whose content no longer matches its digest.
	ErrRedactionIntegrity = errors.New("redaction integrity check failed")
	// ErrScanUnavailable reports a scanner that could not be reached. It blocks export.
	ErrScanUnavailable = errors.New("scan engine is unavailable")
	// ErrQuarantineInvalid reports a quarantine release that does not meet its conditions.
	ErrQuarantineInvalid = errors.New("quarantine release is invalid")
)

// Redaction audit actions. Dotted lowercase identifiers like every other action.
const (
	// AuditActionEvidenceRedactionCompleted records that both passes ran for one run.
	AuditActionEvidenceRedactionCompleted = "evidence.redaction_completed"
	// AuditActionEvidenceRedactionRefused records a refused redaction or export preparation.
	AuditActionEvidenceRedactionRefused = "evidence.redaction_refused"
	// AuditActionEvidenceAttachmentQuarantined records a quarantined attachment.
	AuditActionEvidenceAttachmentQuarantined = "evidence.attachment_quarantined"
	// AuditActionEvidenceAttachmentExcluded records an attachment excluded as unscanned.
	AuditActionEvidenceAttachmentExcluded = "evidence.attachment_excluded"
	// AuditActionEvidenceQuarantineRead records an authorized read of a quarantine report.
	AuditActionEvidenceQuarantineRead = "evidence.quarantine_read"
	// AuditActionEvidenceQuarantineReleased records a false positive cleared after a clean rescan.
	AuditActionEvidenceQuarantineReleased = "evidence.quarantine_released"
)
