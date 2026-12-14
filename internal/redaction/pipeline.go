package redaction

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/redactlog"
)

// The two mandatory redaction passes.
//
// Stage one runs while evidence is collected (the Agent side); stage two runs immediately before
// packaging (the Control Plane side). Both always run, with the same rule set version, and neither
// pass treats the other's success as a reason to skip work: a value can enter the window after the
// collection pass, and a document can be assembled from several sources, so "already redacted" is
// never a sufficient claim.
//
// The output of stage one is a derived copy. The original stays with its owner and is never
// modified here, which is what makes the original sealed evidence and the copy a redacted view of
// it.

// DocumentResult is one document after one pass.
type DocumentResult struct {
	// Name is the document's path inside the package.
	Name string
	// Content is the derived copy. The original is never retained by this package.
	Content []byte
	// InputDigest is the digest of the text the pass received.
	InputDigest string
	// OutputDigest is the digest of the text the pass produced.
	OutputDigest string
	// FieldCount is how many fields this pass removed or rewrote in this document.
	FieldCount int
	// Changed reports whether the copy differs from the input.
	Changed bool
	// Metadata is the readable metadata that survives redaction unchanged.
	Metadata domain.AttachmentMetadata
}

// StageResult is the outcome of one pass over a document set.
type StageResult struct {
	Pass      domain.RedactionPass
	Documents []DocumentResult
}

// DerivedDocuments converts a pass result into the documents a packaging step consumes.
//
// This is the handoff the two-stage design exists for: the redacted bytes and the metadata that
// survives redaction travel to packaging, while the digests and counts stay on the run record. The
// returned slice is a copy of the headers; the content is the pass output, not the original.
func (r StageResult) DerivedDocuments() []domain.EvidenceDocument {
	out := make([]domain.EvidenceDocument, 0, len(r.Documents))
	for _, document := range r.Documents {
		out = append(out, domain.EvidenceDocument{
			Name:     document.Name,
			Content:  document.Content,
			Metadata: document.Metadata,
		})
	}
	return out
}

// Pipeline runs the two passes against one rule catalogue.
type Pipeline struct {
	version  string
	scrubber *redactlog.Scrubber
	clock    domain.Clock
}

// Config configures a Pipeline.
type Config struct {
	// RuleSetVersion defaults to domain.CurrentRedactionRuleSetVersion. A test may pin an older
	// value to prove a version change is detected.
	RuleSetVersion string
	// Clock supplies the pass instants. A nil clock uses UTC system time.
	Clock domain.Clock
	// Scrubber overrides the shared log scrubber. Tests rarely need this.
	Scrubber *redactlog.Scrubber
}

// New validates a pipeline configuration.
func New(config Config) (*Pipeline, error) {
	version := strings.TrimSpace(config.RuleSetVersion)
	if version == "" {
		version = domain.CurrentRedactionRuleSetVersion
	}
	if len(version) > 64 {
		return nil, errors.New("redaction rule set version exceeds 64 characters")
	}
	if config.Clock == nil {
		config.Clock = domain.SystemClock{}
	}
	if config.Scrubber == nil {
		config.Scrubber = defaultScrubber()
	}
	return &Pipeline{version: version, scrubber: config.Scrubber, clock: config.Clock}, nil
}

// RuleSetVersion reports the version both passes carry.
func (p *Pipeline) RuleSetVersion() string { return p.version }

// CollectionStage runs the collection pass over untrusted documents.
//
// It is called while evidence is collected, before anything is stored. The derived copies are what
// travel onward; the originals are the caller's to keep, sealed.
func (p *Pipeline) CollectionStage(profile domain.RedactionProfile,
	documents []domain.EvidenceDocument) (StageResult, error) {
	return p.run(domain.RedactionStageCollection, profile, documents, nil)
}

// ExportStage runs the export pass over the collection pass's derived copies.
//
// It requires the collection result: a request to export without one would skip a stage, and the
// record has to prove both ran. The pass runs on the copy even when the collection pass reported a
// match, because the second pass covers what the first could not see.
func (p *Pipeline) ExportStage(profile domain.RedactionProfile,
	collection StageResult) (StageResult, error) {
	if collection.Pass.Stage != domain.RedactionStageCollection {
		return StageResult{}, fmt.Errorf("%w: the export stage requires the collection stage result, got %q",
			domain.ErrRedactionInvalid, collection.Pass.Stage)
	}
	if collection.Pass.RuleSetVersion != p.version {
		return StageResult{}, fmt.Errorf("%w: the collection pass used %q but this build applies %q",
			domain.ErrRedactionRuleSetMismatch, collection.Pass.RuleSetVersion, p.version)
	}
	if collection.Pass.Profile != profile {
		// A profile change between stages would mean the export hides a different set of categories
		// than the collection pass did, and the manifest would describe one of them wrongly.
		return StageResult{}, fmt.Errorf("%w: the collection pass used profile %q but the export asked for %q",
			domain.ErrRedactionInvalid, collection.Pass.Profile, profile)
	}
	documents := make([]domain.EvidenceDocument, 0, len(collection.Documents))
	for _, document := range collection.Documents {
		documents = append(documents, domain.EvidenceDocument{
			Name:     document.Name,
			Content:  document.Content,
			Metadata: document.Metadata,
		})
	}
	result, err := p.run(domain.RedactionStageExport, profile, documents, nil)
	if err != nil {
		return StageResult{}, err
	}
	// The export pass receives whatever copy is presented for packaging, not necessarily the exact
	// bytes stage one produced: the Control Plane may have assembled the copy from several
	// collection outputs or re-read it after a restart. That is why stage two exists and why a
	// changed copy is not an error: the pass scrubs the copy it is given and reports what it did
	// on its own record. Comparing the digests merely confirms which document each result names.
	for index := range result.Documents {
		if index < len(collection.Documents) &&
			result.Documents[index].Name != collection.Documents[index].Name {
			return StageResult{}, fmt.Errorf("%w: export pass document %q does not match collection document %q",
				domain.ErrRedactionInvalid, result.Documents[index].Name, collection.Documents[index].Name)
		}
	}
	return result, nil
}

// run applies one pass to a document set.
func (p *Pipeline) run(stage domain.RedactionStage, profile domain.RedactionProfile,
	documents []domain.EvidenceDocument, extra func(string) (string, bool)) (StageResult, error) {
	if !domain.IsKnownRedactionStage(stage) {
		return StageResult{}, fmt.Errorf("undeclared redaction stage %q", stage)
	}
	if !domain.IsKnownRedactionProfile(profile) {
		return StageResult{}, fmt.Errorf("undeclared redaction profile %q", profile)
	}
	now := p.clock.Now().UTC()
	if now.IsZero() {
		return StageResult{}, errors.New("redaction pass instant is zero")
	}
	categories := make(map[domain.RedactionCategory]int)
	var (
		rules     []domain.RedactionRule
		total     int
		results   = make([]DocumentResult, 0, len(documents))
		seenNames = make(map[string]struct{}, len(documents))
	)
	sort.Slice(documents, func(i, j int) bool { return documents[i].Name < documents[j].Name })
	for _, document := range documents {
		if err := domain.ValidateAttachmentPath(document.Name); err != nil {
			return StageResult{}, fmt.Errorf("document %q: %w", document.Name, err)
		}
		if _, duplicate := seenNames[document.Name]; duplicate {
			return StageResult{}, fmt.Errorf("document %q appears twice in one pass", document.Name)
		}
		seenNames[document.Name] = struct{}{}
		if err := document.Metadata.Validate(); err != nil {
			return StageResult{}, fmt.Errorf("document %q: %w", document.Name, err)
		}
		input := string(document.Content)
		pass, output := RunPass(input, profile, stage, p.version, now,
			firstNonNil(extra, categoryScrubber(p.scrubber)))
		for category, count := range pass.CategoryCounts {
			categories[category] += count
		}
		rules = append(rules, pass.Rules...)
		total += pass.RedactedFieldCount
		results = append(results, DocumentResult{
			Name:         document.Name,
			Content:      []byte(output),
			InputDigest:  digestBytes(document.Content),
			OutputDigest: digestBytes([]byte(output)),
			FieldCount:   pass.RedactedFieldCount,
			Changed:      output != input,
			Metadata:     document.Metadata,
		})
	}
	pass := domain.RedactionPass{
		Stage:              stage,
		RuleSetVersion:     p.version,
		Profile:            profile,
		Rules:              uniqueRules(rules),
		CategoryCounts:     categories,
		RedactedFieldCount: total,
		Changed:            total > 0,
		At:                 now,
	}
	if err := pass.Validate(); err != nil {
		return StageResult{}, err
	}
	return StageResult{Pass: pass, Documents: results}, nil
}

// BuildRun assembles the frozen run record from both stage results.
//
// The worker receives the two derived copies; the record carries digests and counts only.
func (p *Pipeline) BuildRun(request domain.EvidenceRedactionRunRequest, profile domain.RedactionProfile,
	collection, export StageResult) (*domain.EvidenceRedactionRun, error) {
	if collection.Pass.Stage != domain.RedactionStageCollection || export.Pass.Stage != domain.RedactionStageExport {
		return nil, fmt.Errorf("%w: a redaction run needs a collection result and an export result",
			domain.ErrRedactionInvalid)
	}
	if len(collection.Documents) != len(export.Documents) {
		return nil, fmt.Errorf("%w: the two passes covered %d and %d documents",
			domain.ErrRedactionInvalid, len(collection.Documents), len(export.Documents))
	}
	documents := make([]domain.RedactedDocumentRecord, 0, len(collection.Documents))
	for index := range collection.Documents {
		collected := collection.Documents[index]
		exported := export.Documents[index]
		if collected.Name != exported.Name {
			return nil, fmt.Errorf("%w: the passes disagree on document %q and %q",
				domain.ErrRedactionInvalid, collected.Name, exported.Name)
		}
		documents = append(documents, domain.RedactedDocumentRecord{
			Name:         collected.Name,
			InputDigest:  collected.InputDigest,
			OutputDigest: exported.OutputDigest,
			FieldCount:   collected.FieldCount + exported.FieldCount,
			Changed:      collected.Changed || exported.Changed,
		})
	}
	// The caller supplies the attachment and quarantine lists; they are validated against the
	// format's rules inside the constructor, which re-derives every decision.
	request.Redaction = domain.EvidenceRedaction{
		RuleSetVersion: p.version,
		Profile:        profile,
		Passes:         []domain.RedactionPass{collection.Pass, export.Pass},
	}
	request.Documents = documents
	run, err := domain.NewEvidenceRedactionRun(request, p.clock.Now().UTC())
	if err != nil {
		return nil, err
	}
	if err := run.Redaction.Validate(); err != nil {
		return nil, err
	}
	return run, nil
}

// digestBytes renders the SHA-256 of a payload as lowercase hex.
func digestBytes(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// uniqueRules sorts and de-duplicates rule identifiers.
func uniqueRules(rules []domain.RedactionRule) []domain.RedactionRule {
	if len(rules) == 0 {
		return nil
	}
	seen := make(map[domain.RedactionRule]struct{}, len(rules))
	out := make([]domain.RedactionRule, 0, len(rules))
	for _, rule := range rules {
		if _, duplicate := seen[rule]; duplicate {
			continue
		}
		seen[rule] = struct{}{}
		out = append(out, rule)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// firstNonNil returns the first non-nil scrubber.
func firstNonNil(primary, secondary func(string) (string, bool)) func(string) (string, bool) {
	if primary != nil {
		return primary
	}
	return secondary
}
