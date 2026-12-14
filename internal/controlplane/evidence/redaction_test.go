package evidence_test

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/evidence"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	"github.com/sagehou/FleetOps/internal/redaction"
)

// Issue #45 two-stage redaction, attachment decisions and quarantine, against the real store and
// the real audit chain.

// scriptedScanner is a scanner double with a scripted outcome queue.
//
// Each call consumes one outcome and the last one repeats, so a test can scan infected during the
// preparation and clean with an updated signature database during the release rescan. The queue is
// guarded because the scanner is a shared service dependency.
type scriptedScanner struct {
	mu       sync.Mutex
	outcomes []domain.ScanOutcome
	err      error
	calls    int
	last     redaction.ScanRequest
}

func (s *scriptedScanner) Name() string { return "fake-clamav" }

func (s *scriptedScanner) Scan(_ context.Context, request redaction.ScanRequest) (domain.ScanOutcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.last = request
	if s.err != nil {
		return domain.ScanOutcome{}, s.err
	}
	if len(s.outcomes) == 0 {
		return domain.ScanOutcome{}, errors.New("the fake scanner has no outcome left")
	}
	outcome := s.outcomes[0]
	if len(s.outcomes) > 1 {
		s.outcomes = s.outcomes[1:]
	}
	return outcome, s.err
}

// script replaces the outcome queue; the last outcome repeats.
func (s *scriptedScanner) script(outcomes ...domain.ScanOutcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outcomes = outcomes
}

// callCount reports how many scans ran.
func (s *scriptedScanner) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// lastRequest returns what the last scan was asked to inspect.
func (s *scriptedScanner) lastRequest() redaction.ScanRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

// cleanWithVersion is a clean report from a named signature database.
func cleanWithVersion(signatureVersion string) domain.ScanOutcome {
	report := cleanReport()
	report.SignatureVersion = signatureVersion
	return report
}

// prepare runs PrepareRedaction and fails the test on error, returning the run and derived copy.
func prepare(t *testing.T, h *redactionHarness, actor app.Actor,
	request app.EvidenceRedactionRequest) (domain.EvidenceRedactionRun, app.EvidenceRedactionResult) {
	t.Helper()
	result, err := h.service.PrepareRedaction(h.ctx, actor, request)
	if err != nil {
		t.Fatalf("PrepareRedaction: %v", err)
	}
	return result.Run, result
}

// cleanReport is a clean scan report from the fake engine.
func cleanReport() domain.ScanOutcome {
	return domain.ScanOutcome{
		Status:           domain.ScanStatusClean,
		Engine:           "fake-clamav",
		EngineVersion:    "1.4.3",
		SignatureVersion: "27000",
		ScannedAt:        evidenceNow,
	}
}

// infectedReport is an infected scan report from the fake engine.
func infectedReport() domain.ScanOutcome {
	report := cleanReport()
	report.Status = domain.ScanStatusInfected
	report.Detection = "Eicar-Test-Signature"
	return report
}

// redactionHarness is the evidence harness plus a scanner-configured service.
type redactionHarness struct {
	*evidenceHarness
}

// newRedactionHarness builds the store, audit chain, scanner and service, then seeds the fixtures.
func newRedactionHarness(t *testing.T, scanner redaction.Scanner) *redactionHarness {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(dir, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	clock := &evidenceClock{now: evidenceNow}
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: clock})
	if err != nil {
		t.Fatalf("build audit: %v", err)
	}
	service, err := evidence.New(evidence.Config{
		Store: store, Audit: auditService, Clock: clock,
		Denials:   &evidenceDenials{store: store, clock: clock},
		Redaction: evidence.RedactionConfig{Scanner: scanner},
	})
	if err != nil {
		t.Fatalf("build evidence service: %v", err)
	}
	h := &evidenceHarness{store: store, service: service, audit: auditService, clock: clock, ctx: ctx}
	h.seed(t)
	return &redactionHarness{evidenceHarness: h}
}

// collectSnapshot freezes one snapshot for the seeded task.
func (h *redactionHarness) collectSnapshot(t *testing.T) domain.EvidenceSnapshot {
	t.Helper()
	snapshot, err := h.service.Collect(h.ctx, ownerActor(t), collectRequest(t))
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	return snapshot
}

// redactionDocuments is the evidence set every preparation in these tests redacts.
func redactionDocuments() []domain.EvidenceDocument {
	return []domain.EvidenceDocument{{
		Name:    "logs/node_33333333/app.log",
		Content: []byte("started\nAuthorization: Bearer fake-bearer-7f3a9c2e1b4d6088\n"),
		Metadata: domain.AttachmentMetadata{
			Name: "app.log", SizeBytes: 64, Encoding: "utf-8",
		},
	}}
}

// collectionPass runs the collection stage exactly as the Agent side does.
func collectionPass(t *testing.T, profile domain.RedactionProfile) domain.RedactionPass {
	t.Helper()
	pipeline, err := redaction.New(redaction.Config{Clock: &evidenceClock{now: evidenceNow}})
	if err != nil {
		t.Fatalf("new pipeline: %v", err)
	}
	result, err := pipeline.CollectionStage(profile, redactionDocuments())
	if err != nil {
		t.Fatalf("collection stage: %v", err)
	}
	return result.Pass
}

// prepareRequest builds one export-preparation request.
func prepareRequest(t *testing.T, snapshot domain.EvidenceSnapshot,
	attachments ...app.EvidenceAttachmentInput) app.EvidenceRedactionRequest {
	t.Helper()
	return app.EvidenceRedactionRequest{
		SnapshotID:     snapshot.ID,
		Format:         contract.ExportFormatStrictRedactedZip,
		Profile:        contract.RedactionProfileStandard,
		CollectionPass: collectionPass(t, contract.RedactionProfileStandard),
		Documents:      redactionDocuments(),
		Attachments:    attachments,
	}
}

// textAttachmentInput builds one small text attachment candidate.
func textAttachmentInput(id, path, content string) app.EvidenceAttachmentInput {
	return app.EvidenceAttachmentInput{
		ID: id, Path: path, DeclaredType: "text/plain",
		SizeBytes: int64(len(content)), Content: []byte(content),
	}
}

// ownerRoleActor is an instance-scoped Owner with the Owner preset role, which the quarantine
// report and release require.
func ownerRoleActor(t *testing.T) app.Actor {
	t.Helper()
	actor := ownerActor(t)
	actor.Role = domain.RoleOwner
	actor.Permissions = domain.PermissionsForRole(domain.RoleOwner)
	actor.Transport = domain.TransportWeb
	return actor
}

// TestEvidenceRedactionRunsBothStagesAndAudits proves both passes run, the run is stored with both
// records and the outcome is audited.
func TestEvidenceRedactionRunsBothStagesAndAudits(t *testing.T) {
	h := newRedactionHarness(t, nil)
	snapshot := h.collectSnapshot(t)
	before := h.countAuditEvents(t, domain.AuditActionEvidenceRedactionCompleted)

	run, _ := prepare(t, h, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/readme.txt", "ordinary text\n")))
	if len(run.Redaction.Passes) != 2 {
		t.Fatalf("run passes = %d, want 2", len(run.Redaction.Passes))
	}
	if run.Redaction.Passes[0].Stage != domain.RedactionStageCollection ||
		run.Redaction.Passes[1].Stage != domain.RedactionStageExport {
		t.Fatalf("pass order = %q then %q", run.Redaction.Passes[0].Stage, run.Redaction.Passes[1].Stage)
	}
	if run.Redaction.RuleSetVersion != domain.CurrentRedactionRuleSetVersion {
		t.Fatalf("rule set version = %q", run.Redaction.RuleSetVersion)
	}
	if run.SnapshotID != snapshot.ID || run.TaskID != evidenceTaskID {
		t.Fatalf("run identity = %+v", run)
	}
	if err := run.Verify(); err != nil {
		t.Fatalf("run digest: %v", err)
	}
	if after := h.countAuditEvents(t, domain.AuditActionEvidenceRedactionCompleted); after != before+1 {
		t.Fatalf("redaction audits = %d, want %d", after, before+1)
	}

	// The stored run round-trips with both passes and its attachment decision.
	stored, err := h.service.GetRedactionRun(h.ctx, ownerActor(t), run.ID)
	if err != nil {
		t.Fatalf("GetRedactionRun: %v", err)
	}
	if len(stored.Redaction.Passes) != 2 || len(stored.Attachments) != 1 {
		t.Fatalf("stored run = %+v", stored)
	}
	if stored.Attachments[0].Status != contract.ManifestEntryStatusExcluded {
		// No scanner is configured, so the attachment is explicitly unscanned and excluded from the
		// ordinary ZIP rather than silently included.
		t.Fatalf("attachment status = %q, want excluded", stored.Attachments[0].Status)
	}
	if stored.Attachments[0].Scan.Status != domain.ScanStatusDisabled {
		t.Fatalf("scan status = %q, want disabled", stored.Attachments[0].Scan.Status)
	}
}

// TestEvidenceRedactionPreviewShowsCountsNotPlaintext proves the preview is metadata only.
func TestEvidenceRedactionPreviewShowsCountsNotPlaintext(t *testing.T) {
	h := newRedactionHarness(t, &scriptedScanner{outcomes: []domain.ScanOutcome{infectedReport()}})
	snapshot := h.collectSnapshot(t)
	run, _ := prepare(t, h, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/eicar.txt", "malware fixture\n")))
	preview, err := h.service.PreviewRedaction(h.ctx, ownerActor(t), run.ID)
	if err != nil {
		t.Fatalf("PreviewRedaction: %v", err)
	}
	if !preview.SecondPassCompleted || preview.RuleSetVersion != domain.CurrentRedactionRuleSetVersion {
		t.Fatalf("preview = %+v", preview)
	}
	if preview.Quarantined != 1 || len(preview.Files) != 1 {
		t.Fatalf("preview counts = %+v", preview)
	}
	// The preview never contains an attachment byte: the structure has no content field, and the
	// values it does carry are metadata.
	for _, file := range preview.Files {
		if file.Path == "" || file.ScanStatus == "" || file.SizeBytes == 0 {
			t.Fatalf("preview file lost metadata: %+v", file)
		}
	}
}

// encryptedZip builds a single-entry ZIP whose entry declares the encryption flag.
func encryptedZip(t *testing.T) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	header := &zip.FileHeader{Name: "inside.txt", Method: zip.Store, Flags: 0x1}
	entry, err := writer.CreateHeader(header)
	if err != nil {
		t.Fatalf("create zip header: %v", err)
	}
	if _, err := entry.Write([]byte("opaque bytes")); err != nil {
		t.Fatalf("write zip entry: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buffer.Bytes()
}

// TestEvidenceRedactionConfirmsAnEncryptedArchiveWithoutAScanner proves the Q294 exception does not
// depend on a scanner being configured: with an explicit confirmation the archive travels as
// unscanned even when scanning is disabled.
func TestEvidenceRedactionConfirmsAnEncryptedArchiveWithoutAScanner(t *testing.T) {
	h := newRedactionHarness(t, nil)
	snapshot := h.collectSnapshot(t)
	archive := encryptedZip(t)
	input := app.EvidenceAttachmentInput{
		ID: "att-archive", Path: "archives/bundle.zip", DeclaredType: "application/zip",
		SizeBytes: int64(len(archive)), Content: archive,
	}
	request := prepareRequest(t, snapshot, input)
	request.AllowUnscanned = true
	run, _ := prepare(t, h, ownerActor(t), request)
	if run.Attachments[0].Scan.Status != domain.ScanStatusUnscanned {
		t.Fatalf("scan status = %q, want unscanned for a confirmed encrypted archive",
			run.Attachments[0].Scan.Status)
	}
	if run.Attachments[0].Status != contract.ManifestEntryStatusUnscanned {
		t.Fatalf("decision = %q, want unscanned in the ordinary ZIP with confirmation",
			run.Attachments[0].Status)
	}
}

// TestEvidenceRedactionMarksAnEncryptedArchiveUnscanned proves a passphrase-protected archive is
// never reported as clean and follows the format's unscanned policy.
func TestEvidenceRedactionMarksAnEncryptedArchiveUnscanned(t *testing.T) {
	h := newRedactionHarness(t, &scriptedScanner{outcomes: []domain.ScanOutcome{cleanReport()}})
	snapshot := h.collectSnapshot(t)
	archive := encryptedZip(t)
	input := app.EvidenceAttachmentInput{
		ID: "att-archive", Path: "archives/bundle.zip", DeclaredType: "application/zip",
		SizeBytes: int64(len(archive)), Content: archive,
	}

	// The ordinary ZIP excludes it without a confirmation, even though the scanner called the blob
	// clean.
	ordinary := prepareRequest(t, snapshot, input)
	ordinaryRun, _ := prepare(t, h, ownerActor(t), ordinary)
	if ordinaryRun.Attachments[0].Scan.Status != domain.ScanStatusUnscanned {
		t.Fatalf("scan status = %q, want unscanned for an encrypted archive",
			ordinaryRun.Attachments[0].Scan.Status)
	}
	if ordinaryRun.Attachments[0].Status != contract.ManifestEntryStatusExcluded {
		t.Fatalf("ordinary status = %q, want excluded", ordinaryRun.Attachments[0].Status)
	}

	// The Q294 exception: with an explicit confirmation the same archive may travel unchanged in the
	// ordinary ZIP and is still recorded as unscanned, never as clean.
	confirmed := prepareRequest(t, snapshot, input)
	confirmed.AllowUnscanned = true
	confirmedRun, _ := prepare(t, h, ownerActor(t), confirmed)
	if confirmedRun.Attachments[0].Status != contract.ManifestEntryStatusUnscanned {
		t.Fatalf("confirmed ordinary status = %q, want unscanned", confirmedRun.Attachments[0].Status)
	}

	// With the explicit confirmation the AES ZIP carries it unchanged and still calls it unscanned.
	aes := prepareRequest(t, snapshot, input)
	aes.Format = contract.ExportFormatAES256Zip
	aes.AllowUnscanned = true
	aesRun, _ := prepare(t, h, ownerActor(t), aes)
	if aesRun.Attachments[0].Status != contract.ManifestEntryStatusUnscanned {
		t.Fatalf("AES status = %q, want unscanned", aesRun.Attachments[0].Status)
	}
	if aesRun.Attachments[0].Scan.Archive == nil {
		t.Fatal("the archive walk report was not recorded")
	}
}

// TestEvidenceServiceRefusesOutOfRangeArchiveLimits proves an over-ceiling bound fails at startup
// rather than being silently clamped into service.
func TestEvidenceServiceRefusesOutOfRangeArchiveLimits(t *testing.T) {
	h := newRedactionHarness(t, nil)
	_, err := evidence.New(evidence.Config{
		Store: h.store, Audit: h.audit, Clock: h.clock,
		Denials: &evidenceDenials{store: h.store, clock: h.clock},
		Redaction: evidence.RedactionConfig{
			ArchiveLimits: redaction.ArchiveLimits{Depth: 100},
		},
	})
	if err == nil {
		t.Fatal("an over-ceiling archive depth was accepted")
	}
}

// TestEvidenceRedactionReturnsTheDerivedCopy proves the redacted copy is handed to packaging rather
// than dropped after the audit record is written.
func TestEvidenceRedactionReturnsTheDerivedCopy(t *testing.T) {
	h := newRedactionHarness(t, nil)
	snapshot := h.collectSnapshot(t)
	run, result := prepare(t, h, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/readme.txt", "ordinary text\n")))
	if len(result.DerivedDocuments) != len(run.Documents) {
		t.Fatalf("derived documents = %d, run documents = %d",
			len(result.DerivedDocuments), len(run.Documents))
	}
	// Each returned document is the redacted copy: no credential survives, the metadata is intact and
	// its digest is the one the run recorded.
	for index, document := range result.DerivedDocuments {
		if document.Name != run.Documents[index].Name {
			t.Fatalf("document %d = %q, run says %q",
				index, document.Name, run.Documents[index].Name)
		}
		if strings.Contains(string(document.Content), "fake-bearer") {
			t.Fatalf("the derived copy still carries a credential: %q", document.Content)
		}
		if document.Metadata.Name == "" || document.Metadata.SizeBytes == 0 {
			t.Fatalf("the derived copy lost its metadata: %+v", document.Metadata)
		}
		if got := redaction.DigestBytes(document.Content); got != run.Documents[index].OutputDigest {
			t.Fatalf("derived digest = %s, run records %s", got, run.Documents[index].OutputDigest)
		}
	}
}

// TestEvidenceRedactionRefusesAMisreportedAttachmentSize proves the budget uses the bytes, not the
// declaration: an adapter that under-reports its own payload cannot slip past the ceiling.
func TestEvidenceRedactionRefusesAMisreportedAttachmentSize(t *testing.T) {
	scanner := &scriptedScanner{outcomes: []domain.ScanOutcome{cleanReport()}}
	h := newRedactionHarness(t, scanner)
	snapshot := h.collectSnapshot(t)
	_, err := h.service.PrepareRedaction(h.ctx, ownerActor(t), prepareRequest(t, snapshot,
		app.EvidenceAttachmentInput{
			ID: "att-1", Path: "notes/readme.txt", DeclaredType: "text/plain",
			SizeBytes: 4, Content: []byte(strings.Repeat("a", 4096)),
		}))
	authErr, ok := app.AsAuthError(err)
	if !ok || authErr.Code != app.AuthCodeValidationFailed {
		t.Fatalf("error = %v, want validation_failed", err)
	}
	if got := scanner.callCount(); got != 0 {
		t.Fatalf("scanner calls = %d, want a refused attachment never to be scanned", got)
	}
}

// TestEvidenceRedactionTreatsATimeoutAsAnExcludedFile proves a slow scanner does not look like an
// outage: the run completes and the file is excluded instead of refusing the whole export.
func TestEvidenceRedactionTreatsATimeoutAsAnExcludedFile(t *testing.T) {
	timeout := cleanReport()
	timeout.Status = domain.ScanStatusTimeout
	timeout.SignatureVersion = ""
	timeout.Detail = "the scan exceeded its deadline"
	h := newRedactionHarness(t, &scriptedScanner{outcomes: []domain.ScanOutcome{timeout}})
	snapshot := h.collectSnapshot(t)
	run, _ := prepare(t, h, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/readme.txt", "text\n")))
	if run.Attachments[0].Scan.Status != domain.ScanStatusTimeout {
		t.Fatalf("scan status = %q, want timeout", run.Attachments[0].Scan.Status)
	}
	if run.Attachments[0].Status != contract.ManifestEntryStatusExcluded {
		t.Fatalf("decision = %q, want excluded", run.Attachments[0].Status)
	}
}

// TestEvidenceRedactionScannerUnavailableRefusesExport proves an outage blocks the whole run.
func TestEvidenceRedactionScannerUnavailableRefusesExport(t *testing.T) {
	scanner := &scriptedScanner{err: errors.New("clamd is unreachable")}
	h := newRedactionHarness(t, scanner)
	snapshot := h.collectSnapshot(t)
	before := h.countAuditEvents(t, domain.AuditActionEvidenceRedactionRefused)

	_, err := h.service.PrepareRedaction(h.ctx, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/readme.txt", "text\n")))
	if err == nil {
		t.Fatal("export was allowed with an unavailable scanner")
	}
	authErr, ok := app.AsAuthError(err)
	if !ok || authErr.Code != app.AuthCodeDependencyUnavailable {
		t.Fatalf("error = %v, want dependency_unavailable", err)
	}
	if scanner.calls != 1 {
		t.Fatalf("scanner calls = %d, want 1", scanner.calls)
	}
	if after := h.countAuditEvents(t, domain.AuditActionEvidenceRedactionRefused); after != before+1 {
		t.Fatalf("refusal audits = %d, want %d", after, before+1)
	}
	// Nothing was stored: a refused preparation must not leave a run that looks complete.
	if _, err := h.service.GetRedactionRun(h.ctx, ownerActor(t), "00000000-0000-4000-8000-000000000000"); err == nil {
		t.Fatal("a run was stored for a refused preparation")
	}
	var runs int
	if err := h.store.Database().Reader().QueryRowContext(h.ctx,
		"SELECT COUNT(*) FROM evidence_redaction_runs").Scan(&runs); err != nil {
		t.Fatalf("count runs: %v", err)
	}
	if runs != 0 {
		t.Fatalf("stored runs = %d, want 0", runs)
	}
}

// TestEvidenceRedactionQuarantinesAnInfectedAttachment proves the hit is withheld, recorded and
// never packaged, while the rest of the evidence still proceeds.
func TestEvidenceRedactionQuarantinesAnInfectedAttachment(t *testing.T) {
	h := newRedactionHarness(t, &scriptedScanner{outcomes: []domain.ScanOutcome{infectedReport()}})
	snapshot := h.collectSnapshot(t)
	beforeQuarantine := h.countAuditEvents(t, domain.AuditActionEvidenceAttachmentQuarantined)

	run, _ := prepare(t, h, ownerActor(t), prepareRequest(t, snapshot,
		textAttachmentInput("att-1", "notes/eicar.txt", "malware fixture\n"),
		textAttachmentInput("att-2", "notes/readme.txt", "ordinary\n")))
	if run.QuarantinedCount() != 2 {
		t.Fatalf("quarantined = %d, want both scanned attachments", run.QuarantinedCount())
	}
	for _, entry := range run.Quarantine {
		if entry.Reason != domain.QuarantineReasonMalware {
			t.Fatalf("quarantine reason = %q", entry.Reason)
		}
		if entry.ContentDigest == "" || entry.SizeBytes == 0 {
			t.Fatalf("quarantine entry lost its metadata: %+v", entry)
		}
		if !entry.ExpiresAt.After(entry.QuarantinedAt) {
			t.Fatalf("quarantine entry has no retention window: %+v", entry)
		}
	}
	if after := h.countAuditEvents(t, domain.AuditActionEvidenceAttachmentQuarantined); after != beforeQuarantine+2 {
		t.Fatalf("quarantine audits = %d, want %d", after, beforeQuarantine+2)
	}

	stored, err := h.service.GetRedactionRun(h.ctx, ownerActor(t), run.ID)
	if err != nil {
		t.Fatalf("GetRedactionRun: %v", err)
	}
	for _, attachment := range stored.Attachments {
		if attachment.Status != contract.ManifestEntryStatusQuarantined {
			t.Fatalf("attachment %q status = %q, want quarantined", attachment.Path, attachment.Status)
		}
	}
	if len(stored.Quarantine) != 2 {
		t.Fatalf("stored quarantine = %d, want 2", len(stored.Quarantine))
	}
}

// TestEvidenceRedactionExcludesUnscannedFromTheOrdinaryZip proves the default ZIP excludes and the
// AES ZIP admits only with explicit confirmation.
func TestEvidenceRedactionExcludesUnscannedFromTheOrdinaryZip(t *testing.T) {
	h := newRedactionHarness(t, nil)
	snapshot := h.collectSnapshot(t)

	ordinary, _ := prepare(t, h, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/readme.txt", "text\n")))
	if ordinary.Attachments[0].Status != contract.ManifestEntryStatusExcluded {
		t.Fatalf("ordinary attachment = %q, want excluded", ordinary.Attachments[0].Status)
	}

	aesRequest := prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/readme.txt", "text\n"))
	aesRequest.Format = contract.ExportFormatAES256Zip
	aesRequest.AllowUnscanned = true
	aesRun, _ := prepare(t, h, ownerActor(t), aesRequest)
	if aesRun.Attachments[0].Status != contract.ManifestEntryStatusUnscanned {
		t.Fatalf("AES attachment = %q, want unscanned", aesRun.Attachments[0].Status)
	}
	// The same snapshot has two runs with different decisions, which is why a run is not a column
	// on the frozen snapshot.
	runs, err := h.store.EvidenceRedaction().ListRuns(h.ctx, snapshot.ID)
	if err != nil {
		t.Fatalf("ListRuns: %v", err)
	}
	if len(runs) != 2 {
		t.Fatalf("runs for the snapshot = %d, want 2", len(runs))
	}
}

// TestEvidenceRedactionRefusesANonWhitelistedAttachment proves an undeclared type is refused and
// audited, and nothing is stored.
func TestEvidenceRedactionRefusesANonWhitelistedAttachment(t *testing.T) {
	h := newRedactionHarness(t, nil)
	snapshot := h.collectSnapshot(t)
	before := h.countAuditEvents(t, domain.AuditActionEvidenceRedactionRefused)

	request := prepareRequest(t, snapshot, app.EvidenceAttachmentInput{
		ID: "att-1", Path: "docs/run.exe", DeclaredType: "application/x-msdownload",
		Content: []byte("MZ\x90\x00"),
	})
	_, err := h.service.PrepareRedaction(h.ctx, ownerActor(t), request)
	if err == nil {
		t.Fatal("an undeclared attachment type was admitted")
	}
	authErr, ok := app.AsAuthError(err)
	if !ok || authErr.Code != app.AuthCodeValidationFailed {
		t.Fatalf("error = %v, want validation_failed", err)
	}
	if after := h.countAuditEvents(t, domain.AuditActionEvidenceRedactionRefused); after != before+1 {
		t.Fatalf("refusal audits = %d, want %d", after, before+1)
	}
}

// TestEvidenceRedactionRefusesASuppliedRuleSetMismatch proves a stale or foreign collection pass is
// refused instead of being relabelled as this build's.
func TestEvidenceRedactionRefusesASuppliedRuleSetMismatch(t *testing.T) {
	h := newRedactionHarness(t, nil)
	snapshot := h.collectSnapshot(t)
	request := prepareRequest(t, snapshot)
	request.CollectionPass.RuleSetVersion = "redaction-rules-v0"
	if _, err := h.service.PrepareRedaction(h.ctx, ownerActor(t), request); err == nil {
		t.Fatal("a mismatched rule set version was accepted")
	}

	// A different profile between the supplied pass and the request is equally refused.
	request = prepareRequest(t, snapshot)
	request.Profile = contract.RedactionProfileStrict
	if _, err := h.service.PrepareRedaction(h.ctx, ownerActor(t), request); err == nil {
		t.Fatal("a profile change was accepted")
	}
}

// TestEvidenceRedactionReadIsForbiddenAndAudited proves the out-of-scope read is a 403 with a
// durable authz.denied record.
func TestEvidenceRedactionReadIsForbiddenAndAudited(t *testing.T) {
	h := newRedactionHarness(t, nil)
	snapshot := h.collectSnapshot(t)
	run, _ := prepare(t, h, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/readme.txt", "text\n")))
	before := h.countAuditEvents(t, domain.AuditActionAuthorizationDenied)
	_, err := h.service.GetRedactionRun(h.ctx, viewerActor(t, evidenceOtherID), run.ID)
	assertForbidden(t, err)
	if after := h.countAuditEvents(t, domain.AuditActionAuthorizationDenied); after != before+1 {
		t.Fatalf("denial audits = %d, want %d", after, before+1)
	}
	// A node-scoped Viewer that covers the snapshot may read the run's metadata, which is a read and
	// not an export; what it may not do is prepare one.
	if _, err := h.service.GetRedactionRun(h.ctx, viewerActor(t, evidenceNodeID), run.ID); err != nil {
		t.Fatalf("in-scope Viewer read refused: %v", err)
	}
	scope, err := domain.NewResourceScope(contract.ScopeTypeNode, evidenceNodeID)
	if err != nil {
		t.Fatalf("build scope: %v", err)
	}
	viewerRequest := prepareRequest(t, snapshot)
	viewer := viewerActor(t, evidenceNodeID)
	assertForbidden(t, func() error {
		_, prepareErr := h.service.PrepareRedaction(h.ctx, viewer, viewerRequest)
		return prepareErr
	}())
	_ = scope
}

// TestEvidenceQuarantineReportIsOwnerOnlyAndScoped proves the report is metadata-only, Owner/Admin
// only, and scope-filtered.
func TestEvidenceQuarantineReportIsOwnerOnlyAndScoped(t *testing.T) {
	h := newRedactionHarness(t, &scriptedScanner{outcomes: []domain.ScanOutcome{infectedReport()}})
	snapshot := h.collectSnapshot(t)
	run, _ := prepare(t, h, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/eicar.txt", "malware fixture\n")))
	before := h.countAuditEvents(t, domain.AuditActionEvidenceQuarantineRead)
	result, err := h.service.ListQuarantine(h.ctx, ownerRoleActor(t), app.QuarantineFilter{}, app.PageRequest{})
	if err != nil {
		t.Fatalf("ListQuarantine: %v", err)
	}
	if len(result.Items) != 1 {
		t.Fatalf("quarantine items = %d, want 1", len(result.Items))
	}
	entry := result.Items[0]
	if entry.RunID != run.ID || entry.ContentDigest == "" || entry.Detection == "" {
		t.Fatalf("quarantine report = %+v", entry)
	}
	// The report names metadata only; no byte of the withheld content is reachable through it.
	for _, field := range []string{entry.Path, entry.Detection, entry.ContentDigest} {
		if strings.Contains(field, "malware fixture") {
			t.Fatalf("the report exposes content: %q", field)
		}
	}
	if after := h.countAuditEvents(t, domain.AuditActionEvidenceQuarantineRead); after != before+1 {
		t.Fatalf("quarantine read audits = %d, want %d", after, before+1)
	}

	// A read-only Viewer is refused.
	if _, err := h.service.ListQuarantine(h.ctx, viewerActor(t, evidenceNodeID),
		app.QuarantineFilter{}, app.PageRequest{}); err == nil {
		t.Fatal("a Viewer was allowed to read the quarantine report")
	}
	// An Owner scoped to another node sees nothing rather than everything. An empty page here is
	// correct and leaks nothing: the caller has no grant over the snapshot the entry belongs to, and
	// no partly-covered row was withheld.
	otherOwner := ownerRoleActor(t)
	otherOwner.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: evidenceOtherID}}
	otherResult, err := h.service.ListQuarantine(h.ctx, otherOwner, app.QuarantineFilter{}, app.PageRequest{})
	if err != nil {
		t.Fatalf("out-of-scope list returned an error: %v", err)
	}
	if len(otherResult.Items) != 0 {
		t.Fatalf("out-of-scope Owner saw %d quarantine entries, want 0", len(otherResult.Items))
	}
}

// TestEvidenceQuarantineReleaseRescansTheQuarantinedBytes proves the release is decided by a real
// scan of the quarantined bytes, not by a status the caller asserts.
func TestEvidenceQuarantineReleaseRescansTheQuarantinedBytes(t *testing.T) {
	quarantined := []byte("malware fixture\n")
	scanner := &scriptedScanner{outcomes: []domain.ScanOutcome{infectedReport()}}
	h := newRedactionHarness(t, scanner)
	snapshot := h.collectSnapshot(t)
	run, _ := prepare(t, h, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/eicar.txt", string(quarantined))))
	attachmentID := run.Attachments[0].ID
	if run.QuarantinedCount() != 1 {
		t.Fatalf("quarantined = %d, want 1", run.QuarantinedCount())
	}
	prepareCalls := scanner.callCount()

	freshOwner := ownerRoleActor(t)
	freshOwner.StepUpMethod = contract.StepUpMethodWebauthn
	freshOwner.StepUpAt = evidenceNow.Add(-time.Minute)
	request := app.QuarantineReleaseRequest{
		RunID: run.ID, AttachmentID: attachmentID,
		Reason:  "verified false positive against an updated signature database",
		Content: quarantined,
	}

	// Without fresh MFA the release is refused before anything is scanned.
	assertReleaseError(t, releaseErr(h.service.ReleaseQuarantine(h.ctx, ownerRoleActor(t), request)),
		app.AuthCodeStepUpRequired)
	if got := scanner.callCount(); got != prepareCalls {
		t.Fatalf("scanner calls = %d, want no rescan before authorization (%d)", got, prepareCalls)
	}

	// A substituted payload is refused on the stored digest, and is never handed to the scanner.
	substituted := request
	substituted.Content = []byte("benign substitute\n")
	assertReleaseError(t, releaseErr(h.service.ReleaseQuarantine(h.ctx, freshOwner, substituted)),
		app.AuthCodePreconditionFailed)
	if got := scanner.callCount(); got != prepareCalls {
		t.Fatalf("scanner calls = %d, want the substituted payload not to be scanned", got)
	}
	if _, err := h.store.EvidenceRedaction().ListQuarantineReleases(h.ctx, run.ID, attachmentID); err != nil {
		t.Fatalf("ListQuarantineReleases: %v", err)
	}

	// A clean rescan against the same signature database is not new evidence.
	scanner.script(cleanWithVersion(run.Quarantine[0].OriginalSignatureVersion))
	assertReleaseError(t, releaseErr(h.service.ReleaseQuarantine(h.ctx, freshOwner, request)),
		app.AuthCodePreconditionFailed)

	// A rescan that still detects malware is refused: the service reads the scanner's answer, not
	// the caller's claim.
	scanner.script(infectedReport())
	assertReleaseError(t, releaseErr(h.service.ReleaseQuarantine(h.ctx, freshOwner, request)),
		app.AuthCodePreconditionFailed)

	// A clean rescan against an updated database releases the attachment.
	scanner.script(cleanWithVersion("27001"))
	before := h.countAuditEvents(t, domain.AuditActionEvidenceQuarantineReleased)
	release, err := h.service.ReleaseQuarantine(h.ctx, freshOwner, request)
	if err != nil {
		t.Fatalf("ReleaseQuarantine: %v", err)
	}
	if release.ID == "" || !release.MFAVerified || release.RescanStatus != domain.ScanStatusClean {
		t.Fatalf("release = %+v", release)
	}
	if release.RescanSignatureVersion != "27001" {
		t.Fatalf("release signature version = %q, want the scanner's answer", release.RescanSignatureVersion)
	}
	if release.RescanAt.IsZero() {
		t.Fatal("the release has no rescan instant")
	}
	// The scanner was actually given the quarantined bytes for the release scan.
	if last := scanner.lastRequest(); !bytes.Equal(last.Content, quarantined) {
		t.Fatalf("the rescan saw %d bytes, want the %d quarantined bytes", len(last.Content), len(quarantined))
	}
	if after := h.countAuditEvents(t, domain.AuditActionEvidenceQuarantineReleased); after != before+1 {
		t.Fatalf("release audits = %d, want %d", after, before+1)
	}

	// The release is appended: the detection is still stored and the report can show both.
	releases, err := h.store.EvidenceRedaction().ListQuarantineReleases(h.ctx, run.ID, attachmentID)
	if err != nil {
		t.Fatalf("ListQuarantineReleases: %v", err)
	}
	if len(releases) != 1 || releases[0].ID != release.ID {
		t.Fatalf("stored releases = %+v", releases)
	}
	stored, err := h.service.GetRedactionRun(h.ctx, ownerActor(t), run.ID)
	if err != nil {
		t.Fatalf("GetRedactionRun: %v", err)
	}
	if len(stored.Quarantine) != 1 || stored.Quarantine[0].Detection == "" {
		t.Fatalf("the detection was lost by the release: %+v", stored.Quarantine)
	}
	// A released entry no longer appears in the active report unless it is asked for.
	active, err := h.service.ListQuarantine(h.ctx, ownerRoleActor(t), app.QuarantineFilter{}, app.PageRequest{})
	if err != nil {
		t.Fatalf("ListQuarantine: %v", err)
	}
	if len(active.Items) != 0 {
		t.Fatalf("active quarantine = %d, want 0 after release", len(active.Items))
	}
	released, err := h.service.ListQuarantine(h.ctx, ownerRoleActor(t),
		app.QuarantineFilter{IncludeReleased: true}, app.PageRequest{})
	if err != nil {
		t.Fatalf("ListQuarantine(released): %v", err)
	}
	if len(released.Items) != 1 {
		t.Fatalf("released quarantine = %d, want 1", len(released.Items))
	}
}

// TestEvidenceQuarantineReleaseRequiresAScanner proves a service without a configured scanner
// cannot release anything: without a scan there is no new evidence.
func TestEvidenceQuarantineReleaseRequiresAScanner(t *testing.T) {
	quarantined := []byte("malware fixture\n")
	h := newRedactionHarness(t, &scriptedScanner{outcomes: []domain.ScanOutcome{infectedReport()}})
	snapshot := h.collectSnapshot(t)
	run, _ := prepare(t, h, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/eicar.txt", string(quarantined))))

	// The same store, served by a build with no scanner configured.
	disabled, err := evidence.New(evidence.Config{
		Store: h.store, Audit: h.audit, Clock: h.clock,
		Denials:   &evidenceDenials{store: h.store, clock: h.clock},
		Redaction: evidence.RedactionConfig{},
	})
	if err != nil {
		t.Fatalf("build disabled service: %v", err)
	}
	freshOwner := ownerRoleActor(t)
	freshOwner.StepUpMethod = contract.StepUpMethodWebauthn
	freshOwner.StepUpAt = evidenceNow.Add(-time.Minute)
	assertReleaseError(t, releaseErr(disabled.ReleaseQuarantine(h.ctx, freshOwner, app.QuarantineReleaseRequest{
		RunID: run.ID, AttachmentID: run.Attachments[0].ID,
		Reason: "verified false positive", Content: quarantined,
	})), app.AuthCodeDependencyUnavailable)
	releases, err := h.store.EvidenceRedaction().ListQuarantineReleases(h.ctx, run.ID, run.Attachments[0].ID)
	if err != nil {
		t.Fatalf("ListQuarantineReleases: %v", err)
	}
	if len(releases) != 0 {
		t.Fatalf("a release was stored without a rescan: %+v", releases)
	}
}

// releaseErr drops the empty release value so a refusal can be asserted inline.
func releaseErr(_ domain.QuarantineRelease, err error) error { return err }

// assertReleaseError requires a release refusal with one stable code.
func assertReleaseError(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("the release was accepted, want %s", code)
	}
	authErr, ok := app.AsAuthError(err)
	if !ok || authErr.Code != code {
		t.Fatalf("release error = %v, want %s", err, code)
	}
}

// TestEvidenceRedactionRunIsWriteOnce proves the schema refuses a rewrite of a recorded decision.
func TestEvidenceRedactionRunIsWriteOnce(t *testing.T) {
	h := newRedactionHarness(t, &scriptedScanner{outcomes: []domain.ScanOutcome{infectedReport()}})
	snapshot := h.collectSnapshot(t)
	run, _ := prepare(t, h, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/eicar.txt", "malware fixture\n")))
	for _, statement := range []string{
		`UPDATE evidence_redaction_runs SET profile = 'strict' WHERE id = '` + run.ID + `'`,
		`UPDATE evidence_redaction_attachments SET status = 'included' WHERE run_id = '` + run.ID + `'`,
		`UPDATE evidence_quarantine SET detection = 'clean' WHERE run_id = '` + run.ID + `'`,
		`DELETE FROM evidence_quarantine WHERE run_id = '` + run.ID + `'`,
		`DELETE FROM evidence_redaction_runs WHERE id = '` + run.ID + `'`,
	} {
		if _, err := h.store.Database().Writer().ExecContext(h.ctx, statement); err == nil {
			t.Fatalf("statement was allowed: %s", statement)
		}
	}
}

// TestRedactionMigrationIsAdditiveAndContiguous covers the migration acceptance criterion.
func TestRedactionMigrationIsAdditiveAndContiguous(t *testing.T) {
	t.Parallel()
	set, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	migration, ok := set.Lookup(31)
	if !ok {
		t.Fatal("migration 0031 is missing")
	}
	if migration.Name != "evidence_redaction" {
		t.Fatalf("0031 name = %q, want evidence_redaction", migration.Name)
	}
	if !strings.Contains(migration.Source, "migrations/redaction/") {
		t.Fatalf("0031 source = %q, want the redaction directory", migration.Source)
	}
	for _, forbidden := range []string{"ALTER TABLE", "DROP TABLE", "DROP INDEX", "DROP TRIGGER"} {
		if strings.Contains(migration.Statements, forbidden) {
			t.Errorf("0031 contains %q; a feature migration is additive only", forbidden)
		}
	}
	for _, table := range []string{
		"CREATE TABLE evidence_redaction_runs", "CREATE TABLE evidence_redaction_documents",
		"CREATE TABLE evidence_redaction_attachments", "CREATE TABLE evidence_quarantine",
		"CREATE TABLE evidence_quarantine_releases",
	} {
		if !strings.Contains(migration.Statements, table) {
			t.Errorf("0031 does not create %q", table)
		}
	}
	for _, trigger := range []string{
		"evidence_redaction_runs_immutable", "evidence_redaction_attachments_immutable",
		"evidence_quarantine_immutable", "evidence_quarantine_releases_immutable",
	} {
		if !strings.Contains(migration.Statements, trigger) {
			t.Errorf("0031 does not create the %q trigger", trigger)
		}
	}
	if latest := set.Latest(); latest < 29 {
		t.Fatalf("latest migration = %d, want at least 29", latest)
	}
}

// TestRedactionStoreRejectsAnUnstorableRun proves the repository refuses a run the model would.
func TestRedactionStoreRejectsAnUnstorableRun(t *testing.T) {
	h := newRedactionHarness(t, nil)
	snapshot := h.collectSnapshot(t)
	run, _ := prepare(t, h, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/readme.txt", "text\n")))
	// A duplicate id is a conflict, not a second row.
	if err := h.store.EvidenceRedaction().CreateRun(h.ctx, run); !errors.Is(err, persistence.ErrConflict) {
		t.Fatalf("duplicate run error = %v, want ErrConflict", err)
	}
	if _, err := h.store.EvidenceRedaction().GetRun(h.ctx, "nope"); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("missing run error = %v, want ErrNotFound", err)
	}
}
