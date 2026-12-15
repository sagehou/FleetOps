package evidencepkg

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/redaction"
)

// Shared fixtures for the package tests.

var testNow = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

const (
	testNodeID     = "11111111-1111-4111-8111-111111111111"
	testResourceID = "33333333-3333-4333-8333-333333333333"
	testExportID   = "22222222-2222-4222-8222-222222222222"
	testRunID      = "44444444-4444-4444-8444-444444444444"
)

// timePointer returns a pointer to one instant.
func timePointer(value time.Time) *time.Time { return &value }

// testDocuments returns two derived copies in the standard layout.
func testDocuments() []domain.EvidenceDocument {
	node := testNodeID
	resource := domain.ResourceID(testResourceID)
	return []domain.EvidenceDocument{
		{
			Name:    "logs/" + testNodeID + "/app.log",
			Content: []byte("2026-12-14T12:00:00Z service started\n"),
			Metadata: domain.AttachmentMetadata{
				Name:       "app.log",
				SizeBytes:  37,
				ModifiedAt: timePointer(testNow.Add(-2 * time.Minute)),
				Encoding:   "utf-8",
				NodeID:     &node,
				ResourceID: &resource,
			},
		},
		{
			Name:    "metadata/task.json",
			Content: []byte("{\"task\":\"task-1\",\"state\":\"succeeded\"}"),
			Metadata: domain.AttachmentMetadata{
				Name:     "task.json",
				Encoding: "utf-8",
			},
		},
	}
}

// testAttachmentContent is the payload of the one clean attachment fixtures use.
var testAttachmentContent = []byte("disk health: ok\n")

// cleanAttachment builds an included, clean attachment decision.
func cleanAttachment() domain.AttachmentScan {
	return domain.AttachmentScan{
		ID:            "attachment-1",
		Path:          "resources/" + testNodeID + "/disk.txt",
		DeclaredType:  "text/plain",
		DetectedType:  "text/plain",
		SizeBytes:     int64(len(testAttachmentContent)),
		ContentDigest: redaction.DigestBytes(testAttachmentContent),
		Status:        contract.ManifestEntryStatusIncluded,
		Scan: domain.ScanOutcome{
			Status:           domain.ScanStatusClean,
			Engine:           "clamav",
			EngineVersion:    "1.4.3",
			SignatureVersion: "27500",
			ScannedAt:        testNow,
		},
	}
}

// unscannedAttachment builds an unscanned attachment with no archive report.
func unscannedAttachment() domain.AttachmentScan {
	return domain.AttachmentScan{
		ID:            "attachment-2",
		Path:          "resources/" + testNodeID + "/blob.txt",
		DeclaredType:  "text/plain",
		DetectedType:  "text/plain",
		SizeBytes:     int64(len(testAttachmentContent)),
		ContentDigest: redaction.DigestBytes(testAttachmentContent),
		Status:        contract.ManifestEntryStatusUnscanned,
		Scan: domain.ScanOutcome{
			Status:    domain.ScanStatusUnscanned,
			Engine:    "none",
			Detail:    "no scanner was configured",
			ScannedAt: testNow,
		},
	}
}

// encryptedArchiveAttachment builds an unscanned passphrase-protected archive decision.
func encryptedArchiveAttachment() domain.AttachmentScan {
	attachment := unscannedAttachment()
	attachment.ID = "attachment-3"
	attachment.Path = "resources/" + testNodeID + "/sealed.zip"
	attachment.DeclaredType = "application/zip"
	attachment.DetectedType = "application/zip"
	attachment.Scan.Archive = &domain.ArchiveScanStats{
		Depth:     1,
		Files:     1,
		Encrypted: true,
	}
	return attachment
}

// quarantinedAttachment builds an infected decision plus its quarantine record.
func quarantinedAttachment() (domain.AttachmentScan, domain.QuarantineEntry) {
	attachment := cleanAttachment()
	attachment.ID = "attachment-4"
	attachment.Path = "resources/" + testNodeID + "/payload.txt"
	attachment.Status = contract.ManifestEntryStatusQuarantined
	attachment.Scan.Status = domain.ScanStatusInfected
	attachment.Scan.Detection = "Eicar-Test-Signature"
	entry := domain.QuarantineEntry{
		AttachmentID:             attachment.ID,
		RunID:                    testRunID,
		Path:                     attachment.Path,
		Reason:                   domain.QuarantineReasonMalware,
		Detection:                attachment.Scan.Detection,
		ContentDigest:            attachment.ContentDigest,
		SizeBytes:                attachment.SizeBytes,
		DetectedType:             attachment.DetectedType,
		QuarantinedAt:            testNow,
		ExpiresAt:                testNow.Add(domain.QuarantineRetention),
		OriginalSignatureVersion: attachment.Scan.SignatureVersion,
	}
	return attachment, entry
}

// newTestRun builds a frozen #45 redaction run the packaged gate can accept.
func newTestRun(t *testing.T, format domain.ExportFormat, profile contract.RedactionProfile,
	allowUnscanned bool, documents []domain.EvidenceDocument,
	attachments []domain.AttachmentScan, quarantine []domain.QuarantineEntry) domain.EvidenceRedactionRun {
	t.Helper()
	records := make([]domain.RedactedDocumentRecord, 0, len(documents))
	for _, document := range documents {
		digest := redaction.DigestBytes(document.Content)
		records = append(records, domain.RedactedDocumentRecord{
			Name:         document.Name,
			InputDigest:  digest,
			OutputDigest: digest,
		})
	}
	passes := make([]domain.RedactionPass, 0, 2)
	for _, stage := range domain.RedactionStageOrder {
		passes = append(passes, domain.RedactionPass{
			Stage:          stage,
			RuleSetVersion: domain.CurrentRedactionRuleSetVersion,
			Profile:        profile,
			At:             testNow,
		})
	}
	run, err := domain.NewEvidenceRedactionRun(domain.EvidenceRedactionRunRequest{
		ID:             testRunID,
		SnapshotID:     "55555555-5555-4555-8555-555555555555",
		TaskID:         "task-1",
		Format:         format,
		AllowUnscanned: allowUnscanned,
		Redaction: domain.EvidenceRedaction{
			RuleSetVersion: domain.CurrentRedactionRuleSetVersion,
			Profile:        profile,
			Passes:         passes,
		},
		Documents:   records,
		Attachments: attachments,
		Quarantine:  quarantine,
		CreatedBy:   domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-1"},
	}, testNow)
	if err != nil {
		t.Fatalf("create redaction run: %v", err)
	}
	return *run
}

// forgeRun mutates a run and re-seals it, simulating a run that was altered after #45 froze it.
// The mutation is expected to be caught by the packager's own re-derivation.
func forgeRun(t *testing.T, run domain.EvidenceRedactionRun, mutate func(*domain.EvidenceRedactionRun)) domain.EvidenceRedactionRun {
	t.Helper()
	mutate(&run)
	run.ContentDigest = domain.EvidenceRedactionRunDigest(run)
	if err := run.Verify(); err != nil {
		t.Fatalf("forged run is not internally consistent: %v", err)
	}
	return run
}

// testRequest builds a complete packaging request.
func testRequest(t *testing.T, format domain.ExportFormat, run domain.EvidenceRedactionRun,
	documents []domain.EvidenceDocument, attachments []Attachment, passphrase string) Request {
	t.Helper()
	return Request{
		ExportID:    testExportID,
		Format:      format,
		GeneratedAt: testNow,
		CutoffAt:    testNow.Add(-time.Minute),
		Scope:       []domain.ResourceScope{domain.InstanceScope()},
		Core: domain.ManifestCoreEvidence{
			TaskID:        "task-1",
			Complete:      true,
			AuditEventIDs: []domain.AuditEventID{"audit-1"},
		},
		Run:            run,
		Documents:      documents,
		Attachments:    attachments,
		AllowUnscanned: run.AllowUnscanned,
		Passphrase:     passphrase,
	}
}

// buildStrict builds a valid strict-redacted package.
func buildStrict(t *testing.T) Package {
	t.Helper()
	documents := testDocuments()
	run := newTestRun(t, contract.ExportFormatStrictRedactedZip, contract.RedactionProfileStrict,
		false, documents, []domain.AttachmentScan{cleanAttachment()}, nil)
	packaged, err := Build(testRequest(t, contract.ExportFormatStrictRedactedZip, run, documents,
		[]Attachment{{ID: "attachment-1", Content: testAttachmentContent}}, ""))
	if err != nil {
		t.Fatalf("build strict package: %v", err)
	}
	return packaged
}

// buildAES builds a valid AES-256 package and returns its passphrase too.
func buildAES(t *testing.T) (Package, string) {
	t.Helper()
	passphrase, err := NewPassword()
	if err != nil {
		t.Fatalf("generate password: %v", err)
	}
	documents := testDocuments()
	run := newTestRun(t, contract.ExportFormatAES256Zip, contract.RedactionProfileStrict,
		false, documents, []domain.AttachmentScan{cleanAttachment()}, nil)
	packaged, err := Build(testRequest(t, contract.ExportFormatAES256Zip, run, documents,
		[]Attachment{{ID: "attachment-1", Content: testAttachmentContent}}, passphrase))
	if err != nil {
		t.Fatalf("build AES package: %v", err)
	}
	return packaged, passphrase
}

// requireRefusal asserts a refusal with one stable reason.
func requireRefusal(t *testing.T, err error, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("packaging was accepted; want refusal %q", reason)
	}
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("error %v is not a refusal", err)
	}
	if got := RefusalReason(err); got != reason {
		t.Fatalf("refusal reason is %q, want %q (error: %v)", got, reason, err)
	}
}

// entryMap indexes opened entries by name.
func entryMap(entries []Entry) map[string][]byte {
	index := make(map[string][]byte, len(entries))
	for _, entry := range entries {
		index[entry.Name] = entry.Content
	}
	return index
}

// openManifest opens a package and decodes its manifest.
func openManifest(t *testing.T, data []byte, passphrase string) Manifest {
	t.Helper()
	entries, err := Open(data, passphrase)
	if err != nil {
		t.Fatalf("open package: %v", err)
	}
	raw, ok := entryMap(entries)[ManifestName]
	if !ok {
		t.Fatalf("the package has no manifest")
	}
	var manifest Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("manifest is not JSON: %v", err)
	}
	return manifest
}

// TestAES256PackageOpensWithItsPassword proves the encrypted archive is a real AES package that
// round-trips, and that every entry is encrypted rather than only the manifest.
func TestAES256PackageOpensWithItsPassword(t *testing.T) {
	packaged, passphrase := buildAES(t)
	entries, err := Open(packaged.Data, passphrase)
	if err != nil {
		t.Fatalf("open AES package: %v", err)
	}
	files := entryMap(entries)
	if _, ok := files[ReadmeName]; !ok {
		t.Fatalf("the package has no %s", ReadmeName)
	}
	if _, ok := files[ManifestName]; !ok {
		t.Fatalf("the package has no %s", ManifestName)
	}
	if !bytes.Contains(files[ReadmeName], []byte("FleetOps evidence package")) {
		t.Fatalf("README.txt does not carry the objective header")
	}

	// Every entry must be stored encrypted: a package with a plaintext manifest would leak the
	// metadata the AES format exists to protect.
	end, err := findDirectoryEnd(packaged.Data)
	if err != nil {
		t.Fatalf("read directory end: %v", err)
	}
	records, err := readCentralDirectory(packaged.Data, end)
	if err != nil {
		t.Fatalf("read central directory: %v", err)
	}
	if len(records) == 0 {
		t.Fatalf("the archive has no entries")
	}
	for _, record := range records {
		if record.flags&flagEncrypted == 0 || record.method != aesCompressionMethod {
			t.Fatalf("entry %q is not encrypted with WinZip AES", record.name)
		}
	}
}

// TestAES256PackageNeverCarriesThePassword proves the passphrase is not embedded anywhere a
// reader of the package or its sidecar could recover it.
func TestAES256PackageNeverCarriesThePassword(t *testing.T) {
	packaged, passphrase := buildAES(t)
	if bytes.Contains(packaged.Data, []byte(passphrase)) {
		t.Fatalf("the archive contains the passphrase")
	}
	if bytes.Contains(packaged.Sidecar, []byte(passphrase)) {
		t.Fatalf("the sidecar contains the passphrase")
	}
	entries, err := Open(packaged.Data, passphrase)
	if err != nil {
		t.Fatalf("open AES package: %v", err)
	}
	for _, entry := range entries {
		if bytes.Contains(entry.Content, []byte(passphrase)) {
			t.Fatalf("entry %q contains the passphrase", entry.Name)
		}
	}
}

// TestAES256PackageRefusesAWrongPassword proves a wrong passphrase fails before any content is
// returned.
func TestAES256PackageRefusesAWrongPassword(t *testing.T) {
	packaged, _ := buildAES(t)
	other, err := NewPassword()
	if err != nil {
		t.Fatalf("generate second password: %v", err)
	}
	entries, err := Open(packaged.Data, other)
	if err == nil {
		t.Fatalf("opening with a wrong passphrase succeeded with %d entries", len(entries))
	}
	if !errors.Is(err, ErrPassword) {
		t.Fatalf("error %v is not a password failure", err)
	}
	if entries != nil {
		t.Fatalf("a refused open returned entries")
	}
}

// TestAES256EntryAuthenticationDetectsTampering proves the entry authentication code is checked,
// not just the password verifier.
func TestAES256EntryAuthenticationDetectsTampering(t *testing.T) {
	packaged, passphrase := buildAES(t)
	offset, err := manifestOffset(packaged.Data)
	if err != nil {
		t.Fatalf("locate manifest: %v", err)
	}
	// Flip a byte inside the manifest entry's ciphertext, which is covered by the HMAC.
	tampered := append([]byte(nil), packaged.Data...)
	nameLength := int64(len(ManifestName))
	position := offset + 30 + nameLength + 11 + aesSaltBytes + aesVerifierBytes + 2
	if position >= int64(len(tampered)) {
		t.Fatalf("calculated tamper offset %d is outside the archive", position)
	}
	tampered[position] ^= 0xff
	if _, err := Open(tampered, passphrase); err == nil {
		t.Fatalf("a tampered AES entry opened successfully")
	} else if !errors.Is(err, ErrIntegrity) {
		t.Fatalf("error %v is not an integrity failure", err)
	}
}

// TestStrictPackageRefusesRawContentNotInTheRun proves a document that #45 never produced cannot
// enter an ordinary ZIP.
func TestStrictPackageRefusesRawContentNotInTheRun(t *testing.T) {
	documents := testDocuments()
	run := newTestRun(t, contract.ExportFormatStrictRedactedZip, contract.RedactionProfileStrict,
		false, documents, nil, nil)
	// The same number of documents, but one of them is raw content the run never produced.
	raw := []domain.EvidenceDocument{
		documents[0],
		{
			Name:     "logs/" + testNodeID + "/secrets.log",
			Content:  []byte("token=supersecret\n"),
			Metadata: domain.AttachmentMetadata{Name: "secrets.log"},
		},
	}
	request := testRequest(t, contract.ExportFormatStrictRedactedZip, run, raw, nil, "")
	_, err := Build(request)
	requireRefusal(t, err, ReasonDocumentUnredacted)
}

// TestStrictPackageRefusesADocumentDigestMismatch proves the packaged bytes must be the derived
// copy the run recorded, not merely a document with the same name.
func TestStrictPackageRefusesADocumentDigestMismatch(t *testing.T) {
	documents := testDocuments()
	run := newTestRun(t, contract.ExportFormatStrictRedactedZip, contract.RedactionProfileStrict,
		false, documents, nil, nil)
	documents[0].Content = []byte("2026-12-14T12:00:00Z token=supersecret\n")
	request := testRequest(t, contract.ExportFormatStrictRedactedZip, run, documents, nil, "")
	_, err := Build(request)
	requireRefusal(t, err, ReasonDocumentDigestMismatch)
}

// TestStrictPackageRefusesAnUnscannedAttachment proves a forged decision cannot admit unscanned
// content into the ordinary ZIP.
func TestStrictPackageRefusesAnUnscannedAttachment(t *testing.T) {
	documents := testDocuments()
	run := newTestRun(t, contract.ExportFormatAES256Zip, contract.RedactionProfileStrict,
		true, documents, []domain.AttachmentScan{unscannedAttachment()}, nil)
	// Re-label the forged run as a strict one and re-seal it. The scan still says unscanned, so
	// the packager's re-derived decision (excluded for a non-archive in this format) disagrees.
	run = forgeRun(t, run, func(run *domain.EvidenceRedactionRun) {
		run.Format = contract.ExportFormatStrictRedactedZip
	})
	request := testRequest(t, contract.ExportFormatStrictRedactedZip, run, documents,
		[]Attachment{{ID: "attachment-2", Content: testAttachmentContent}}, "")
	_, err := Build(request)
	requireRefusal(t, err, ReasonRunIntegrity)
}

// TestQuarantinedAttachmentIsExcludedAndThePackageContinues proves the baseline rule: the
// malware file is left out, the rest of the evidence still travels, and the manifest records the
// absence with its stable reason.
func TestQuarantinedAttachmentIsExcludedAndThePackageContinues(t *testing.T) {
	documents := testDocuments()
	attachment, entry := quarantinedAttachment()
	run := newTestRun(t, contract.ExportFormatAES256Zip, contract.RedactionProfileStrict,
		false, documents, []domain.AttachmentScan{attachment}, []domain.QuarantineEntry{entry})
	passphrase := validPassphrase(t)
	packaged, err := Build(testRequest(t, contract.ExportFormatAES256Zip, run, documents,
		[]Attachment{{ID: attachment.ID, Content: testAttachmentContent}}, passphrase))
	if err != nil {
		t.Fatalf("a quarantined attachment refused the whole package: %v", err)
	}
	manifest := openManifest(t, packaged.Data, passphrase)
	for _, file := range manifest.Files {
		if file.Status == string(contract.ManifestEntryStatusQuarantined) {
			t.Fatalf("the quarantined attachment is listed as packaged at %q", file.Path)
		}
	}
	if len(manifest.Files) != len(documents) {
		t.Fatalf("the package carries %d files, want the %d documents",
			len(manifest.Files), len(documents))
	}
	recorded := false
	for _, missing := range manifest.Missing {
		if missing.Source == "attachment:"+attachment.ID && missing.Reason == "quarantined" {
			recorded = true
		}
	}
	if !recorded {
		t.Fatalf("the manifest does not record the quarantined attachment")
	}
}

// TestPackageWithNothingDeliverableIsRefused proves a package is only refused when nothing at all
// can be delivered.
func TestPackageWithNothingDeliverableIsRefused(t *testing.T) {
	attachment, entry := quarantinedAttachment()
	run := newTestRun(t, contract.ExportFormatAES256Zip, contract.RedactionProfileStrict,
		false, nil, []domain.AttachmentScan{attachment}, []domain.QuarantineEntry{entry})
	request := testRequest(t, contract.ExportFormatAES256Zip, run, nil,
		[]Attachment{{ID: attachment.ID, Content: testAttachmentContent}}, validPassphrase(t))
	_, err := Build(request)
	requireRefusal(t, err, ReasonNoDeliverableEntries)
}

// TestMissingEvidenceReasonMustBeDeclared proves the contract's closed reason enum is enforced.
func TestMissingEvidenceReasonMustBeDeclared(t *testing.T) {
	documents := testDocuments()
	run := newTestRun(t, contract.ExportFormatStrictRedactedZip, contract.RedactionProfileStrict,
		false, documents, nil, nil)
	request := testRequest(t, contract.ExportFormatStrictRedactedZip, run, documents, nil, "")
	request.Missing = []domain.MissingEvidence{{
		Source:     "agent_logs",
		Reason:     "because_i_said_so",
		RecordedAt: testNow,
	}}
	_, err := Build(request)
	requireRefusal(t, err, ReasonMissingEvidence)

	request.Missing[0].Reason = "retention_elapsed"
	if _, err := Build(request); err != nil {
		t.Fatalf("a declared missing-evidence reason was refused: %v", err)
	}
}

// TestStrictPackageRequiresTheStrictProfile proves the ordinary ZIP cannot claim to be
// strict-redacted while carrying another profile.
func TestStrictPackageRequiresTheStrictProfile(t *testing.T) {
	documents := testDocuments()
	run := newTestRun(t, contract.ExportFormatStrictRedactedZip, contract.RedactionProfilePrivacy,
		false, documents, nil, nil)
	request := testRequest(t, contract.ExportFormatStrictRedactedZip, run, documents, nil, "")
	_, err := Build(request)
	requireRefusal(t, err, ReasonProfileMismatch)
}

// TestStrictPackageRefusesAPassword proves an unencrypted package cannot quietly accept a
// passphrase and look encrypted.
func TestStrictPackageRefusesAPassword(t *testing.T) {
	documents := testDocuments()
	run := newTestRun(t, contract.ExportFormatStrictRedactedZip, contract.RedactionProfileStrict,
		false, documents, nil, nil)
	request := testRequest(t, contract.ExportFormatStrictRedactedZip, run, documents, nil,
		validPassphrase(t))
	_, err := Build(request)
	requireRefusal(t, err, ReasonPasswordUnexpected)
}

// TestAESPackageRequiresAValidPassword proves the AES format never falls back to no encryption.
func TestAESPackageRequiresAValidPassword(t *testing.T) {
	documents := testDocuments()
	run := newTestRun(t, contract.ExportFormatAES256Zip, contract.RedactionProfileStrict,
		false, documents, nil, nil)
	request := testRequest(t, contract.ExportFormatAES256Zip, run, documents, nil, "")
	_, err := Build(request)
	requireRefusal(t, err, ReasonPasswordInvalid)
}

// TestUnscannedAttachmentNeedsExplicitConfirmation proves the run and the request must agree on
// the confirmation that admits unscanned content.
func TestUnscannedAttachmentNeedsExplicitConfirmation(t *testing.T) {
	documents := testDocuments()
	run := newTestRun(t, contract.ExportFormatAES256Zip, contract.RedactionProfileStrict,
		true, documents, []domain.AttachmentScan{unscannedAttachment()}, nil)
	request := testRequest(t, contract.ExportFormatAES256Zip, run, documents,
		[]Attachment{{ID: "attachment-2", Content: testAttachmentContent}}, validPassphrase(t))
	request.AllowUnscanned = false
	_, err := Build(request)
	if err == nil || !errors.Is(err, ErrRefused) {
		t.Fatalf("packaging accepted an unscanned attachment without confirmation: %v", err)
	}
}

// TestEncryptedArchiveMayEnterTheStrictPackage covers the one exception the baseline names.
func TestEncryptedArchiveMayEnterTheStrictPackage(t *testing.T) {
	documents := testDocuments()
	attachment := encryptedArchiveAttachment()
	run := newTestRun(t, contract.ExportFormatStrictRedactedZip, contract.RedactionProfileStrict,
		true, documents, []domain.AttachmentScan{attachment}, nil)
	packaged, err := Build(testRequest(t, contract.ExportFormatStrictRedactedZip, run, documents,
		[]Attachment{{ID: attachment.ID, Content: testAttachmentContent}}, ""))
	if err != nil {
		t.Fatalf("build strict package with a passphrase-protected archive: %v", err)
	}
	manifest := openManifest(t, packaged.Data, "")
	unscanned := 0
	for _, file := range manifest.Files {
		if file.Status != string(contract.ManifestEntryStatusUnscanned) {
			continue
		}
		unscanned++
	}
	if unscanned != 1 {
		t.Fatalf("the package carries %d unscanned entries, want the confirmed archive", unscanned)
	}
}

// TestAttachmentDigestMismatchIsRefused proves packaging verifies each attachment against the
// digest #45 recorded before anything is written.
func TestAttachmentDigestMismatchIsRefused(t *testing.T) {
	documents := testDocuments()
	run := newTestRun(t, contract.ExportFormatStrictRedactedZip, contract.RedactionProfileStrict,
		false, documents, []domain.AttachmentScan{cleanAttachment()}, nil)
	request := testRequest(t, contract.ExportFormatStrictRedactedZip, run, documents,
		[]Attachment{{ID: "attachment-1", Content: []byte("tampered bytes\n")}}, "")
	_, err := Build(request)
	requireRefusal(t, err, ReasonAttachmentDigestMismatch)
}

// TestAttachmentBytesMustBeSupplied proves a decision without bytes is refused rather than
// producing a manifest entry for a file the archive does not contain.
func TestAttachmentBytesMustBeSupplied(t *testing.T) {
	documents := testDocuments()
	run := newTestRun(t, contract.ExportFormatStrictRedactedZip, contract.RedactionProfileStrict,
		false, documents, []domain.AttachmentScan{cleanAttachment()}, nil)
	request := testRequest(t, contract.ExportFormatStrictRedactedZip, run, documents, nil, "")
	_, err := Build(request)
	requireRefusal(t, err, ReasonAttachmentMissing)
}

// TestPackageDigestSidecarAndVerifyRoundTrip covers the SHA-256 loop: the sidecar names the
// complete file, Verify accepts it, and a single changed byte is refused.
func TestPackageDigestSidecarAndVerifyRoundTrip(t *testing.T) {
	packaged := buildStrict(t)
	if err := Verify(packaged.Data, packaged.SHA256); err != nil {
		t.Fatalf("a fresh package failed its own digest: %v", err)
	}
	if err := packaged.Verify(""); err != nil {
		t.Fatalf("a fresh package failed verification: %v", err)
	}
	want := packaged.SHA256 + "  " + packaged.ArchiveName + "\n"
	if string(packaged.Sidecar) != want {
		t.Fatalf("sidecar is %q, want %q", string(packaged.Sidecar), want)
	}
	tampered := append([]byte(nil), packaged.Data...)
	tampered[len(tampered)-1] ^= 0xff
	err := Verify(tampered, packaged.SHA256)
	if err == nil {
		t.Fatalf("a tampered archive passed verification")
	}
	if !errors.Is(err, ErrIntegrity) {
		t.Fatalf("error %v is not an integrity failure", err)
	}
}

// TestManifestVerificationRejectsATamperedDigest proves a manifest whose recorded package digest
// does not describe the archive is refused with a clear error.
func TestManifestVerificationRejectsATamperedDigest(t *testing.T) {
	packaged := buildStrict(t)
	entries, err := Open(packaged.Data, "")
	if err != nil {
		t.Fatalf("open package: %v", err)
	}
	// Rebuild the archive with the same payload but a manifest that records a different digest.
	writer := newZIPWriter("")
	for _, entry := range entries {
		if entry.Name == ManifestName {
			continue
		}
		if addErr := writer.add(zipEntry{Name: entry.Name, Content: entry.Content, Modified: testNow}); addErr != nil {
			t.Fatalf("rewrite entry %q: %v", entry.Name, addErr)
		}
	}
	manifest := packaged.Manifest
	manifest.Package.PayloadSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	encoded, err := manifest.Encode()
	if err != nil {
		t.Fatalf("encode manifest: %v", err)
	}
	if err := writer.add(zipEntry{Name: ManifestName, Content: encoded, Modified: testNow}); err != nil {
		t.Fatalf("add manifest: %v", err)
	}
	forged, err := writer.finish()
	if err != nil {
		t.Fatalf("close archive: %v", err)
	}
	if err := VerifyManifest(forged, ""); err == nil {
		t.Fatalf("a manifest with a wrong package digest passed verification")
	} else if !errors.Is(err, ErrIntegrity) {
		t.Fatalf("error %v is not an integrity failure", err)
	}
}

// TestManifestRecordsSourceAndRuleVersionWithoutPerFileHashes proves the manifest describes the
// provenance and the rule set while keeping the contract's no-per-file-hash rule.
func TestManifestRecordsSourceAndRuleVersionWithoutPerFileHashes(t *testing.T) {
	packaged := buildStrict(t)
	entries, err := Open(packaged.Data, "")
	if err != nil {
		t.Fatalf("open package: %v", err)
	}
	raw, ok := entryMap(entries)[ManifestName]
	if !ok {
		t.Fatalf("the package has no manifest")
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("manifest is not JSON: %v", err)
	}
	snapshot, ok := document["source_snapshot_id"].(string)
	if !ok || snapshot == "" {
		t.Fatalf("manifest does not record the source snapshot")
	}
	redactionBlock, ok := document["redaction"].(map[string]any)
	if !ok {
		t.Fatalf("manifest has no redaction block")
	}
	if redactionBlock["rule_set_version"] != domain.CurrentRedactionRuleSetVersion {
		t.Fatalf("manifest rule set version is %v", redactionBlock["rule_set_version"])
	}
	packageBlock, ok := document["package"].(map[string]any)
	if !ok {
		t.Fatalf("manifest has no package block")
	}
	if packageBlock["digest_scope"] != DigestScopePackagePayload {
		t.Fatalf("manifest digest scope is %v", packageBlock["digest_scope"])
	}
	if _, present := packageBlock["sha256"]; present {
		t.Fatalf("manifest fills the contract's complete-file sha256 with a payload value")
	}
	if payload, ok := packageBlock["payload_sha256"].(string); !ok || payload == "" {
		t.Fatalf("manifest has no additive payload digest")
	}
	files, ok := document["files"].([]any)
	if !ok || len(files) != 3 {
		t.Fatalf("manifest files block is %v, want three entries", document["files"])
	}
	for _, item := range files {
		file, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("manifest file entry is not an object")
		}
		for _, forbidden := range []string{"sha256", "digest", "checksum", "hashes"} {
			if _, present := file[forbidden]; present {
				t.Fatalf("manifest file %v carries a per-file %q", file["path"], forbidden)
			}
		}
		if mode, ok := file["source_name_mode"].(string); !ok || mode != SourceNameModeHash {
			t.Fatalf("manifest file %v has source name mode %v, want the strict hash mode", file["path"], file["source_name_mode"])
		}
		if name, ok := file["source_name"].(string); !ok || !strings.HasPrefix(name, sourceNameHashPrefix) {
			t.Fatalf("manifest file %v does not record a hashed original name", file["path"])
		}
		if pathValue, ok := file["path"].(string); !ok || strings.Contains(pathValue, "app.log") {
			t.Fatalf("manifest path %v still carries the source name", file["path"])
		}
	}
}

// TestManifestRecordsTheOriginalFileNamePerProfile proves the entry name is generated while the
// original name survives only as far as the redaction profile allows.
func TestManifestRecordsTheOriginalFileNamePerProfile(t *testing.T) {
	// The strict profile hashes the original name and keeps it out of the entry path.
	strict := openManifest(t, buildStrict(t).Data, "")
	for _, file := range strict.Files {
		if file.SourceNameMode != SourceNameModeHash ||
			!strings.HasPrefix(file.SourceName, sourceNameHashPrefix) {
			t.Fatalf("file %q records source name %q in mode %q",
				file.Path, file.SourceName, file.SourceNameMode)
		}
		if strings.Contains(file.Path, "app.log") || strings.Contains(file.Path, "task.json") {
			t.Fatalf("entry name %q carries the source name", file.Path)
		}
	}

	// The standard profile keeps the relative path in the manifest and still renames the entry.
	documents := testDocuments()
	passphrase := validPassphrase(t)
	run := newTestRun(t, contract.ExportFormatAES256Zip, contract.RedactionProfileStandard,
		false, documents, nil, nil)
	packaged, err := Build(testRequest(t, contract.ExportFormatAES256Zip, run, documents, nil, passphrase))
	if err != nil {
		t.Fatalf("build standard package: %v", err)
	}
	manifest := openManifest(t, packaged.Data, passphrase)
	found := false
	for _, file := range manifest.Files {
		if file.SourceName != "logs/"+testNodeID+"/app.log" {
			continue
		}
		found = true
		if file.SourceNameMode != SourceNameModePath {
			t.Fatalf("standard profile recorded source name mode %q", file.SourceNameMode)
		}
		if strings.Contains(file.Path, "app.log") {
			t.Fatalf("entry name %q carries the source name", file.Path)
		}
	}
	if !found {
		t.Fatalf("the standard manifest does not record the original path")
	}
}

// TestManifestPackageDigestUsesTheAdditivePayloadField proves the contract's complete-file field is
// left empty and the payload digest travels in the additive field instead.
func TestManifestPackageDigestUsesTheAdditivePayloadField(t *testing.T) {
	packaged := buildStrict(t)
	if packaged.Manifest.Package.SHA256 != "" {
		t.Fatalf("the manifest fills the contract's complete-file digest field")
	}
	if !sha256Pattern.MatchString(packaged.Manifest.Package.PayloadSHA256) {
		t.Fatalf("the additive payload digest is %q", packaged.Manifest.Package.PayloadSHA256)
	}
	entries, err := Open(packaged.Data, "")
	if err != nil {
		t.Fatalf("open package: %v", err)
	}
	raw, ok := entryMap(entries)[ManifestName]
	if !ok {
		t.Fatalf("the package has no manifest")
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("manifest is not JSON: %v", err)
	}
	packageBlock, ok := document["package"].(map[string]any)
	if !ok {
		t.Fatalf("manifest has no package block")
	}
	if _, present := packageBlock["sha256"]; present {
		t.Fatalf("manifest records the contract's complete-file digest field")
	}
	if payload, ok := packageBlock["payload_sha256"].(string); !ok ||
		payload != packaged.Manifest.Package.PayloadSHA256 {
		t.Fatalf("manifest payload digest is %v", packageBlock["payload_sha256"])
	}
	if packageBlock["digest_scope"] != DigestScopePackagePayload {
		t.Fatalf("manifest digest scope is %v", packageBlock["digest_scope"])
	}
	if err := VerifyManifest(packaged.Data, ""); err != nil {
		t.Fatalf("the additive payload digest failed verification: %v", err)
	}
}

// TestBothFormatsShareTheSameLayout proves the two delivery formats differ only in encryption.
func TestBothFormatsShareTheSameLayout(t *testing.T) {
	documents := testDocuments()
	strictRun := newTestRun(t, contract.ExportFormatStrictRedactedZip,
		contract.RedactionProfileStrict, false, documents,
		[]domain.AttachmentScan{cleanAttachment()}, nil)
	strict, err := Build(testRequest(t, contract.ExportFormatStrictRedactedZip, strictRun,
		documents, []Attachment{{ID: "attachment-1", Content: testAttachmentContent}}, ""))
	if err != nil {
		t.Fatalf("build strict package: %v", err)
	}
	aesRun := newTestRun(t, contract.ExportFormatAES256Zip, contract.RedactionProfileStrict,
		false, documents, []domain.AttachmentScan{cleanAttachment()}, nil)
	aes, err := Build(testRequest(t, contract.ExportFormatAES256Zip, aesRun, documents,
		[]Attachment{{ID: "attachment-1", Content: testAttachmentContent}}, validPassphrase(t)))
	if err != nil {
		t.Fatalf("build AES package: %v", err)
	}
	if len(strict.EntryNames) != len(aes.EntryNames) {
		t.Fatalf("strict has %d entries, AES has %d", len(strict.EntryNames), len(aes.EntryNames))
	}
	for index := range strict.EntryNames {
		if strict.EntryNames[index] != aes.EntryNames[index] {
			t.Fatalf("entry %d is %q in strict and %q in AES",
				index, strict.EntryNames[index], aes.EntryNames[index])
		}
	}
}

// TestPackageIsReproducibleWithoutEncryption proves the unencrypted format is deterministic, which
// is what lets a re-run be compared byte for byte.
func TestPackageIsReproducibleWithoutEncryption(t *testing.T) {
	first := buildStrict(t)
	second := buildStrict(t)
	if first.SHA256 != second.SHA256 {
		t.Fatalf("two identical strict builds differ: %s and %s", first.SHA256, second.SHA256)
	}
	if !bytes.Equal(first.Data, second.Data) {
		t.Fatalf("two identical strict builds produced different bytes")
	}
}

// validPassphrase returns a generated passphrase for tests that only need a well-formed one.
func validPassphrase(t *testing.T) string {
	t.Helper()
	passphrase, err := NewPassword()
	if err != nil {
		t.Fatalf("generate password: %v", err)
	}
	return passphrase
}
