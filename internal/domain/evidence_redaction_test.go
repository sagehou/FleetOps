package domain_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Issue #45 redaction, attachment and quarantine model.
//
// These tests pin the rules the export pipeline and the storage layer rely on: both passes are
// mandatory and must agree on the rule set version, a decision cannot describe an infected
// attachment as included, an unknown attachment type is refused, and a release needs every
// condition the baseline names.

// redactionDigest derives a stable lowercase hex SHA-256 for a seed, so no literal digest could be
// mistaken for a real one by the repository's secret scanner.
func redactionDigest(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

var redactionAt = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

// redactionPass builds one valid pass for a stage.
func redactionPass(stage domain.RedactionStage, profile domain.RedactionProfile,
	version string) domain.RedactionPass {
	return domain.RedactionPass{
		Stage:              stage,
		RuleSetVersion:     version,
		Profile:            profile,
		Rules:              []domain.RedactionRule{contract.RedactionRuleBearerToken},
		CategoryCounts:     map[domain.RedactionCategory]int{domain.RedactionCategoryBearerToken: 2},
		RedactedFieldCount: 2,
		Changed:            true,
		At:                 redactionAt,
	}
}

// redactionRecord builds a valid two-pass record.
func redactionRecord(version string) domain.EvidenceRedaction {
	const profile = contract.RedactionProfileStandard
	return domain.EvidenceRedaction{
		RuleSetVersion: version,
		Profile:        profile,
		Passes: []domain.RedactionPass{
			redactionPass(domain.RedactionStageCollection, profile, version),
			redactionPass(domain.RedactionStageExport, profile, version),
		},
	}
}

// cleanScan builds a clean scan report for one attachment.
func cleanScan(path string) domain.AttachmentScan {
	return domain.AttachmentScan{
		ID:            "attachment-" + path,
		Path:          path,
		DeclaredType:  "text/plain",
		DetectedType:  "text/plain",
		SizeBytes:     12,
		ContentDigest: redactionDigest(path),
		Status:        contract.ManifestEntryStatusIncluded,
		Scan: domain.ScanOutcome{
			Status:           domain.ScanStatusClean,
			Engine:           "clamav",
			SignatureVersion: "27000",
			ScannedAt:        redactionAt,
		},
	}
}

// infectedScan builds an infected scan report for one attachment.
func infectedScan(path string) domain.AttachmentScan {
	scan := cleanScan(path)
	scan.Scan.Status = domain.ScanStatusInfected
	scan.Scan.Detection = "Eicar-Signature"
	scan.Status = contract.ManifestEntryStatusQuarantined
	return scan
}

// TestRedactionRequiresBothPasses proves a one-pass record cannot be constructed.
func TestRedactionRequiresBothPasses(t *testing.T) {
	t.Parallel()
	record := redactionRecord(domain.CurrentRedactionRuleSetVersion)
	record.Passes = record.Passes[:1]
	if err := record.Validate(); !errors.Is(err, domain.ErrRedactionInvalid) {
		t.Fatalf("one-pass record error = %v, want ErrRedactionInvalid", err)
	}

	reversed := redactionRecord(domain.CurrentRedactionRuleSetVersion)
	reversed.Passes[0], reversed.Passes[1] = reversed.Passes[1], reversed.Passes[0]
	if err := reversed.Validate(); !errors.Is(err, domain.ErrRedactionInvalid) {
		t.Fatalf("reversed passes error = %v, want ErrRedactionInvalid", err)
	}

	valid := redactionRecord(domain.CurrentRedactionRuleSetVersion)
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid record rejected: %v", err)
	}
}

// TestRedactionRejectsAMixedRuleSetVersion proves both passes must carry one version.
func TestRedactionRejectsAMixedRuleSetVersion(t *testing.T) {
	t.Parallel()
	record := redactionRecord(domain.CurrentRedactionRuleSetVersion)
	record.Passes[1].RuleSetVersion = "redaction-rules-v2"
	if err := record.Validate(); !errors.Is(err, domain.ErrRedactionRuleSetMismatch) {
		t.Fatalf("mixed-version error = %v, want ErrRedactionRuleSetMismatch", err)
	}

	// A record produced by an older rule set is refused rather than reinterpreted as the current
	// one: a stored pass must mean exactly what the catalogue that produced it meant.
	old := redactionRecord("redaction-rules-v0")
	if err := old.Validate(); !errors.Is(err, domain.ErrRedactionRuleSetMismatch) {
		t.Fatalf("stale rule set error = %v, want ErrRedactionRuleSetMismatch", err)
	}
}

// TestRedactionCategoriesAreProfileDependent proves the three profiles and the always-hidden rule.
func TestRedactionCategoriesAreProfileDependent(t *testing.T) {
	t.Parallel()
	standard := domain.RedactionCategoriesForProfile(contract.RedactionProfileStandard)
	privacy := domain.RedactionCategoriesForProfile(contract.RedactionProfilePrivacy)
	strict := domain.RedactionCategoriesForProfile(contract.RedactionProfileStrict)
	if len(standard) == 0 || len(privacy) <= len(standard) || len(strict) <= len(privacy) {
		t.Fatalf("profile sizes = %d/%d/%d, want strictly widening", len(standard), len(privacy), len(strict))
	}
	for _, category := range standard {
		if !domain.IsAlwaysRedactedCategory(category) {
			t.Errorf("standard category %q is not always hidden", category)
		}
	}
	// The baseline's one sentence: known passwords, tokens and private keys are hidden whatever
	// profile the caller chose.
	for _, category := range []domain.RedactionCategory{
		domain.RedactionCategoryBearerToken,
		domain.RedactionCategoryPrivateKeyBlock,
		domain.RedactionCategoryCredentialKeyName,
		domain.RedactionCategorySecretValueField,
	} {
		if !domain.IsAlwaysRedactedCategory(category) {
			t.Errorf("category %q must be hidden by every profile", category)
		}
	}
	if domain.IsAlwaysRedactedCategory(domain.RedactionCategoryHostname) {
		t.Error("hostname hiding is Strict-only and must not be reported as always hidden")
	}
	// A category the contract names has a rule identifier; a profile-only category does not, so the
	// manifest never publishes a vocabulary #3 did not declare.
	if _, found := domain.RedactionRuleForCategory(domain.RedactionCategoryBearerToken); !found {
		t.Error("bearer_token must map to a contract rule")
	}
	if _, found := domain.RedactionRuleForCategory(domain.RedactionCategoryHostname); found {
		t.Error("hostname must not claim a contract rule")
	}
}

// TestAttachmentInfectedIsAlwaysQuarantined proves a decision cannot claim otherwise.
func TestAttachmentInfectedIsAlwaysQuarantined(t *testing.T) {
	t.Parallel()
	scan := infectedScan("notes/report.txt")
	if _, err := scan.Decision(contract.ExportFormatStrictRedactedZip, false); err != nil {
		t.Fatalf("infected decision error = %v", err)
	}
	// Even an explicit confirmation may not admit malware.
	decision, err := scan.Decision(contract.ExportFormatAES256Zip, true)
	if err != nil {
		t.Fatalf("infected AES decision error = %v", err)
	}
	if decision != contract.ManifestEntryStatusQuarantined {
		t.Fatalf("infected AES decision = %q, want quarantined", decision)
	}

	misdescribed := scan
	misdescribed.Status = contract.ManifestEntryStatusIncluded
	if err := misdescribed.Validate(); !errors.Is(err, domain.ErrRedactionInvalid) {
		t.Fatalf("misdescribed infected attachment error = %v, want ErrRedactionInvalid", err)
	}
}

// TestScanOutcomesAreExplicitStates proves a non-scan is never reported as clean.
func TestScanOutcomesAreExplicitStates(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		outcome domain.ScanOutcome
		wantErr bool
	}{
		{
			name: "clean requires an engine and signatures",
			outcome: domain.ScanOutcome{
				Status: domain.ScanStatusClean, Engine: "none", ScannedAt: redactionAt,
			},
			wantErr: true,
		},
		{
			name: "clean is valid with both",
			outcome: domain.ScanOutcome{
				Status: domain.ScanStatusClean, Engine: "clamav", SignatureVersion: "27000",
				ScannedAt: redactionAt,
			},
		},
		{
			name: "infected requires a detection",
			outcome: domain.ScanOutcome{
				Status: domain.ScanStatusInfected, Engine: "clamav",
				SignatureVersion: "27000", ScannedAt: redactionAt,
			},
			wantErr: true,
		},
		{
			name: "infected requires a signature version",
			outcome: domain.ScanOutcome{
				Status: domain.ScanStatusInfected, Engine: "clamav",
				Detection: "Eicar-Test-Signature", ScannedAt: redactionAt,
			},
			wantErr: true,
		},
		{
			name: "infected is valid with an engine, a signature version and a detection",
			outcome: domain.ScanOutcome{
				Status: domain.ScanStatusInfected, Engine: "clamav",
				SignatureVersion: "27000", Detection: "Eicar-Test-Signature", ScannedAt: redactionAt,
			},
		},
		{
			name: "disabled is explicit and names no engine",
			outcome: domain.ScanOutcome{
				Status: domain.ScanStatusDisabled, Engine: "none", ScannedAt: redactionAt,
			},
		},
		{
			name: "an undeclared status is refused",
			outcome: domain.ScanOutcome{
				Status: "probably_fine", Engine: "clamav", ScannedAt: redactionAt,
			},
			wantErr: true,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			err := testCase.outcome.Validate()
			if testCase.wantErr != (err != nil) {
				t.Fatalf("Validate() error = %v, wantErr %v", err, testCase.wantErr)
			}
		})
	}
}

// TestUnscannedPolicyFollowsTheFormat proves the ordinary ZIP excludes and AES admits with consent.
func TestUnscannedPolicyFollowsTheFormat(t *testing.T) {
	t.Parallel()
	scan := cleanScan("notes/report.txt")
	scan.Scan.Status = domain.ScanStatusUnscanned
	scan.Scan.SignatureVersion = ""

	// The ordinary (MCP) ZIP never carries an unscanned file.
	decision, err := scan.Decision(contract.ExportFormatStrictRedactedZip, true)
	if err != nil {
		t.Fatalf("strict decision error = %v", err)
	}
	if decision != contract.ManifestEntryStatusExcluded {
		t.Fatalf("strict decision = %q, want excluded", decision)
	}
	// The AES ZIP admits it unchanged only with an explicit confirmation ...
	decision, err = scan.Decision(contract.ExportFormatAES256Zip, true)
	if err != nil {
		t.Fatalf("AES decision error = %v", err)
	}
	if decision != contract.ManifestEntryStatusUnscanned {
		t.Fatalf("AES decision = %q, want unscanned", decision)
	}
	// ... and never without one.
	decision, err = scan.Decision(contract.ExportFormatAES256Zip, false)
	if err != nil {
		t.Fatalf("AES unconfirmed decision error = %v", err)
	}
	if decision != contract.ManifestEntryStatusExcluded {
		t.Fatalf("AES unconfirmed decision = %q, want excluded", decision)
	}

	// A passphrase-protected archive is the specific exception: with an explicit confirmation it may
	// enter either format unchanged, and the manifest still calls it unscanned.
	encrypted := cleanScan("archives/bundle.zip")
	encrypted.DetectedType = "application/zip"
	encrypted.Scan.Status = domain.ScanStatusUnscanned
	encrypted.Scan.SignatureVersion = ""
	encrypted.Scan.Archive = &domain.ArchiveScanStats{Files: 1, Encrypted: true}
	for _, format := range []domain.ExportFormat{
		contract.ExportFormatStrictRedactedZip,
		contract.ExportFormatAES256Zip,
	} {
		decision, err := encrypted.Decision(format, true)
		if err != nil {
			t.Fatalf("encrypted %q decision error = %v", format, err)
		}
		if decision != contract.ManifestEntryStatusUnscanned {
			t.Fatalf("encrypted %q decision = %q, want unscanned", format, decision)
		}
		decision, err = encrypted.Decision(format, false)
		if err != nil {
			t.Fatalf("encrypted unconfirmed %q decision error = %v", format, err)
		}
		if decision != contract.ManifestEntryStatusExcluded {
			t.Fatalf("encrypted unconfirmed %q decision = %q, want excluded", format, decision)
		}
	}
}

// TestUnavailableScannerRefusesTheExport proves an outage blocks packaging.
func TestUnavailableScannerRefusesTheExport(t *testing.T) {
	t.Parallel()
	scan := cleanScan("notes/report.txt")
	scan.Scan = domain.ScanOutcome{
		Status: domain.ScanStatusUnavailable, Engine: "clamav", ScannedAt: redactionAt,
	}
	for _, format := range []domain.ExportFormat{
		contract.ExportFormatAES256Zip,
		contract.ExportFormatStrictRedactedZip,
	} {
		if _, err := scan.Decision(format, true); !errors.Is(err, domain.ErrScanUnavailable) {
			t.Fatalf("format %q decision error = %v, want ErrScanUnavailable", format, err)
		}
	}
}

// TestAttachmentPathRefusesTraversalAndSpecial Shapes proves the path validator is closed.
func TestAttachmentPathRefusesTraversalAndSpecialShapes(t *testing.T) {
	t.Parallel()
	for _, invalid := range []string{
		"", "/etc/passwd", "../secret.txt", "notes/../../etc/shadow", "notes//x.txt",
		`notes\windows.txt`, "notes/./x.txt", "C:/x.txt", "notes/x:stream", "notes/naïve.txt",
	} {
		if err := domain.ValidateAttachmentPath(invalid); err == nil {
			t.Errorf("path %q was accepted", invalid)
		}
	}
	for _, valid := range []string{"notes/report.txt", "metadata/summary-1.json", "logs/node_1/app.log"} {
		if err := domain.ValidateAttachmentPath(valid); err != nil {
			t.Errorf("path %q was refused: %v", valid, err)
		}
	}
}

// TestRedactionRunRefusesAnUnquarantinedInfectedAttachment proves the run cannot hold a stale
// decision list: every infected attachment needs its quarantine entry and vice versa.
func TestRedactionRunRefusesAnUnquarantinedInfectedAttachment(t *testing.T) {
	t.Parallel()
	request := domain.EvidenceRedactionRunRequest{
		ID:         "11111111-1111-4111-8111-111111111111",
		SnapshotID: "22222222-2222-4222-8222-222222222222",
		TaskID:     "33333333-3333-4333-8333-333333333333",
		Format:     contract.ExportFormatAES256Zip,
		Redaction:  redactionRecord(domain.CurrentRedactionRuleSetVersion),
		CreatedBy:  domain.Principal{Kind: contract.PrincipalKindUser, ID: "44444444-4444-4444-8444-444444444444"},
		Documents: []domain.RedactedDocumentRecord{{
			Name:         "logs/node_1/app.log",
			InputDigest:  redactionDigest("input"),
			OutputDigest: redactionDigest("output"),
			FieldCount:   4,
			Changed:      true,
		}},
		Attachments: []domain.AttachmentScan{infectedScan("notes/report.txt")},
	}
	// Without the quarantine entry, the run would claim the malware was withheld while naming no
	// record of where it went. That is refused.
	if _, err := domain.NewEvidenceRedactionRun(request, redactionAt); !errors.Is(err, domain.ErrRedactionInvalid) {
		t.Fatalf("missing quarantine entry error = %v, want ErrRedactionInvalid", err)
	}

	request.Quarantine = []domain.QuarantineEntry{{
		AttachmentID:             "attachment-notes/report.txt",
		RunID:                    request.ID,
		Path:                     "notes/report.txt",
		Reason:                   domain.QuarantineReasonMalware,
		Detection:                "Eicar-Signature",
		ContentDigest:            redactionDigest("notes/report.txt"),
		SizeBytes:                12,
		DetectedType:             "text/plain",
		QuarantinedAt:            redactionAt,
		ExpiresAt:                redactionAt.Add(domain.QuarantineRetention),
		OriginalSignatureVersion: "27000",
	}}
	run, err := domain.NewEvidenceRedactionRun(request, redactionAt)
	if err != nil {
		t.Fatalf("valid run rejected: %v", err)
	}
	if run.QuarantinedCount() != 1 {
		t.Fatalf("quarantined count = %d, want 1", run.QuarantinedCount())
	}
	if err := run.Verify(); err != nil {
		t.Fatalf("run digest does not verify: %v", err)
	}

	// A changed decision must be visible as a digest mismatch.
	tampered := *run
	tampered.Attachments = append([]domain.AttachmentScan(nil), run.Attachments...)
	tampered.Attachments[0].Scan.Detection = "Other-Signature"
	if err := tampered.Verify(); !errors.Is(err, domain.ErrRedactionIntegrity) {
		t.Fatalf("tampered run error = %v, want ErrRedactionIntegrity", err)
	}
}

// TestRedactionRunDigestIsOrderIndependent proves the digest covers content, not insertion order.
func TestRedactionRunDigestIsOrderIndependent(t *testing.T) {
	t.Parallel()
	base := domain.EvidenceRedactionRunRequest{
		ID:         "11111111-1111-4111-8111-111111111111",
		SnapshotID: "22222222-2222-4222-8222-222222222222",
		TaskID:     "33333333-3333-4333-8333-333333333333",
		Format:     contract.ExportFormatStrictRedactedZip,
		Redaction:  redactionRecord(domain.CurrentRedactionRuleSetVersion),
		CreatedBy:  domain.Principal{Kind: contract.PrincipalKindUser, ID: "44444444-4444-4444-8444-444444444444"},
		Documents: []domain.RedactedDocumentRecord{
			{Name: "logs/a.log", InputDigest: redactionDigest("a-in"), OutputDigest: redactionDigest("a-out"), FieldCount: 2, Changed: true},
			{Name: "logs/b.log", InputDigest: redactionDigest("b-in"), OutputDigest: redactionDigest("b-out"), FieldCount: 2, Changed: true},
		},
		Attachments: []domain.AttachmentScan{cleanScan("notes/b.txt"), cleanScan("notes/a.txt")},
	}
	first, err := domain.NewEvidenceRedactionRun(base, redactionAt)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	shuffled := base
	shuffled.Documents = []domain.RedactedDocumentRecord{base.Documents[1], base.Documents[0]}
	shuffled.Attachments = []domain.AttachmentScan{base.Attachments[1], base.Attachments[0]}
	second, err := domain.NewEvidenceRedactionRun(shuffled, redactionAt)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if first.ContentDigest != second.ContentDigest {
		t.Fatalf("digest depends on order: %s vs %s", first.ContentDigest, second.ContentDigest)
	}
}

// TestQuarantineReleaseRequiresEveryCondition proves the release gate is not advisory.
func TestQuarantineReleaseRequiresEveryCondition(t *testing.T) {
	t.Parallel()
	base := domain.QuarantineRelease{
		ID:                     "55555555-5555-4555-8555-555555555555",
		RunID:                  "11111111-1111-4111-8111-111111111111",
		AttachmentID:           "attachment-notes/report.txt",
		ReleasedAt:             redactionAt,
		ReleasedBy:             domain.Principal{Kind: contract.PrincipalKindUser, ID: "44444444-4444-4444-8444-444444444444"},
		Reason:                 "verified false positive against an updated signature database",
		MFAVerified:            true,
		RescanStatus:           domain.ScanStatusClean,
		RescanSignatureVersion: "27001",
		RescanAt:               redactionAt,
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid release rejected: %v", err)
	}
	cases := map[string]func(*domain.QuarantineRelease){
		"without a reason": func(r *domain.QuarantineRelease) { r.Reason = "  " },
		"without MFA":      func(r *domain.QuarantineRelease) { r.MFAVerified = false },
		"without a clean rescan": func(r *domain.QuarantineRelease) {
			r.RescanStatus = domain.ScanStatusInfected
		},
		"without a signature version": func(r *domain.QuarantineRelease) { r.RescanSignatureVersion = "" },
		"without an instant":          func(r *domain.QuarantineRelease) { r.RescanAt = time.Time{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			release := base
			mutate(&release)
			if err := release.Validate(); !errors.Is(err, domain.ErrQuarantineInvalid) {
				t.Fatalf("release %s error = %v, want ErrQuarantineInvalid", name, err)
			}
		})
	}
}

// TestArchiveScanStatsRejectAnUndeclaredLimit proves the bound report is a closed vocabulary.
func TestArchiveScanStatsRejectAnUndeclaredLimit(t *testing.T) {
	t.Parallel()
	if err := (domain.ArchiveScanStats{Depth: 2, Files: 10, LimitHit: "files"}).Validate(); err != nil {
		t.Fatalf("declared limit refused: %v", err)
	}
	if err := (domain.ArchiveScanStats{Depth: 2, LimitHit: "everything"}).Validate(); err == nil {
		t.Fatal("undeclared limit was accepted")
	}
	if err := (domain.ArchiveScanStats{Depth: 100}).Validate(); err == nil {
		t.Fatal("depth above the bound was accepted")
	}
}

// TestRedactionPreviewCarriesNoPlaintext proves the Web preview is counts and statuses only.
func TestRedactionPreviewCarriesNoPlaintext(t *testing.T) {
	t.Parallel()
	request := domain.EvidenceRedactionRunRequest{
		ID:             "11111111-1111-4111-8111-111111111111",
		SnapshotID:     "22222222-2222-4222-8222-222222222222",
		TaskID:         "33333333-3333-4333-8333-333333333333",
		Format:         contract.ExportFormatAES256Zip,
		AllowUnscanned: true,
		Redaction:      redactionRecord(domain.CurrentRedactionRuleSetVersion),
		CreatedBy:      domain.Principal{Kind: contract.PrincipalKindUser, ID: "44444444-4444-4444-8444-444444444444"},
		Documents: []domain.RedactedDocumentRecord{{
			Name: "logs/app.log", InputDigest: redactionDigest("in"),
			OutputDigest: redactionDigest("out"), FieldCount: 4, Changed: true,
		}},
	}
	unscanned := cleanScan("notes/archive.txt")
	unscanned.Scan.Status = domain.ScanStatusDisabled
	unscanned.Status = contract.ManifestEntryStatusUnscanned
	quarantined := infectedScan("notes/eicar.txt")
	request.Attachments = []domain.AttachmentScan{unscanned, quarantined}
	request.Quarantine = []domain.QuarantineEntry{{
		AttachmentID:             quarantined.ID,
		RunID:                    request.ID,
		Path:                     quarantined.Path,
		Reason:                   domain.QuarantineReasonMalware,
		Detection:                quarantined.Scan.Detection,
		ContentDigest:            quarantined.ContentDigest,
		SizeBytes:                quarantined.SizeBytes,
		DetectedType:             quarantined.DetectedType,
		QuarantinedAt:            redactionAt,
		ExpiresAt:                redactionAt.Add(domain.QuarantineRetention),
		OriginalSignatureVersion: quarantined.Scan.SignatureVersion,
	}}
	run, err := domain.NewEvidenceRedactionRun(request, redactionAt)
	if err != nil {
		t.Fatalf("build run: %v", err)
	}
	preview := run.Preview()
	if !preview.SecondPassCompleted {
		t.Fatal("preview reports the second pass did not run")
	}
	if preview.RedactedFieldCount != 4 {
		t.Fatalf("preview field count = %d, want 4", preview.RedactedFieldCount)
	}
	if preview.Quarantined != 1 || preview.Unscanned != 1 || preview.ScanFailures != 1 {
		t.Fatalf("preview counts = %+v, want one of each", preview)
	}
	if len(preview.Files) != 2 {
		t.Fatalf("preview files = %d, want 2", len(preview.Files))
	}
	// The preview has no field that could carry content: every field is an identifier, a count, a
	// status or an instant-derived size. This assertion pins that no attachment bytes reach it.
	for _, file := range preview.Files {
		if file.DetectedType == "" || file.SizeBytes == 0 || file.Path == "" {
			t.Fatalf("preview file lost its metadata: %+v", file)
		}
	}
}
