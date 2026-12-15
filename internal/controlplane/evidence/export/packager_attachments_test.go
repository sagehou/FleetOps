package export

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestBundlePackagerCarriesDocumentsAttachmentsAndQ294Archive proves the durable worker's package
// contains the #45 derived document and admitted attachment bytes, excludes an ordinary unscanned
// attachment, and carries a confirmed passphrase-protected archive unchanged as Unscanned.
func TestBundlePackagerCarriesDocumentsAttachmentsAndQ294Archive(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	cleanContent := []byte("clean attachment")
	archiveContent := []byte("opaque passphrase-protected archive bytes")
	ordinaryContent := []byte("ordinary unscanned binary")
	staged := []appAttachment{
		{Path: "resources/node/clean.txt", DeclaredType: "text/plain", Content: cleanContent},
		{Path: "resources/node/sealed.zip", DeclaredType: "application/zip", Content: archiveContent},
		{Path: "resources/node/opaque.bin", DeclaredType: "text/plain", Content: ordinaryContent},
	}
	attachments := []domain.AttachmentScan{
		{ID: "a-0001", Path: "resources/node/clean.txt", DeclaredType: "text/plain", DetectedType: "text/plain", SizeBytes: int64(len(cleanContent)), ContentDigest: digestBytes(cleanContent), Status: contract.ManifestEntryStatusIncluded, Scan: domain.ScanOutcome{Status: domain.ScanStatusClean, Engine: "test", SignatureVersion: "test-v1", ScannedAt: now}},
		{ID: "a-0002", Path: "resources/node/sealed.zip", DeclaredType: "application/zip", DetectedType: "application/zip", SizeBytes: int64(len(archiveContent)), ContentDigest: digestBytes(archiveContent), Status: contract.ManifestEntryStatusUnscanned, Scan: domain.ScanOutcome{Status: domain.ScanStatusUnscanned, Engine: "none", ScannedAt: now, Archive: &domain.ArchiveScanStats{Depth: 1, Files: 1, Encrypted: true}}},
		{ID: "a-0003", Path: "resources/node/opaque.bin", DeclaredType: "text/plain", DetectedType: "text/plain", SizeBytes: int64(len(ordinaryContent)), ContentDigest: digestBytes(ordinaryContent), Status: contract.ManifestEntryStatusExcluded, Scan: domain.ScanOutcome{Status: domain.ScanStatusUnscanned, Engine: "none", ScannedAt: now}},
	}
	run := domain.EvidenceRedactionRun{ID: "run-1", AllowUnscanned: true, Attachments: attachments}
	accepted, err := acceptedAttachments(staged, run)
	if err != nil {
		t.Fatalf("accepted attachments: %v", err)
	}
	if len(accepted) != 2 {
		t.Fatalf("accepted attachments = %+v, want the clean and confirmed archive only", accepted)
	}

	export := domain.Export{ID: "11111111-1111-4111-8111-111111111111", Format: contract.ExportFormatStrictRedactedZip, CutoffAt: now.Add(-time.Hour), Redaction: domain.RedactionRecord{Profile: contract.RedactionProfileStrict}}
	snapshot := domain.EvidenceSnapshot{ID: "22222222-2222-4222-8222-222222222222", TaskID: "task-1", AuditChain: domain.AuditChainPosition{FirstSequence: 1, LastSequence: 1, EventCount: 1}}
	document := domain.EvidenceDocument{Name: "logs/node/app.log", Content: []byte("derived log bytes"), Metadata: domain.AttachmentMetadata{Name: "app.log", SizeBytes: int64(len("derived log bytes"))}}
	packager := NewBundlePackager(1 << 20)
	packaged, err := packager.Build(context.Background(), PackageRequest{Export: export, Snapshot: snapshot, Run: run, Documents: []domain.EvidenceDocument{document}, Attachments: accepted, GeneratedAt: now})
	if err != nil {
		t.Fatalf("build package: %v", err)
	}
	archive, err := zip.NewReader(bytes.NewReader(packaged.Content), int64(len(packaged.Content)))
	if err != nil {
		t.Fatalf("read package: %v", err)
	}
	entries := make(map[string][]byte, len(archive.File))
	for _, file := range archive.File {
		reader, err := file.Open()
		if err != nil {
			t.Fatalf("open %s: %v", file.Name, err)
		}
		content, err := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil {
			t.Fatalf("read %s: %v", file.Name, err)
		}
		entries[file.Name] = content
	}
	if !bytes.Equal(entries[document.Name], document.Content) {
		t.Fatalf("derived document bytes were not packaged: %q", entries[document.Name])
	}
	if !bytes.Equal(entries["resources/node/clean.txt"], cleanContent) {
		t.Fatalf("clean attachment bytes were not packaged: %q", entries["resources/node/clean.txt"])
	}
	if !bytes.Equal(entries["resources/node/sealed.zip"], archiveContent) {
		t.Fatalf("confirmed encrypted archive bytes changed: %q", entries["resources/node/sealed.zip"])
	}
	if _, present := entries["resources/node/opaque.bin"]; present {
		t.Fatal("an ordinary unscanned attachment entered the package")
	}
	status := ""
	for _, file := range packaged.Manifest.Files {
		if file.Path == "resources/node/sealed.zip" {
			status = string(file.Status)
		}
	}
	if status != string(contract.ManifestEntryStatusUnscanned) {
		t.Fatalf("encrypted archive manifest status = %q, want unscanned", status)
	}
	foundGap := false
	for _, gap := range packaged.Manifest.MissingEvidence {
		if gap.Source == "attachment:a-0003" && gap.Reason == "excluded_by_policy" {
			foundGap = true
		}
	}
	if !foundGap {
		t.Fatalf("ordinary unscanned attachment was not recorded as missing evidence: %+v", packaged.Manifest.MissingEvidence)
	}
}
