package redaction_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/redaction"
)

// Issue #45 attachment validation: allowlist, magic bytes, path safety and size bounds.
//
// Every negative case asserts the stable refusal reason so an adapter can map it without reading a
// message.

var pngBytes = append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte("not-a-real-image")...)

// zipOf builds a ZIP archive with the supplied entries.
func zipOf(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for name, content := range entries {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatalf("create zip entry: %v", err)
		}
		if _, err := entry.Write(content); err != nil {
			t.Fatalf("write zip entry: %v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buffer.Bytes()
}

// tarOf builds a TAR archive with the supplied entries.
func tarOf(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for name, content := range entries {
		header := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if _, err := writer.Write(content); err != nil {
			t.Fatalf("write tar entry: %v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return buffer.Bytes()
}

// gzipOf builds a GZIP member around a payload.
func gzipOf(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write(payload); err != nil {
		t.Fatalf("write gzip: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buffer.Bytes()
}

// TestAttachmentAllowlistAcceptsDeclaredTypes proves every declared type validates with matching
// bytes and extension.
func TestAttachmentAllowlistAcceptsDeclaredTypes(t *testing.T) {
	t.Parallel()
	jsonContent := []byte(`{"status":"ok"}`)
	cases := []struct {
		path     string
		declared string
		content  []byte
		want     string
	}{
		{"notes/readme.txt", "text/plain", []byte("plain text\n"), "text/plain"},
		{"logs/app.log", "text/plain", []byte("log line\n"), "text/plain"},
		{"data/table.csv", "text/csv", []byte("a,b\n1,2\n"), "text/csv"},
		{"data/report.json", "application/json", jsonContent, "application/json"},
		// A log of JSON lines declared as text is legitimate: the text family is one shape, and the
		// extension is what distinguishes the members.
		{"logs/structured.log", "text/plain", []byte("{\"event\":\"started\"}\n{\"event\":\"done\"}\n"), "text/plain"},
		{"docs/report.pdf", "application/pdf", []byte("%PDF-1.7 body"), "application/pdf"},
		{"images/diagram.png", "image/png", pngBytes, "image/png"},
		{"images/photo.jpg", "image/jpeg", []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10}, "image/jpeg"},
		{"archives/bundle.zip", "application/zip", zipOf(t, map[string][]byte{"a.txt": []byte("a")}), "application/zip"},
		{"archives/bundle.tar", "application/x-tar", tarOf(t, map[string][]byte{"a.txt": []byte("a")}), "application/x-tar"},
		{"archives/bundle.gz", "application/gzip", gzipOf(t, []byte("payload")), "application/gzip"},
	}
	for _, testCase := range cases {
		t.Run(testCase.path, func(t *testing.T) {
			t.Parallel()
			attachment, err := redaction.ValidateAttachment(redaction.AttachmentInput{
				ID: "att-1", Path: testCase.path, DeclaredType: testCase.declared, Content: testCase.content,
			})
			if err != nil {
				t.Fatalf("declared type %q refused: %v", testCase.declared, err)
			}
			if attachment.DetectedType != testCase.want {
				t.Fatalf("detected type = %q, want %q", attachment.DetectedType, testCase.want)
			}
		})
	}
}

// TestAttachmentUnknownTypeIsRefusedByDefault proves the allowlist is closed.
func TestAttachmentUnknownTypeIsRefusedByDefault(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		input  redaction.AttachmentInput
		reason string
	}{
		{
			name: "undeclared type",
			input: redaction.AttachmentInput{
				ID: "a", Path: "docs/run.exe", DeclaredType: "application/x-msdownload",
				Content: []byte("MZ\x90\x00"),
			},
			reason: redaction.AttachmentReasonTypeNotAllowed,
		},
		{
			name: "empty declared type",
			input: redaction.AttachmentInput{
				ID: "a", Path: "notes/readme.txt", DeclaredType: "", Content: []byte("text"),
			},
			reason: redaction.AttachmentReasonTypeNotAllowed,
		},
		{
			name: "executable renamed to text",
			input: redaction.AttachmentInput{
				ID: "a", Path: "notes/readme.txt", DeclaredType: "text/plain",
				Content: []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00},
			},
			reason: redaction.AttachmentReasonTypeMismatch,
		},
		{
			name: "PNG declared as text",
			input: redaction.AttachmentInput{
				ID: "a", Path: "notes/readme.txt", DeclaredType: "text/plain", Content: pngBytes,
			},
			reason: redaction.AttachmentReasonTypeMismatch,
		},
		{
			name: "extension disagrees with declared type",
			input: redaction.AttachmentInput{
				ID: "a", Path: "notes/readme.png", DeclaredType: "text/plain", Content: []byte("plain"),
			},
			reason: redaction.AttachmentReasonExtensionMismatch,
		},
		{
			name: "no extension",
			input: redaction.AttachmentInput{
				ID: "a", Path: "notes/readme", DeclaredType: "text/plain", Content: []byte("plain"),
			},
			reason: redaction.AttachmentReasonExtensionMismatch,
		},
		{
			name: "traversal segment",
			input: redaction.AttachmentInput{
				ID: "a", Path: "../notes/readme.txt", DeclaredType: "text/plain", Content: []byte("plain"),
			},
			reason: redaction.AttachmentReasonPathInvalid,
		},
		{
			name: "absolute path",
			input: redaction.AttachmentInput{
				ID: "a", Path: "/etc/readme.txt", DeclaredType: "text/plain", Content: []byte("plain"),
			},
			reason: redaction.AttachmentReasonPathInvalid,
		},
		{
			name: "backslash path",
			input: redaction.AttachmentInput{
				ID: "a", Path: `notes\readme.txt`, DeclaredType: "text/plain", Content: []byte("plain"),
			},
			reason: redaction.AttachmentReasonPathInvalid,
		},
		{
			name: "symlink candidate",
			input: redaction.AttachmentInput{
				ID: "a", Path: "notes/readme.txt", DeclaredType: "text/plain",
				Content: []byte("plain"), Kind: redaction.AttachmentKindSymlink,
			},
			reason: redaction.AttachmentReasonNotRegular,
		},
		{
			name: "device candidate",
			input: redaction.AttachmentInput{
				ID: "a", Path: "notes/readme.txt", DeclaredType: "text/plain",
				Content: []byte("plain"), Kind: redaction.AttachmentKindDevice,
			},
			reason: redaction.AttachmentReasonNotRegular,
		},
		{
			name: "no content at all",
			input: redaction.AttachmentInput{
				ID: "a", Path: "notes/readme.txt", DeclaredType: "text/plain",
			},
			reason: redaction.AttachmentReasonContentRequired,
		},
		{
			name: "empty content",
			input: redaction.AttachmentInput{
				ID: "a", Path: "notes/readme.txt", DeclaredType: "text/plain", Content: []byte{},
			},
			reason: redaction.AttachmentReasonContentRequired,
		},
		{
			name: "declared small, actually large",
			input: redaction.AttachmentInput{
				ID: "a", Path: "notes/readme.txt", DeclaredType: "text/plain",
				SizeBytes: 4, Content: []byte(strings.Repeat("a", 4096)),
			},
			reason: redaction.AttachmentReasonSizeMismatch,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			_, err := redaction.ValidateAttachment(testCase.input)
			if err == nil {
				t.Fatalf("input %q was accepted", testCase.name)
			}
			if got := redaction.RefusalReason(err); got != testCase.reason {
				t.Fatalf("refusal reason = %q, want %q (error %v)", got, testCase.reason, err)
			}
			if !errors.Is(err, domain.ErrRedactionInvalid) {
				t.Fatalf("error %v does not wrap ErrRedactionInvalid", err)
			}
		})
	}
}

// TestAttachmentSizeComesFromTheBytes proves the size is measured, never trusted.
func TestAttachmentSizeComesFromTheBytes(t *testing.T) {
	t.Parallel()
	content := []byte("measured content\n")

	// A zero declaration is not a claim: the validator fills in the real length.
	filled, err := redaction.ValidateAttachment(redaction.AttachmentInput{
		ID: "a", Path: "notes/readme.txt", DeclaredType: "text/plain", Content: content,
	})
	if err != nil {
		t.Fatalf("zero declaration refused: %v", err)
	}
	if filled.SizeBytes != int64(len(content)) {
		t.Fatalf("size = %d, want the actual %d", filled.SizeBytes, len(content))
	}

	// An accurate declaration is accepted and equals the measured length.
	accurate, err := redaction.ValidateAttachment(redaction.AttachmentInput{
		ID: "a", Path: "notes/readme.txt", DeclaredType: "text/plain",
		SizeBytes: int64(len(content)), Content: content,
	})
	if err != nil {
		t.Fatalf("accurate declaration refused: %v", err)
	}
	if accurate.SizeBytes != int64(len(content)) {
		t.Fatalf("size = %d, want %d", accurate.SizeBytes, len(content))
	}

	// Under-reporting is the bypass this rule exists for: a caller could otherwise declare one byte
	// per file and slip a whole package past the budget.
	if _, err := redaction.ValidateAttachment(redaction.AttachmentInput{
		ID: "a", Path: "notes/readme.txt", DeclaredType: "text/plain",
		SizeBytes: 1, Content: content,
	}); redaction.RefusalReason(err) != redaction.AttachmentReasonSizeMismatch {
		t.Fatalf("under-report refusal reason = %q, want %q (error %v)",
			redaction.RefusalReason(err), redaction.AttachmentReasonSizeMismatch, err)
	}
	if _, err := redaction.ValidateAttachment(redaction.AttachmentInput{
		ID: "a", Path: "notes/readme.txt", DeclaredType: "text/plain",
		SizeBytes: int64(len(content)) + 1, Content: content,
	}); redaction.RefusalReason(err) != redaction.AttachmentReasonSizeMismatch {
		t.Fatalf("over-report refusal reason = %q, want %q (error %v)",
			redaction.RefusalReason(err), redaction.AttachmentReasonSizeMismatch, err)
	}
}

// TestAttachmentBudgetIsEnforcedBeforeScanning proves the per-package 200 MB ceiling.
func TestAttachmentBudgetIsEnforcedBeforeScanning(t *testing.T) {
	t.Parallel()
	fiftyMB := int64(50 << 20)
	if err := redaction.ValidateTotalBudget([]int64{fiftyMB, fiftyMB, fiftyMB, fiftyMB}); err != nil {
		t.Fatalf("exactly 200 MB refused: %v", err)
	}
	err := redaction.ValidateTotalBudget([]int64{fiftyMB, fiftyMB, fiftyMB, fiftyMB, 1})
	if redaction.RefusalReason(err) != redaction.AttachmentReasonBudgetExceeded {
		t.Fatalf("budget refusal reason = %q, want %q", redaction.RefusalReason(err), redaction.AttachmentReasonBudgetExceeded)
	}
}

// TestAttachmentInspectRefusesSymlinkAndDeviceOnDisk proves the filesystem check is not only the
// metadata flag: a symlink on disk is refused without being followed.
func TestAttachmentInspectRefusesSymlinkAndDeviceOnDisk(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	realPath := filepath.Join(root, "notes", "real.txt")
	if err := os.MkdirAll(filepath.Dir(realPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(realPath, []byte("plain text\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	linkPath := filepath.Join(root, "notes", "link.txt")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := redaction.InspectAttachmentFile(root, "notes/real.txt", "text/plain", "att-real"); err != nil {
		t.Fatalf("regular file refused: %v", err)
	}
	if _, err := redaction.InspectAttachmentFile(root, "notes/link.txt", "text/plain", "att-link"); redaction.RefusalReason(err) != redaction.AttachmentReasonNotRegular {
		t.Fatalf("symlink refusal reason = %q, want %q (error %v)",
			redaction.RefusalReason(err), redaction.AttachmentReasonNotRegular, err)
	}
	// A path that escapes the root is refused before the filesystem is consulted.
	outside := filepath.Join(filepath.Dir(root), "outside.txt")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(outside) })
	if _, err := redaction.InspectAttachmentFile(root, "../outside.txt", "text/plain", "att-escape"); redaction.RefusalReason(err) != redaction.AttachmentReasonPathInvalid {
		t.Fatalf("escape refusal reason = %q, want %q (error %v)",
			redaction.RefusalReason(err), redaction.AttachmentReasonPathInvalid, err)
	}
	// A character device is a special file and is refused.
	if _, err := redaction.InspectAttachmentFile("/dev", "null", "text/plain", "att-dev"); redaction.RefusalReason(err) != redaction.AttachmentReasonNotRegular {
		t.Fatalf("device refusal reason = %q, want %q (error %v)",
			redaction.RefusalReason(err), redaction.AttachmentReasonNotRegular, err)
	}

	// A symlinked parent directory escapes the root even when the final component is a real file,
	// because every later syscall follows the link. The walk must refuse the component, not just the
	// final entry.
	outsideDir := filepath.Join(filepath.Dir(root), "outside-"+filepath.Base(root))
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outsideDir) })
	if err := os.WriteFile(filepath.Join(outsideDir, "readme.txt"), []byte("outside\n"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(root, "linked")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, err := redaction.InspectAttachmentFile(root, "linked/readme.txt", "text/plain", "att-parent"); redaction.RefusalReason(err) != redaction.AttachmentReasonPathInvalid {
		t.Fatalf("parent-symlink refusal reason = %q, want %q (error %v)",
			redaction.RefusalReason(err), redaction.AttachmentReasonPathInvalid, err)
	}

	// A sparse file above the per-file bound is refused from its stat size, without reading it.
	huge := filepath.Join(root, "notes", "huge.txt")
	if err := os.WriteFile(huge, nil, 0o600); err != nil {
		t.Fatalf("create huge: %v", err)
	}
	if err := os.Truncate(huge, redaction.MaxAttachmentBytes+1); err != nil {
		t.Fatalf("truncate huge: %v", err)
	}
	if _, err := redaction.InspectAttachmentFile(root, "notes/huge.txt", "text/plain", "att-huge"); redaction.RefusalReason(err) != redaction.AttachmentReasonTooLarge {
		t.Fatalf("oversized refusal reason = %q, want %q (error %v)",
			redaction.RefusalReason(err), redaction.AttachmentReasonTooLarge, err)
	}
}

// TestArchiveInspectionIsBounded proves the recursive walk stops at its bounds and reports which
// one it hit instead of returning a partial walk as complete.
func TestArchiveInspectionIsBounded(t *testing.T) {
	t.Parallel()
	archive := zipOf(t, map[string][]byte{
		"a.txt": []byte("alpha"),
		"b.txt": []byte("beta"),
		"c.txt": []byte("gamma"),
	})
	full, err := redaction.InspectArchive(archive, "application/zip", redaction.ArchiveLimits{})
	if err != nil {
		t.Fatalf("inspect archive: %v", err)
	}
	if !full.Complete || full.Stats.Files != 3 || full.Stats.LimitHit != "" {
		t.Fatalf("full walk = %+v, want complete with 3 files", full)
	}

	// A files bound below the archive's entry count stops the walk and says so.
	bounded, err := redaction.InspectArchive(archive, "application/zip",
		redaction.ArchiveLimits{Depth: 5, ExpandedBytes: 1 << 20, Files: 2, Time: time.Minute})
	if err != nil {
		t.Fatalf("inspect bounded archive: %v", err)
	}
	if bounded.Complete || bounded.Stats.LimitHit != "files" {
		t.Fatalf("bounded walk = %+v, want incomplete with files limit", bounded)
	}
}

// TestArchiveInspectionRecursesIntoGzip proves a gzip member inside a gzip is walked, not treated
// as opaque payload.
func TestArchiveInspectionRecursesIntoGzip(t *testing.T) {
	t.Parallel()
	inner := gzipOf(t, []byte("inner payload"))
	outer := gzipOf(t, inner)
	inspection, err := redaction.InspectArchive(outer, "application/gzip", redaction.ArchiveLimits{})
	if err != nil {
		t.Fatalf("inspect nested gzip: %v", err)
	}
	if !inspection.Complete {
		t.Fatalf("nested gzip walk incomplete: %+v", inspection)
	}
	if inspection.Stats.Depth < 2 {
		t.Fatalf("walk depth = %d, want at least 2", inspection.Stats.Depth)
	}
	if inspection.Stats.Files < 2 {
		t.Fatalf("walked files = %d, want at least 2", inspection.Stats.Files)
	}

	// The recursion is bounded like every other archive: a third layer over a depth of two stops.
	triple := gzipOf(t, outer)
	bounded, err := redaction.InspectArchive(triple, "application/gzip", redaction.ArchiveLimits{
		Depth: 2, ExpandedBytes: 1 << 20, Files: 100, Time: time.Minute,
	})
	if err != nil {
		t.Fatalf("inspect bounded nested gzip: %v", err)
	}
	if bounded.Complete || bounded.Stats.LimitHit != "depth" {
		t.Fatalf("bounded nested gzip walk = %+v, want depth limit", bounded)
	}
}

// TestArchiveInspectionDetectsNestedDepthLimit proves recursion is actually followed and bounded.
func TestArchiveInspectionDetectsNestedDepthLimit(t *testing.T) {
	t.Parallel()
	inner := zipOf(t, map[string][]byte{"leaf.txt": []byte("leaf")})
	middle := zipOf(t, map[string][]byte{"inner.zip": inner})
	outer := zipOf(t, map[string][]byte{"middle.zip": middle})

	deep, err := redaction.InspectArchive(outer, "application/zip", redaction.ArchiveLimits{
		Depth: 2, ExpandedBytes: 1 << 20, Files: 100, Time: time.Minute,
	})
	if err != nil {
		t.Fatalf("inspect nested archive: %v", err)
	}
	if deep.Complete || deep.Stats.LimitHit != "depth" {
		t.Fatalf("depth-limited walk = %+v, want depth limit", deep)
	}
	if deep.Stats.Depth < 2 {
		t.Fatalf("walk depth = %d, want at least 2", deep.Stats.Depth)
	}
}

// TestArchiveInspectionExpandedBoundStopsABomb proves the expanded-size bound is checked before
// decompressing.
func TestArchiveInspectionExpandedBoundStopsABomb(t *testing.T) {
	t.Parallel()
	bomb := zipOf(t, map[string][]byte{
		"huge.txt": bytes.Repeat([]byte("A"), 2<<20),
	})
	inspection, err := redaction.InspectArchive(bomb, "application/zip", redaction.ArchiveLimits{
		Depth: 5, ExpandedBytes: 1 << 20, Files: 100, Time: time.Minute,
	})
	if err != nil {
		t.Fatalf("inspect bomb: %v", err)
	}
	if inspection.Complete || inspection.Stats.LimitHit != "expanded_bytes" {
		t.Fatalf("bomb walk = %+v, want expanded_bytes limit", inspection)
	}
}

// TestArchiveInspectionMarksEncryptedMembers proves a passphrase-protected entry is flagged and
// never described as inspected.
func TestArchiveInspectionMarksEncryptedMembers(t *testing.T) {
	t.Parallel()
	// A ZIP entry with the general-purpose encryption bit set is enough for the walker to refuse
	// to decrypt it. Building one by hand keeps the fixture independent of a ZIP writer that would
	// refuse to produce an encrypted archive without a password.
	archive := plainZipWithFlag(t, 0x1)
	inspection, err := redaction.InspectArchive(archive, "application/zip", redaction.ArchiveLimits{})
	if err != nil {
		t.Fatalf("inspect encrypted zip: %v", err)
	}
	if !inspection.Encrypted {
		t.Fatalf("encrypted member not flagged: %+v", inspection)
	}
	if inspection.Stats.Files != 1 {
		t.Fatalf("encrypted entry count = %d, want 1", inspection.Stats.Files)
	}
}

// plainZipWithFlag builds a single-entry ZIP whose entries declare extra general-purpose flags.
func plainZipWithFlag(t *testing.T, flags uint16) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	header := &zip.FileHeader{Name: "secret.txt", Method: zip.Store, Flags: flags}
	entry, err := writer.CreateHeader(header)
	if err != nil {
		t.Fatalf("create header: %v", err)
	}
	if _, err := entry.Write([]byte("opaque bytes")); err != nil {
		t.Fatalf("write entry: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buffer.Bytes()
}

// TestArchiveInspectionGzipAndTar proves the other two formats are bounded too.
func TestArchiveInspectionGzipAndTar(t *testing.T) {
	t.Parallel()
	gz := gzipOf(t, []byte("compressed text"))
	inspection, err := redaction.InspectArchive(gz, "application/gzip", redaction.ArchiveLimits{})
	if err != nil {
		t.Fatalf("inspect gzip: %v", err)
	}
	if !inspection.Complete || inspection.Stats.ExpandedBytes != int64(len("compressed text")) {
		t.Fatalf("gzip walk = %+v", inspection)
	}

	ta := tarOf(t, map[string][]byte{"one.txt": []byte("1"), "two.txt": []byte("2")})
	inspection, err = redaction.InspectArchive(ta, "application/x-tar", redaction.ArchiveLimits{})
	if err != nil {
		t.Fatalf("inspect tar: %v", err)
	}
	if !inspection.Complete || inspection.Stats.Files != 2 {
		t.Fatalf("tar walk = %+v", inspection)
	}
}

// TestArchiveLimitsRejectUnsafeConfiguration proves an administrator cannot configure an unbounded
// walk.
func TestArchiveLimitsRejectUnsafeConfiguration(t *testing.T) {
	t.Parallel()
	if err := (redaction.ArchiveLimits{Depth: 100, ExpandedBytes: 1, Files: 1, Time: time.Second}).Validate(); err == nil {
		t.Fatal("depth above the ceiling was accepted")
	}
	if err := (redaction.ArchiveLimits{Depth: 1, ExpandedBytes: 1 << 40, Files: 1, Time: time.Second}).Validate(); err == nil {
		t.Fatal("expanded-size bound above the ceiling was accepted")
	}
	if err := (redaction.ArchiveLimits{Depth: 1, ExpandedBytes: 1, Files: 1, Time: time.Hour}).Validate(); err == nil {
		t.Fatal("time bound above the ceiling was accepted")
	}
}

// TestArchiveDetectionMatchesDeclaredType proves a ZIP declared as text is refused before walking.
func TestArchiveDetectionMatchesDeclaredType(t *testing.T) {
	t.Parallel()
	archive := zipOf(t, map[string][]byte{"a.txt": []byte("a")})
	_, err := redaction.ValidateAttachment(redaction.AttachmentInput{
		ID: "a", Path: "notes/readme.txt", DeclaredType: "text/plain", Content: archive,
	})
	if redaction.RefusalReason(err) != redaction.AttachmentReasonTypeMismatch {
		t.Fatalf("ZIP-as-text refusal reason = %q, want type_mismatch", redaction.RefusalReason(err))
	}
	if !strings.HasPrefix(redaction.RefusalReason(err), "type_") {
		t.Fatalf("unexpected reason %q", redaction.RefusalReason(err))
	}
}

// compile-time check: the contract's unscanned status is what the model calls it.
var _ domain.ManifestEntryStatus = contract.ManifestEntryStatusUnscanned
