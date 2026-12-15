package evidencepkg

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestPasswordHasTheDeclaredShape proves the generated passphrase is 32 Base64URL characters
// carrying 192 bits, and that a malformed one is refused before any archive is written.
func TestPasswordHasTheDeclaredShape(t *testing.T) {
	first, err := NewPassword()
	if err != nil {
		t.Fatalf("generate passphrase: %v", err)
	}
	second, err := NewPassword()
	if err != nil {
		t.Fatalf("generate second passphrase: %v", err)
	}
	if first == second {
		t.Fatalf("two generated passphrases are identical")
	}
	if len(first) != PasswordCharacters {
		t.Fatalf("passphrase is %d characters, want %d", len(first), PasswordCharacters)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(first)
	if err != nil {
		t.Fatalf("passphrase is not Base64URL: %v", err)
	}
	if len(decoded) != 24 {
		t.Fatalf("passphrase carries %d bytes, want 24 (192 bits)", len(decoded))
	}
	for _, invalid := range []string{"", "short", strings.Repeat("a", PasswordCharacters+1),
		"+" + strings.Repeat("a", PasswordCharacters-1)} {
		if err := ValidatePassword(invalid); err == nil {
			t.Fatalf("passphrase %q was accepted", invalid)
		} else if !errors.Is(err, ErrPassword) {
			t.Fatalf("error %v is not a passphrase failure", err)
		}
	}
	if err := ValidatePassword(first); err != nil {
		t.Fatalf("a generated passphrase was refused: %v", err)
	}
}

// TestWinZipAESRoundTrip covers the AES entry layout directly, including the two independent
// checks: the passphrase verifier and the authentication code.
func TestWinZipAESRoundTrip(t *testing.T) {
	passphrase := validPassphrase(t)
	plain := []byte("the quick brown fox jumps over the lazy dog")
	stored, err := sealAES256(plain, passphrase)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if len(stored) != aesSaltBytes+aesVerifierBytes+len(plain)+aesAuthCodeBytes {
		t.Fatalf("sealed length is %d", len(stored))
	}
	opened, err := openAES256(stored, passphrase)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(opened, plain) {
		t.Fatalf("round trip changed the payload")
	}
	other := validPassphrase(t)
	if _, err := openAES256(stored, other); !errors.Is(err, ErrPassword) {
		t.Fatalf("a wrong passphrase did not report ErrPassword: %v", err)
	}
	tampered := append([]byte(nil), stored...)
	tampered[aesSaltBytes+aesVerifierBytes+1] ^= 0xff
	if _, err := openAES256(tampered, passphrase); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("a tampered ciphertext did not report an integrity failure: %v", err)
	}
}

// TestEntryNamesUseStableIDsUTCAndType proves an entry is named from stable facts only.
//
// The baseline requires stable-ID/UTC/type filenames; a caller-supplied path must never decide
// where a file lands or which characters its name carries.
func TestEntryNamesUseStableIDsUTCAndType(t *testing.T) {
	node := testNodeID
	modified := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name       string
		sourcePath string
		nodeID     *domain.NodeID
		stableID   string
		detected   string
		want       string
		wantErr    bool
	}{
		{
			name:       "resource id and node grouping",
			sourcePath: "logs/" + testNodeID + "/app.log",
			nodeID:     &node,
			stableID:   testResourceID,
			detected:   "text/plain",
			want:       "logs/" + testNodeID + "/" + testResourceID + "-20261214T120000Z-text.txt",
		},
		{
			name:       "a flat source path is grouped under the node identity",
			sourcePath: "logs/app.log",
			nodeID:     &node,
			stableID:   testResourceID,
			detected:   "text/plain",
			want:       "logs/" + testNodeID + "/" + testResourceID + "-20261214T120000Z-text.txt",
		},
		{
			name:       "the stable id falls back to a sanitized source name",
			sourcePath: "metadata/task.json",
			detected:   "application/json",
			want:       "metadata/task-20261214T120000Z-json.json",
		},
		{
			name:       "an mixed-case source name is reduced to a safe segment",
			sourcePath: "metadata/My_File.v2.txt",
			detected:   "text/plain",
			want:       "metadata/my-file-v2-20261214T120000Z-text.txt",
		},
		{name: "a grouped directory without a node is refused", sourcePath: "logs/app.log", wantErr: true},
		{name: "an unknown directory is refused", sourcePath: "notes/app.log", wantErr: true},
		{name: "traversal is refused", sourcePath: "../logs/app.log", wantErr: true},
	}
	for _, testCase := range cases {
		got, err := entryName(testCase.sourcePath, testCase.nodeID, testCase.stableID,
			modified, testCase.detected)
		if testCase.wantErr {
			if err == nil {
				t.Fatalf("%s: entryName(%q) returned %q, want a refusal", testCase.name, testCase.sourcePath, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: entryName(%q): %v", testCase.name, testCase.sourcePath, err)
		}
		if got != testCase.want {
			t.Fatalf("%s: entryName(%q) = %q, want %q", testCase.name, testCase.sourcePath, got, testCase.want)
		}
		if strings.Contains(got, "app.log") || strings.Contains(got, " ") {
			t.Fatalf("%s: entry name %q still carries caller-controlled text", testCase.name, got)
		}
	}
	// The sanitizer itself never lets a separator, a dot segment or a space through, even when it
	// is asked directly rather than through a validated path.
	if got := sanitizeID("My File (1)/../etc"); got != "my-file-1-etc" {
		t.Fatalf("sanitizeID returned %q", got)
	}
	if got := sanitizeID("..."); got != "" {
		t.Fatalf("sanitizeID returned %q for a dot-only name", got)
	}
}

// TestManifestRejectsAnIncompleteCore proves the manifest refuses to describe a partial package.
func TestManifestRejectsAnIncompleteCore(t *testing.T) {
	manifest := Manifest{
		SchemaVersion:   ManifestSchemaVersion,
		ExporterVersion: DefaultExporterVersion,
		ExportID:        testExportID,
		Format:          string(contract.ExportFormatStrictRedactedZip),
		GeneratedAt:     testNow,
		CutoffAt:        testNow.Add(-1),
		Scope:           []ScopeEntry{{Type: "instance"}},
		Core: CoreEvidence{
			TaskID:        "task-1",
			AuditEventIDs: []string{"audit-1"},
			Complete:      false,
		},
		Redaction: RedactionSummary{
			Profile:             string(contract.RedactionProfileStrict),
			RuleSetVersion:      domain.CurrentRedactionRuleSetVersion,
			SecondPassCompleted: true,
		},
		Package: PackageIntegrity{
			PayloadSHA256:          strings.Repeat("a", 64),
			SizeBytes:              1,
			SidecarSHA256Available: true,
			DigestScope:            DigestScopePackagePayload,
		},
		Readme: ReadmeMetadata{ContainsObjectiveFactsOnly: true, Encoding: "utf-8"},
	}
	if err := manifest.Validate(); err == nil {
		t.Fatalf("an incomplete core was accepted")
	}
	manifest.Core.Complete = true
	if err := manifest.Validate(); err != nil {
		t.Fatalf("a complete manifest was refused: %v", err)
	}
}

// TestExternalExtractorOpensTheAES256Package proves interoperability with a real ZIP tool rather
// than only with this package's reader. The CI job installs p7zip-full and sets
// FLEETOPS_REQUIRE_EXTERNAL_EXTRACTOR=1, so a missing tool is a failure there and a skip on a
// developer machine that has neither 7z nor unzip.
func TestExternalExtractorOpensTheAES256Package(t *testing.T) {
	packaged, passphrase := buildAES(t)
	directory := t.TempDir()
	archivePath := filepath.Join(directory, packaged.ArchiveName)
	if err := os.WriteFile(archivePath, packaged.Data, 0o600); err != nil {
		t.Fatalf("write archive: %v", err)
	}
	output := filepath.Join(directory, "extracted")
	if err := os.MkdirAll(output, 0o700); err != nil {
		t.Fatalf("create output: %v", err)
	}

	required := os.Getenv("FLEETOPS_REQUIRE_EXTERNAL_EXTRACTOR") == "1"
	var command *exec.Cmd
	switch {
	case hasExecutable("7z"):
		command = exec.Command("7z", "x", "-p"+passphrase, "-o"+output, archivePath)
	case hasExecutable("unzip") && required:
		command = exec.Command("unzip", "-P", passphrase, "-o", archivePath, "-d", output)
	case required:
		t.Fatalf("FLEETOPS_REQUIRE_EXTERNAL_EXTRACTOR is set but no 7z or unzip is on PATH")
	default:
		// The dedicated `zip` CI job installs the extractor and requires this test; elsewhere a
		// machine without one skips rather than failing an unrelated build.
		t.Skip("no external ZIP extractor on PATH")
	}
	if combined, err := command.CombinedOutput(); err != nil {
		t.Fatalf("external extractor failed: %v\n%s", err, combined)
	}
	readme, err := os.ReadFile(filepath.Join(output, ReadmeName))
	if err != nil {
		t.Fatalf("read extracted README: %v", err)
	}
	if !bytes.Contains(readme, []byte("FleetOps evidence package")) {
		t.Fatalf("extracted README does not carry the objective header")
	}
	if _, err := os.Stat(filepath.Join(output, ManifestName)); err != nil {
		t.Fatalf("extracted package has no manifest: %v", err)
	}
}

// hasExecutable reports whether a tool is on PATH.
func hasExecutable(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// TestRandomSourceIsAvailable guards the assumption the passphrase generator makes.
func TestRandomSourceIsAvailable(t *testing.T) {
	buffer := make([]byte, 8)
	if _, err := rand.Read(buffer); err != nil {
		t.Fatalf("crypto/rand is unavailable: %v", err)
	}
}
