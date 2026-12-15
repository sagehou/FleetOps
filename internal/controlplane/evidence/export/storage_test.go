package export

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestExportStorageCreatesPrivateDirectories proves a pre-created directory is tightened to 0700.
func TestExportStorageCreatesPrivateDirectories(t *testing.T) {
	root := filepath.Join(t.TempDir(), "exports")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("pre-create root: %v", err)
	}
	storage, err := newArtifactStorage(root, 1<<20)
	if err != nil {
		t.Fatalf("build storage: %v", err)
	}
	for _, path := range []string{storage.root, storage.artifacts, storage.staging} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode = %o, want 700", path, info.Mode().Perm())
		}
	}
}

// TestExportStagingVerifiesDigestsAndPermissions proves staging is private and tamper-evident.
func TestExportStagingVerifiesDigestsAndPermissions(t *testing.T) {
	root := t.TempDir()
	storage, err := newArtifactStorage(root, 1<<20)
	if err != nil {
		t.Fatalf("build storage: %v", err)
	}
	exportID := "11111111-1111-4111-8111-111111111111"
	documents := []domain.EvidenceDocument{{
		Name: "logs/node/app.log", Content: []byte("hello"),
		Metadata: domain.AttachmentMetadata{Name: "app.log", SizeBytes: 5},
	}}
	pass := domain.RedactionPass{
		Stage: domain.RedactionStageCollection, RuleSetVersion: domain.CurrentRedactionRuleSetVersion,
		Profile: contract.RedactionProfileStandard, At: time.Now().UTC(),
		CategoryCounts: map[domain.RedactionCategory]int{},
	}
	if _, err := storage.Stage(exportID, "22222222-2222-4222-8222-222222222222",
		contract.ExportFormatStrictRedactedZip, contract.RedactionProfileStandard, false,
		pass, documents, nil, time.Now().UTC()); err != nil {
		t.Fatalf("stage: %v", err)
	}
	stagingDir := filepath.Join(storage.staging, exportID)
	info, err := os.Stat(stagingDir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("staging dir = %v/%v", info, err)
	}
	file, err := os.Stat(filepath.Join(stagingDir, "d-0001.bin"))
	if err != nil || file.Mode().Perm() != 0o600 {
		t.Fatalf("staged file = %v/%v", file, err)
	}
	loaded, err := storage.LoadStaging(exportID)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(loaded.Documents) != 1 || string(loaded.Documents[0].Content) != "hello" {
		t.Fatalf("loaded documents = %+v", loaded.Documents)
	}
	if err := os.WriteFile(filepath.Join(stagingDir, "d-0001.bin"), []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if _, err := storage.LoadStaging(exportID); !errors.Is(err, ErrArtifactIntegrity) {
		t.Fatalf("tampered staging = %v, want ErrArtifactIntegrity", err)
	}
}

// TestExportStorageRefusesPathEscape proves a key can never leave the artifact directory.
func TestExportStorageRefusesPathEscape(t *testing.T) {
	root := t.TempDir()
	storage, err := newArtifactStorage(root, 1<<20)
	if err != nil {
		t.Fatalf("build storage: %v", err)
	}
	for _, key := range []string{"../escape.zip", "a/b.zip", "/etc/passwd.zip", "not-a.zip"} {
		if _, err := storage.artifactPath(key); !errors.Is(err, ErrUnsafeStorage) {
			t.Fatalf("key %q = %v, want ErrUnsafeStorage", key, err)
		}
	}
}

// TestBundlePackagerIsDeterministicAndRejectsAES proves digest stability and format honesty.
func TestBundlePackagerIsDeterministicAndRejectsAES(t *testing.T) {
	packager := NewBundlePackager(1 << 20)
	snapshot := domain.EvidenceSnapshot{
		ID: "22222222-2222-4222-8222-222222222222", TaskID: "task-1",
		CutoffAt:   time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC),
		AuditChain: domain.AuditChainPosition{FirstSequence: 1, LastSequence: 2, EventCount: 2},
	}
	export, err := domain.NewExport("11111111-1111-4111-8111-111111111111",
		contract.ExportFormatStrictRedactedZip, []domain.ResourceScope{
			{Type: contract.ScopeTypeNode, ID: "node-1"},
		}, snapshot.CutoffAt, domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-1"},
		snapshot.CutoffAt)
	if err != nil {
		t.Fatalf("build export: %v", err)
	}
	run := domain.EvidenceRedactionRun{
		ID: "run-1",
		Redaction: domain.EvidenceRedaction{
			RuleSetVersion: domain.CurrentRedactionRuleSetVersion,
			Profile:        contract.RedactionProfileStandard,
			Passes: []domain.RedactionPass{
				{Stage: domain.RedactionStageCollection, RuleSetVersion: domain.CurrentRedactionRuleSetVersion,
					Profile: contract.RedactionProfileStandard, CategoryCounts: map[domain.RedactionCategory]int{},
					At: snapshot.CutoffAt},
				{Stage: domain.RedactionStageExport, RuleSetVersion: domain.CurrentRedactionRuleSetVersion,
					Profile: contract.RedactionProfileStandard, CategoryCounts: map[domain.RedactionCategory]int{},
					At: snapshot.CutoffAt},
			},
		},
	}
	request := PackageRequest{
		Export: *export, Snapshot: snapshot, Run: run,
		Documents: []domain.EvidenceDocument{{
			Name: "logs/node/app.log", Content: []byte("hello"),
			Metadata: domain.AttachmentMetadata{Name: "app.log", SizeBytes: 5},
		}},
		GeneratedAt: snapshot.CutoffAt,
	}
	first, err := packager.Build(context.Background(), request)
	if err != nil {
		t.Fatalf("build first: %v", err)
	}
	second, err := packager.Build(context.Background(), request)
	if err != nil {
		t.Fatalf("build second: %v", err)
	}
	if first.SHA256 != second.SHA256 || first.SizeBytes != second.SizeBytes {
		t.Fatalf("packager is not deterministic: %s != %s", first.SHA256, second.SHA256)
	}
	if first.Manifest.Integrity.SHA256 != first.SHA256 {
		t.Fatalf("manifest digest = %s, package = %s", first.Manifest.Integrity.SHA256, first.SHA256)
	}
	request.Export.Format = contract.ExportFormatAES256Zip
	if _, err := packager.Build(context.Background(), request); !errors.Is(err, ErrPackagingUnavailable) {
		t.Fatalf("AES build = %v, want ErrPackagingUnavailable", err)
	}
	request.Export.Format = contract.ExportFormatStrictRedactedZip
	request.Documents[0].Name = "../escape"
	if _, err := packager.Build(context.Background(), request); err == nil {
		t.Fatal("packager accepted a traversal path")
	}
}
