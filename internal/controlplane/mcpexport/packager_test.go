package mcpexport

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/evidencepkg"
	"github.com/sagehou/FleetOps/internal/redaction"
)

// TestSnapshotPackagerBuildsStrictZipWithWholeFileDigest proves the default packager consumes the
// #44 snapshot and #45 run and produces a real strict-redacted ordinary ZIP with the complete-file
// SHA-256 and sidecar, not an AES archive and not per-file hashes.
func TestSnapshotPackagerBuildsStrictZipWithWholeFileDigest(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	clock := &fixedClock{now: now}
	snapshot := packagerTestSnapshot(t, now)
	packager := &SnapshotPackager{
		Tasks:     &fakeTasks{tasks: map[domain.TaskID]domain.Task{"task-1": *packagerTestTask(t, now)}},
		Audit:     packagerAuditReader{},
		Snapshots: packagerSnapshotService{snapshot: snapshot},
		Redaction: &packagerRedactionService{clock: clock},
		Clock:     clock,
	}
	artifact, err := packager.Build(context.Background(), BuildSpec{
		JobID:      "99999999-9999-4999-8999-999999999999",
		Actor:      packagerActor(),
		TaskID:     "task-1",
		Scope:      []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}},
		Categories: append([]domain.EvidenceKind(nil), domain.CoreExportEvidenceKinds...),
	}, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(artifact.SHA256) != 64 {
		t.Fatalf("sha256 = %q", artifact.SHA256)
	}
	if digestHex(artifact.Data) != artifact.SHA256 {
		t.Fatalf("the returned digest does not cover the bytes")
	}
	if artifact.SizeBytes != int64(len(artifact.Data)) {
		t.Fatalf("size = %d, bytes = %d", artifact.SizeBytes, len(artifact.Data))
	}
	if !strings.HasPrefix(string(artifact.Sidecar), artifact.SHA256+"  ") {
		t.Fatalf("sidecar = %q", artifact.Sidecar)
	}
	if artifact.RedactionProfile != contract.RedactionProfileStrict {
		t.Fatalf("redaction profile = %q", artifact.RedactionProfile)
	}

	entries, err := evidencepkg.Open(artifact.Data, "")
	if err != nil {
		t.Fatalf("open packaged ZIP: %v", err)
	}
	var manifestBytes []byte
	for _, entry := range entries {
		if entry.Name == evidencepkg.ManifestName {
			manifestBytes = entry.Content
		}
	}
	if len(manifestBytes) == 0 {
		t.Fatal("the package has no manifest.json")
	}
	var manifest evidencepkg.Manifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.Format != string(contract.ExportFormatStrictRedactedZip) {
		t.Fatalf("manifest format = %q, want strict_redacted_zip", manifest.Format)
	}
	if !manifest.Core.Complete || manifest.Core.TaskID != "task-1" ||
		len(manifest.Core.AuditEventIDs) == 0 {
		t.Fatalf("manifest core = %+v", manifest.Core)
	}
	if len(manifest.Files) == 0 {
		t.Fatal("the manifest has no files")
	}
	for _, file := range manifest.Files {
		// The manifest deliberately has no per-file hash field. The strict profile does put a
		// `sha256:` digest in `source_name` to hide the original path; that is provenance, not a
		// content digest. Only a hash-shaped field name would be the prohibited per-file hash.
		encoded, err := json.Marshal(file)
		if err != nil {
			t.Fatalf("encode file entry: %v", err)
		}
		var entry map[string]any
		if err := json.Unmarshal(encoded, &entry); err != nil {
			t.Fatalf("decode file entry: %v", err)
		}
		for _, key := range []string{"sha256", "digest", "hashes"} {
			if _, present := entry[key]; present {
				t.Fatalf("manifest file entry carries a per-file digest field %q: %s", key, encoded)
			}
		}
	}
	if err := evidencepkg.Verify(artifact.Data, artifact.SHA256); err != nil {
		t.Fatalf("verify complete-file digest: %v", err)
	}
}

// packagerActor is the Agent identity the fake snapshot/redaction services accept.
func packagerActor() app.Actor {
	owner := domain.UserID("user-owner")
	return app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		OwningUserID:   &owner,
		Permissions:    []domain.Permission{domain.PermissionEvidenceExport},
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}},
		GrantsResolved: true,
	}
}

// packagerTestTask builds the task the packager reads.
func packagerTestTask(t *testing.T, now time.Time) *domain.Task {
	t.Helper()
	principal, err := domain.NewPrincipal(contract.PrincipalKindUser, "user-owner")
	if err != nil {
		t.Fatalf("principal: %v", err)
	}
	task, err := domain.NewTask("task-1", "evidence.export", contract.RiskLevelLow, principal, now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("task: %v", err)
	}
	task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}}
	return task
}

// packagerTestSnapshot builds one frozen snapshot with the required core items.
func packagerTestSnapshot(t *testing.T, now time.Time) domain.EvidenceSnapshot {
	t.Helper()
	nodeID := domain.NodeID("n1")
	taskID := domain.TaskID("task-1")
	principal, err := domain.NewPrincipal(contract.PrincipalKindUser, "user-owner")
	if err != nil {
		t.Fatalf("principal: %v", err)
	}
	items := []domain.EvidenceItem{
		{
			ID:          "item-node",
			Kind:        domain.EvidenceKindNodeStatus,
			Subject:     domain.EvidenceSubject{NodeID: &nodeID},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    "n1",
			Collector:   "control_plane",
			CollectedAt: now.Add(-time.Hour),
			NodeStatus: &domain.NodeStatusEvidenceReference{
				NodeID: "n1",
				Status: contract.NodeStatusActive,
				ClockSync: domain.ClockSyncState{
					Synchronized: true,
					Confidence:   "high",
				},
			},
		},
		{
			ID:          "item-task",
			Kind:        domain.EvidenceKindTaskRecord,
			Subject:     domain.EvidenceSubject{TaskID: &taskID},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    "task-1",
			Collector:   "control_plane",
			CollectedAt: now.Add(-time.Hour),
			Task: &domain.TaskEvidenceReference{
				TaskID:    "task-1",
				TaskType:  "evidence.export",
				Status:    contract.TaskStatusSucceeded,
				CreatedAt: now.Add(-time.Hour),
			},
		},
		{
			ID:          "item-audit",
			Kind:        domain.EvidenceKindAuditChainPosition,
			Subject:     domain.EvidenceSubject{TaskID: &taskID},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    "audit-1",
			Collector:   "control_plane",
			CollectedAt: now.Add(-time.Hour),
			AuditChain: &domain.AuditChainPosition{
				FirstSequence: 1,
				LastSequence:  1,
				EventCount:    1,
			},
		},
	}
	snapshot, err := domain.NewEvidenceSnapshot(domain.EvidenceSnapshotRequest{
		ID:        "88888888-8888-4888-8888-888888888888",
		TaskID:    "task-1",
		Scope:     []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}},
		CutoffAt:  now.Add(-time.Minute),
		CreatedBy: principal,
		Items:     items,
		AuditChain: domain.AuditChainPosition{
			FirstSequence: 1,
			LastSequence:  1,
			EventCount:    1,
		},
	}, now)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	return *snapshot
}

// packagerSnapshotService returns the fixed snapshot.
type packagerSnapshotService struct {
	snapshot domain.EvidenceSnapshot
}

func (p packagerSnapshotService) Collect(context.Context, app.Actor,
	app.EvidenceCollectRequest) (domain.EvidenceSnapshot, error) {
	return p.snapshot, nil
}
func (p packagerSnapshotService) Get(context.Context, app.Actor,
	domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error) {
	return p.snapshot, nil
}
func (p packagerSnapshotService) List(context.Context, app.Actor, app.EvidenceSnapshotFilter,
	app.PageRequest) (app.ListResult[domain.EvidenceSnapshot], error) {
	return app.ListResult[domain.EvidenceSnapshot]{}, errors.New("not used")
}
func (p packagerSnapshotService) Verify(context.Context, app.Actor,
	domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error) {
	return p.snapshot, nil
}

// packagerRedactionService runs the real redaction pipeline over the supplied document.
type packagerRedactionService struct {
	clock domain.Clock
}

func (p *packagerRedactionService) PrepareRedaction(_ context.Context, actor app.Actor,
	request app.EvidenceRedactionRequest) (app.EvidenceRedactionResult, error) {
	pipeline, err := redaction.New(redaction.Config{Clock: p.clock})
	if err != nil {
		return app.EvidenceRedactionResult{}, err
	}
	collection, err := pipeline.CollectionStage(request.Profile, request.Documents)
	if err != nil {
		return app.EvidenceRedactionResult{}, err
	}
	exported, err := pipeline.ExportStage(request.Profile, collection)
	if err != nil {
		return app.EvidenceRedactionResult{}, err
	}
	documents := exported.DerivedDocuments()
	records := make([]domain.RedactedDocumentRecord, 0, len(documents))
	for _, document := range documents {
		digest := redaction.DigestBytes(document.Content)
		records = append(records, domain.RedactedDocumentRecord{
			Name:         document.Name,
			InputDigest:  digest,
			OutputDigest: digest,
			FieldCount:   collection.Pass.RedactedFieldCount + exported.Pass.RedactedFieldCount,
			Changed:      collection.Pass.Changed || exported.Pass.Changed,
		})
	}
	run, err := domain.NewEvidenceRedactionRun(domain.EvidenceRedactionRunRequest{
		ID:             "77777777-7777-4777-8777-777777777777",
		SnapshotID:     request.SnapshotID,
		TaskID:         "task-1",
		Format:         request.Format,
		AllowUnscanned: request.AllowUnscanned,
		Redaction: domain.EvidenceRedaction{
			RuleSetVersion: domain.CurrentRedactionRuleSetVersion,
			Profile:        request.Profile,
			Passes:         []domain.RedactionPass{collection.Pass, exported.Pass},
		},
		Documents: records,
		CreatedBy: actor.Principal,
	}, p.clock.Now())
	if err != nil {
		return app.EvidenceRedactionResult{}, err
	}
	return app.EvidenceRedactionResult{Run: *run, DerivedDocuments: documents}, nil
}

func (p *packagerRedactionService) GetRedactionRun(context.Context, app.Actor,
	string) (domain.EvidenceRedactionRun, error) {
	return domain.EvidenceRedactionRun{}, errors.New("not used")
}
func (p *packagerRedactionService) PreviewRedaction(context.Context, app.Actor,
	string) (domain.RedactionPreview, error) {
	return domain.RedactionPreview{}, errors.New("not used")
}
func (p *packagerRedactionService) ListQuarantine(context.Context, app.Actor,
	app.QuarantineFilter, app.PageRequest) (app.ListResult[domain.QuarantineEntry], error) {
	return app.ListResult[domain.QuarantineEntry]{}, errors.New("not used")
}
func (p *packagerRedactionService) ReleaseQuarantine(context.Context, app.Actor,
	app.QuarantineReleaseRequest) (domain.QuarantineRelease, error) {
	return domain.QuarantineRelease{}, errors.New("not used")
}

// packagerAuditReader returns the frozen audit interval head.
type packagerAuditReader struct{}

func (packagerAuditReader) GetAuditEvent(context.Context, int64) (domain.AuditEvent, error) {
	return domain.AuditEvent{ID: "audit-1", Action: "evidence.snapshot_created"}, nil
}
