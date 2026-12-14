package composeconfig

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/domain"
)

type memorySnapshots struct {
	byKey map[string]Snapshot
}

func newMemorySnapshots() *memorySnapshots {
	return &memorySnapshots{byKey: make(map[string]Snapshot)}
}

func snapshotKey(nodeID domain.NodeID, project, digest string) string {
	return nodeID + "\x00" + project + "\x00" + digest
}

func (m *memorySnapshots) SaveSnapshot(_ context.Context, snapshot Snapshot) error {
	m.byKey[snapshotKey(snapshot.NodeID, snapshot.Project, snapshot.Digest)] = snapshot
	return nil
}

func (m *memorySnapshots) GetSnapshot(_ context.Context, nodeID domain.NodeID, project, digest string) (Snapshot, error) {
	snapshot, found := m.byKey[snapshotKey(nodeID, project, digest)]
	if !found {
		return Snapshot{}, errors.New("snapshot not found")
	}
	return snapshot, nil
}

func (m *memorySnapshots) ListSnapshots(_ context.Context, nodeID domain.NodeID,
	project string, _ int) ([]SnapshotMeta, error) {
	var metas []SnapshotMeta
	for _, snapshot := range m.byKey {
		if snapshot.NodeID == nodeID && snapshot.Project == project {
			metas = append(metas, snapshot.Meta())
		}
	}
	return metas, nil
}

type fakeRestorer struct {
	applyErr    error
	rollbackErr error
	calls       int
	rollbacks   int
	applied     bool
	request     RestoreRequest
}

func (f *fakeRestorer) Apply(_ context.Context, request RestoreRequest) (RestoreResult, error) {
	f.calls++
	f.request = request
	if f.applyErr != nil {
		return RestoreResult{}, f.applyErr
	}
	f.applied = true
	return RestoreResult{Applied: true}, nil
}

func (f *fakeRestorer) Rollback(_ context.Context, _ RestoreRequest) error {
	f.rollbacks++
	return f.rollbackErr
}

type noRollbackRestorer struct {
	calls int
}

func (f *noRollbackRestorer) Apply(_ context.Context, _ RestoreRequest) (RestoreResult, error) {
	f.calls++
	return RestoreResult{Applied: true}, nil
}

func newRestoration(t *testing.T, snapshot Snapshot, restorer Restorer,
	health HealthProbe, containers []adapters.ContainerState, projects []string) (*Restoration, *memorySnapshots) {
	t.Helper()
	store := newMemorySnapshots()
	if err := store.SaveSnapshot(context.Background(), snapshot); err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
	if projects == nil {
		projects = []string{"shop"}
	}
	restoration, err := NewRestoration(RestorationConfig{
		Store:    store,
		Restorer: restorer,
		Health:   health,
		Projects: projects,
		Containers: func(context.Context) ([]adapters.ContainerState, error) {
			return containers, nil
		},
		Now: func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatalf("build restoration: %v", err)
	}
	return restoration, store
}

func safeSnapshotForRestore(t *testing.T) (Snapshot, []adapters.ContainerState) {
	t.Helper()
	snapshot := collectSafe(t)
	configPath := filepath.Join(snapshot.WorkingDir, "compose.yaml")
	return snapshot, safeContainers(snapshot.WorkingDir, configPath)
}

func TestRestoreUsesTheTypedAdapterAndRequiresApproval(t *testing.T) {
	snapshot, containers := safeSnapshotForRestore(t)
	restorer := &fakeRestorer{}
	restoration, _ := newRestoration(t, snapshot, restorer, func(context.Context, string, []string) error {
		return nil
	}, containers, nil)
	plan, err := restoration.Plan(context.Background(), snapshot.NodeID, snapshot.Project, snapshot.Digest)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if !plan.DryRun || plan.PlanID == "" || plan.PlanID != plan.Fingerprint {
		t.Fatalf("plan identity = %+v", plan)
	}
	if len(plan.Files) != 1 || plan.Files[0].Path != "compose.yaml" {
		t.Fatalf("plan files = %+v", plan.Files)
	}
	if len(plan.Services) != 2 || plan.Services[0] != "db" || plan.Services[1] != "web" {
		t.Fatalf("plan services = %v", plan.Services)
	}
	if len(plan.Volumes) == 0 || !containsString(plan.Volumes, "uploads") {
		t.Fatalf("plan volumes = %v", plan.Volumes)
	}
	if restorer.calls != 0 {
		t.Fatalf("planning called the adapter")
	}
	approval := Approval{PlanID: plan.PlanID, Fingerprint: plan.Fingerprint, Approved: true}
	result, err := restoration.Execute(context.Background(), plan, approval)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !result.Applied || !result.HealthChecked {
		t.Fatalf("result = %+v", result)
	}
	if restorer.calls != 1 || !restorer.applied {
		t.Fatalf("adapter calls = %d applied = %v", restorer.calls, restorer.applied)
	}
	if len(restorer.request.Files) != 1 || len(restorer.request.Files[0].Content) == 0 {
		t.Fatalf("adapter did not receive the exact file body")
	}
	if restorer.request.Files[0].SHA256 != snapshot.Files[0].SHA256 {
		t.Fatalf("adapter received a different file hash")
	}
	if _, err := restoration.Execute(context.Background(), plan, Approval{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("unapproved execute error = %v", err)
	}
	if restorer.calls != 1 {
		t.Fatalf("an unapproved execute reached the adapter")
	}
	wrong := Approval{PlanID: plan.PlanID, Fingerprint: plan.Fingerprint + "x", Approved: true}
	if _, err := restoration.Execute(context.Background(), plan, wrong); !errors.Is(err, ErrDenied) {
		t.Fatalf("mismatched approval error = %v", err)
	}
}

func TestRestoreFailureDoesNotApplyHalf(t *testing.T) {
	snapshot, containers := safeSnapshotForRestore(t)
	approval := Approval{Approved: true}
	tests := []struct {
		name   string
		apply  error
		target error
	}{
		{name: "definite refusal", apply: ErrNotApplied, target: ErrNotApplied},
		{name: "generic refusal", apply: errors.New("helper refused"), target: ErrNotApplied},
		{name: "uncertain", apply: ErrUncertain, target: ErrUncertain},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			restorer := &fakeRestorer{applyErr: test.apply}
			restoration, _ := newRestoration(t, snapshot, restorer, nil, containers, nil)
			plan, err := restoration.Plan(context.Background(), snapshot.NodeID, snapshot.Project, snapshot.Digest)
			if err != nil {
				t.Fatalf("plan: %v", err)
			}
			approval.PlanID = plan.PlanID
			approval.Fingerprint = plan.Fingerprint
			if _, err := restoration.Execute(context.Background(), plan, approval); !errors.Is(err, test.target) {
				t.Fatalf("error = %v, want %v", err, test.target)
			}
			if restorer.applied {
				t.Fatalf("a failed adapter was recorded as applied")
			}
			if restorer.calls != 1 {
				t.Fatalf("adapter calls = %d, want 1", restorer.calls)
			}
		})
	}
}

func TestRestoreHealthFailureRollsBack(t *testing.T) {
	snapshot, containers := safeSnapshotForRestore(t)
	restorer := &fakeRestorer{}
	restoration, _ := newRestoration(t, snapshot, restorer,
		func(context.Context, string, []string) error { return errors.New("unhealthy") }, containers, nil)
	plan, err := restoration.Plan(context.Background(), snapshot.NodeID, snapshot.Project, snapshot.Digest)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	approval := Approval{PlanID: plan.PlanID, Fingerprint: plan.Fingerprint, Approved: true}
	if _, err := restoration.Execute(context.Background(), plan, approval); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("error = %v, want rolled back", err)
	}
	if restorer.rollbacks != 1 {
		t.Fatalf("rollback calls = %d", restorer.rollbacks)
	}

	failingRollback := &fakeRestorer{rollbackErr: errors.New("rollback failed")}
	restoration, _ = newRestoration(t, snapshot, failingRollback,
		func(context.Context, string, []string) error { return errors.New("unhealthy") }, containers, nil)
	plan, err = restoration.Plan(context.Background(), snapshot.NodeID, snapshot.Project, snapshot.Digest)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	approval.PlanID = plan.PlanID
	approval.Fingerprint = plan.Fingerprint
	if _, err := restoration.Execute(context.Background(), plan, approval); !errors.Is(err, ErrUncertain) {
		t.Fatalf("failed rollback error = %v, want uncertain", err)
	}

	noRollback := &noRollbackRestorer{}
	restoration, _ = newRestoration(t, snapshot, noRollback,
		func(context.Context, string, []string) error { return errors.New("unhealthy") }, containers, nil)
	plan, err = restoration.Plan(context.Background(), snapshot.NodeID, snapshot.Project, snapshot.Digest)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	approval.PlanID = plan.PlanID
	approval.Fingerprint = plan.Fingerprint
	if _, err := restoration.Execute(context.Background(), plan, approval); !errors.Is(err, ErrHealthFailed) {
		t.Fatalf("no-rollback error = %v, want health failed", err)
	}
}

func TestRestoreRefusesProtectedAndSensitiveSnapshots(t *testing.T) {
	snapshot, containers := safeSnapshotForRestore(t)
	restorer := &fakeRestorer{}
	restoration, store := newRestoration(t, snapshot, restorer, nil, containers, nil)

	protected := snapshot
	protected.Protected = true
	if err := store.SaveSnapshot(context.Background(), protected); err != nil {
		t.Fatalf("seed protected snapshot: %v", err)
	}
	if _, err := restoration.Plan(context.Background(), protected.NodeID, protected.Project, protected.Digest); !errors.Is(err, ErrNotRestorable) {
		t.Fatalf("protected snapshot error = %v", err)
	}

	sensitive := snapshot
	sensitive.Files = append([]SourceFile(nil), snapshot.Files...)
	sensitive.Files[0].Sensitive = true
	sensitive.Files[0].ContentRetained = false
	sensitive.Files[0].Content = nil
	if err := computeFingerprints(&sensitive); err != nil {
		t.Fatalf("recompute sensitive snapshot: %v", err)
	}
	if err := store.SaveSnapshot(context.Background(), sensitive); err != nil {
		t.Fatalf("seed sensitive snapshot: %v", err)
	}
	if _, err := restoration.Plan(context.Background(), sensitive.NodeID, sensitive.Project, sensitive.Digest); !errors.Is(err, ErrNotRestorable) {
		t.Fatalf("sensitive snapshot error = %v", err)
	}
	if restorer.calls != 0 {
		t.Fatalf("a refused plan reached the adapter")
	}
}

func TestRestoreRefusesAProtectedLiveContainer(t *testing.T) {
	snapshot, containers := safeSnapshotForRestore(t)
	containers[0].Name = "fleetops-agent"
	restoration, _ := newRestoration(t, snapshot, &fakeRestorer{}, nil, containers, nil)
	if _, err := restoration.Plan(context.Background(), snapshot.NodeID, snapshot.Project, snapshot.Digest); !errors.Is(err, ErrDenied) {
		t.Fatalf("protected live container error = %v", err)
	}
}

func TestRestoreRefusesAnUnadoptedProject(t *testing.T) {
	snapshot, containers := safeSnapshotForRestore(t)
	restoration, _ := newRestoration(t, snapshot, &fakeRestorer{}, nil, containers, []string{})
	if _, err := restoration.Plan(context.Background(), snapshot.NodeID, snapshot.Project, snapshot.Digest); !errors.Is(err, ErrDenied) {
		t.Fatalf("unadopted project error = %v", err)
	}
}

func TestRestorePlanRejectsAChangedBody(t *testing.T) {
	snapshot, containers := safeSnapshotForRestore(t)
	restorer := &fakeRestorer{}
	restoration, store := newRestoration(t, snapshot, restorer, nil, containers, nil)
	tampered := snapshot
	tampered.Files = append([]SourceFile(nil), snapshot.Files...)
	tampered.Files[0].Content = []byte("services:\n  web:\n    image: evil\n")
	if err := store.SaveSnapshot(context.Background(), tampered); err != nil {
		t.Fatalf("seed tampered snapshot: %v", err)
	}
	if _, err := restoration.Plan(context.Background(), tampered.NodeID, tampered.Project, tampered.Digest); !errors.Is(err, ErrNotRestorable) {
		t.Fatalf("tampered body error = %v", err)
	}
	if restorer.calls != 0 {
		t.Fatalf("tampered body reached the adapter")
	}
}

func TestPathEscapeAndSymlinkAreRefused(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "compose.yaml"), safeComposeYAML)
	if _, _, err := ValidateConfigRef(dir, filepath.Join(dir, "..", "escape.yaml")); !errors.Is(err, ErrDenied) {
		t.Fatalf("traversal config ref error = %v", err)
	}
	if _, err := ValidateRestorePath(dir, "../escape.yaml"); !errors.Is(err, ErrDenied) {
		t.Fatalf("traversal restore path error = %v", err)
	}
	realPath := filepath.Join(dir, "real.yaml")
	writeFile(t, realPath, safeComposeYAML)
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(realPath, link); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, _, err := ValidateConfigRef(dir, link); !errors.Is(err, ErrDenied) {
		t.Fatalf("symlink config ref error = %v", err)
	}
}

func TestRestorationRejectsAnEscapingSnapshot(t *testing.T) {
	snapshot, containers := safeSnapshotForRestore(t)
	escaping := snapshot
	escaping.Files = append([]SourceFile(nil), snapshot.Files...)
	escaping.Files[0].Path = "../escape.yaml"
	if err := computeFingerprints(&escaping); err != nil {
		t.Fatalf("recompute escaping snapshot: %v", err)
	}
	restoration, store := newRestoration(t, escaping, &fakeRestorer{}, nil, containers, nil)
	if err := store.SaveSnapshot(context.Background(), escaping); err != nil {
		t.Fatalf("seed escaping snapshot: %v", err)
	}
	if _, err := restoration.Plan(context.Background(), escaping.NodeID, escaping.Project, escaping.Digest); !errors.Is(err, ErrDenied) {
		t.Fatalf("escaping snapshot error = %v", err)
	}
}
