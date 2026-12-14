package sqlitestore_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"

	agentcompose "github.com/sagehou/FleetOps/internal/agent/composeconfig"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

var composeRepoNow = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func openComposeRepoStore(t *testing.T) *sqlitestore.Store {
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
	return store
}

func createComposeRepoNode(t *testing.T, store *sqlitestore.Store, nodeID domain.NodeID, name string) domain.Node {
	t.Helper()
	node, err := domain.NewNode(nodeID, name, composeRepoNow)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := store.Nodes().CreateNode(context.Background(), *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	stored, err := store.Nodes().GetNode(context.Background(), nodeID)
	if err != nil {
		t.Fatalf("read node: %v", err)
	}
	return stored
}

func composeRepoSafeSnapshot(t *testing.T, nodeID domain.NodeID, image string) agentcompose.Snapshot {
	t.Helper()
	content := []byte("services:\n  web:\n    image: " + image + "\n")
	sum := sha256.Sum256(content)
	service := agentcompose.Service{Name: "web", Image: image, WorkingDir: "/srv/app"}
	fingerprint, err := agentcompose.ServiceFingerprint("shop", service)
	if err != nil {
		t.Fatalf("service fingerprint: %v", err)
	}
	service.Fingerprint = fingerprint
	snapshot := agentcompose.Snapshot{
		Version:    agentcompose.SnapshotVersion,
		NodeID:     nodeID,
		Project:    "shop",
		WorkingDir: "/srv/app",
		CapturedAt: composeRepoNow,
		Complete:   true,
		Services:   []agentcompose.Service{service},
		Files: []agentcompose.SourceFile{{
			Path: "compose.yaml", SHA256: "sha256:" + hex.EncodeToString(sum[:]),
			Size: int64(len(content)), ContentRetained: true,
		}},
		Containers: []string{"shop-web-1"},
	}
	snapshot.Digest, err = agentcompose.ComputeDigest(snapshot)
	if err != nil {
		t.Fatalf("snapshot digest: %v", err)
	}
	return snapshot
}

func insertComposeSnapshot(t *testing.T, store *sqlitestore.Store, snapshot agentcompose.Snapshot) {
	t.Helper()
	safe, err := agentcompose.SafeJSON(snapshot)
	if err != nil {
		t.Fatalf("encode snapshot: %v", err)
	}
	complete := 0
	if snapshot.Complete {
		complete = 1
	}
	if _, err := store.Database().Writer().ExecContext(context.Background(), `
INSERT INTO compose_snapshot (node_id, project, digest, captured_at, complete, protected, snapshot_json)
VALUES (?, ?, ?, ?, ?, 0, ?)`,
		string(snapshot.NodeID), snapshot.Project, snapshot.Digest,
		snapshot.CapturedAt.UTC().Format(time.RFC3339Nano), complete, string(safe)); err != nil {
		t.Fatalf("insert Compose snapshot: %v", err)
	}
}

func TestComposeRepositoryReadsSnapshotsUnderScopeAndStoresPlans(t *testing.T) {
	ctx := context.Background()
	store := openComposeRepoStore(t)
	nodeOne := createComposeRepoNode(t, store, "22222222-2222-4222-8222-222222222222", "compose-one")
	nodeTwo := createComposeRepoNode(t, store, "33333333-3333-4333-8333-333333333333", "compose-two")
	first := composeRepoSafeSnapshot(t, nodeOne.ID, "nginx:1.27")
	second := composeRepoSafeSnapshot(t, nodeTwo.ID, "nginx:1.27")
	insertComposeSnapshot(t, store, first)
	insertComposeSnapshot(t, store, second)
	repo := store.ComposeConfig()
	read, err := repo.GetComposeSnapshot(ctx, nodeOne.ID, "shop", first.Digest)
	if err != nil {
		t.Fatalf("get snapshot: %v", err)
	}
	if read.Digest != first.Digest || len(read.Files) != 1 || len(read.Files[0].Content) != 0 {
		t.Fatalf("safe projection = %+v", read.Meta())
	}
	if _, err := repo.GetComposeSnapshot(ctx, nodeOne.ID, "shop", "sha256:missing"); err == nil {
		t.Fatalf("a missing snapshot was returned")
	} else if !errorsIsNotFound(err) {
		t.Fatalf("missing snapshot error = %v", err)
	}
	scoped, err := repo.ListComposeSnapshots(ctx, persistence.ComposeConfigFilter{
		Scoped: true, Unrestricted: false, AllowedNodeIDs: []domain.NodeID{nodeOne.ID}, Limit: 10,
	})
	if err != nil {
		t.Fatalf("list scoped snapshots: %v", err)
	}
	if len(scoped) != 1 || scoped[0].NodeID != nodeOne.ID {
		t.Fatalf("scoped list = %+v", scoped)
	}
	unrestricted, err := repo.ListComposeSnapshots(ctx, persistence.ComposeConfigFilter{
		Scoped: true, Unrestricted: true, Limit: 10,
	})
	if err != nil || len(unrestricted) != 2 {
		t.Fatalf("unrestricted list = %+v err = %v", unrestricted, err)
	}
	plan, err := agentcompose.RestorePlanFromSnapshot(first, first.Containers, composeRepoNow)
	if err != nil {
		t.Fatalf("build plan: %v", err)
	}
	if err := repo.SaveComposeRestorePlan(ctx, plan); err != nil {
		t.Fatalf("save plan: %v", err)
	}
	readPlan, err := repo.GetComposeRestorePlan(ctx, plan.PlanID)
	if err != nil {
		t.Fatalf("get plan: %v", err)
	}
	if readPlan.PlanID != plan.PlanID || readPlan.Fingerprint != plan.Fingerprint || !readPlan.DryRun {
		t.Fatalf("read plan = %+v", readPlan)
	}
}

func errorsIsNotFound(err error) bool {
	return errors.Is(err, persistence.ErrNotFound)
}
