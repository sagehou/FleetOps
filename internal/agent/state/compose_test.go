package state_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/composeconfig"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/domain"
)

var composeTestNow = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

func buildComposeSnapshot(t *testing.T, nodeID domain.NodeID, workingDir, image string,
	capturedAt time.Time, content []byte) composeconfig.Snapshot {
	t.Helper()
	sum := sha256.Sum256(content)
	service := composeconfig.Service{
		Name:       "web",
		Image:      image,
		Ports:      []string{"8080:80"},
		EnvNames:   []string{"DB_PASSWORD"},
		WorkingDir: "/srv/app",
		Declared:   []string{"image", "ports", "environment"},
	}
	fingerprint, err := composeconfig.ServiceFingerprint("shop", service)
	if err != nil {
		t.Fatalf("service fingerprint: %v", err)
	}
	service.Fingerprint = fingerprint
	snapshot := composeconfig.Snapshot{
		Version:    composeconfig.SnapshotVersion,
		NodeID:     nodeID,
		Project:    "shop",
		WorkingDir: workingDir,
		CapturedAt: capturedAt,
		Complete:   true,
		Services:   []composeconfig.Service{service},
		Files: []composeconfig.SourceFile{{
			Path:            "compose.yaml",
			SHA256:          "sha256:" + hex.EncodeToString(sum[:]),
			Size:            int64(len(content)),
			ContentRetained: true,
			Content:         append([]byte(nil), content...),
		}},
	}
	snapshot.Digest, err = composeconfig.ComputeDigest(snapshot)
	if err != nil {
		t.Fatalf("snapshot digest: %v", err)
	}
	return snapshot
}

func openComposeStore(t *testing.T) (*state.DB, *state.ComposeStore, domain.NodeID) {
	t.Helper()
	ctx := context.Background()
	db, err := state.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("open agent state: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := state.NewComposeStore(db)
	if err != nil {
		t.Fatalf("build compose store: %v", err)
	}
	return db, store, domain.NodeID("22222222-2222-4222-8222-222222222222")
}

func TestComposeStorePersistsAndReadsBackSnapshot(t *testing.T) {
	ctx := context.Background()
	workingDir := t.TempDir()
	_, store, nodeID := openComposeStore(t)
	content := []byte("services:\n  web:\n    image: nginx:1.27\n")
	snapshot := buildComposeSnapshot(t, nodeID, workingDir, "nginx:1.27", composeTestNow, content)
	if err := store.SaveSnapshot(ctx, snapshot); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	read, err := store.GetSnapshot(ctx, nodeID, "shop", snapshot.Digest)
	if err != nil {
		t.Fatalf("get snapshot: %v", err)
	}
	if read.Digest != snapshot.Digest || !read.Complete {
		t.Fatalf("read snapshot identity = %+v", read.Meta())
	}
	if len(read.Files) != 1 || string(read.Files[0].Content) != string(content) {
		t.Fatalf("read snapshot lost the local file body")
	}
	if err := composeconfig.Verify(read); err != nil {
		t.Fatalf("verify read snapshot: %v", err)
	}
	metas, err := store.ListSnapshots(ctx, nodeID, "shop", 10)
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(metas) != 1 || metas[0].Digest != snapshot.Digest || metas[0].ServiceCount != 1 {
		t.Fatalf("listed snapshots = %+v", metas)
	}
	exists, err := store.ComposeProjectExists(ctx, nodeID, "shop")
	if err != nil || !exists {
		t.Fatalf("project exists = %v err = %v", exists, err)
	}
}

func TestComposeStoreIsIdempotentAndNewestFirst(t *testing.T) {
	ctx := context.Background()
	workingDir := t.TempDir()
	_, store, nodeID := openComposeStore(t)
	content := []byte("services:\n  web:\n    image: nginx:1.27\n")
	first := buildComposeSnapshot(t, nodeID, workingDir, "nginx:1.27", composeTestNow, content)
	if err := store.SaveSnapshot(ctx, first); err != nil {
		t.Fatalf("save first: %v", err)
	}
	if err := store.SaveSnapshot(ctx, first); err != nil {
		t.Fatalf("save duplicate: %v", err)
	}
	metas, err := store.ListSnapshots(ctx, nodeID, "shop", 10)
	if err != nil {
		t.Fatalf("list after duplicate: %v", err)
	}
	if len(metas) != 1 {
		t.Fatalf("duplicate save created %d rows", len(metas))
	}
	second := buildComposeSnapshot(t, nodeID, workingDir, "nginx:1.28", composeTestNow.Add(time.Minute), content)
	if err := store.SaveSnapshot(ctx, second); err != nil {
		t.Fatalf("save second: %v", err)
	}
	metas, err = store.ListSnapshots(ctx, nodeID, "shop", 10)
	if err != nil {
		t.Fatalf("list after second: %v", err)
	}
	if len(metas) != 2 {
		t.Fatalf("history has %d rows, want 2", len(metas))
	}
	if metas[0].Digest != second.Digest || metas[1].Digest != first.Digest {
		t.Fatalf("history order = %+v", metas)
	}
}

func TestComposeStoreHistoryIsBounded(t *testing.T) {
	ctx := context.Background()
	workingDir := t.TempDir()
	_, store, nodeID := openComposeStore(t)
	content := []byte("services:\n  web:\n    image: nginx\n")
	for index := 0; index < 102; index++ {
		image := fmt.Sprintf("nginx:%d", index)
		snapshot := buildComposeSnapshot(t, nodeID, workingDir, image,
			composeTestNow.Add(time.Duration(index)*time.Second), content)
		if err := store.SaveSnapshot(ctx, snapshot); err != nil {
			t.Fatalf("save %d: %v", index, err)
		}
	}
	metas, err := store.ListSnapshots(ctx, nodeID, "shop", 200)
	if err != nil {
		t.Fatalf("list history: %v", err)
	}
	if len(metas) != state.DefaultMaxComposeSnapshots {
		t.Fatalf("history has %d rows, want %d", len(metas), state.DefaultMaxComposeSnapshots)
	}
	if metas[0].ServiceCount != 1 || metas[0].Project != "shop" || metas[0].Project == "" {
		t.Fatalf("history metadata is incomplete: %+v", metas[0])
	}
}

func TestComposeStoreRefusesATamperedSnapshot(t *testing.T) {
	ctx := context.Background()
	workingDir := t.TempDir()
	db, store, nodeID := openComposeStore(t)
	content := []byte("services:\n  web:\n    image: nginx:1.27\n")
	snapshot := buildComposeSnapshot(t, nodeID, workingDir, "nginx:1.27", composeTestNow, content)
	if err := store.SaveSnapshot(ctx, snapshot); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	var raw string
	if err := db.SQL().QueryRowContext(ctx, `
SELECT snapshot_json FROM agent_compose_snapshot WHERE node_id = ? AND project = ? AND digest = ?`,
		string(nodeID), "shop", snapshot.Digest).Scan(&raw); err != nil {
		t.Fatalf("read stored snapshot: %v", err)
	}
	var tampered composeconfig.Snapshot
	if err := json.Unmarshal([]byte(raw), &tampered); err != nil {
		t.Fatalf("decode stored snapshot: %v", err)
	}
	tampered.Services[0].Image = "evil:1"
	encoded, err := json.Marshal(tampered)
	if err != nil {
		t.Fatalf("encode tampered snapshot: %v", err)
	}
	if _, err := db.SQL().ExecContext(ctx, `
UPDATE agent_compose_snapshot SET snapshot_json = ? WHERE node_id = ? AND project = ? AND digest = ?`,
		string(encoded), string(nodeID), "shop", snapshot.Digest); err != nil {
		t.Fatalf("tamper snapshot: %v", err)
	}
	if _, err := store.GetSnapshot(ctx, nodeID, "shop", snapshot.Digest); err == nil {
		t.Fatalf("a tampered snapshot was accepted")
	}
}

func TestComposeStoreRejectsAnInvalidSnapshot(t *testing.T) {
	ctx := context.Background()
	workingDir := t.TempDir()
	_, store, nodeID := openComposeStore(t)
	snapshot := buildComposeSnapshot(t, nodeID, workingDir, "nginx:1.27", composeTestNow,
		[]byte("services:\n  web:\n    image: nginx:1.27\n"))
	snapshot.Digest = "sha256:tampered"
	if err := store.SaveSnapshot(ctx, snapshot); err == nil {
		t.Fatalf("an invalid snapshot digest was stored")
	}
}
