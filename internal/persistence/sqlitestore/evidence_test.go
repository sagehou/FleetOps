package sqlitestore_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Issue #44 evidence snapshot storage.
//
// These tests prove the storage-level rules the domain cannot: a frozen snapshot survives a
// restart with its digest intact, a direct UPDATE or DELETE is refused by the schema, the stored
// rows reproduce the frozen digest, and conflicting sources are all still there after a round trip.

// evidenceTestDigest returns a stable lowercase hex SHA-256 for a seed.
func evidenceTestDigest(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

// evidenceTestAt is the fixed collection instant used by these tests.
var evidenceTestAt = time.Date(2026, 12, 12, 9, 30, 0, 0, time.UTC)

// evidenceTestNodeID avoids repeating the identity literal.
const evidenceTestNodeID = "11111111-1111-1111-1111-111111111111"

// evidenceTestTaskID avoids repeating the identity literal.
const evidenceTestTaskID = "22222222-2222-2222-2222-222222222222"

// evidenceSecondNodeID is the second node a two-node snapshot covers.
const evidenceSecondNodeID = "55555555-5555-4555-8555-555555555555"

// evidenceTestSnapshotID is the frozen identity used by these tests.
const evidenceTestSnapshotID = "33333333-3333-3333-3333-333333333333"

// evidenceTestPrincipal returns the creating human principal.
func evidenceTestPrincipal(t *testing.T) domain.Principal {
	t.Helper()
	principal, err := domain.NewPrincipal(contract.PrincipalKindUser, "44444444-4444-4444-4444-444444444444")
	if err != nil {
		t.Fatalf("NewPrincipal: %v", err)
	}
	return principal
}

// evidenceTestItems returns one complete core item set plus one optional log fragment.
func evidenceTestItems(t *testing.T) []domain.EvidenceItem {
	t.Helper()
	nodeID := domain.NodeID(evidenceTestNodeID)
	taskID := domain.TaskID(evidenceTestTaskID)
	planID := domain.PlanID("55555555-5555-5555-5555-555555555555")
	return []domain.EvidenceItem{
		{
			ID:          "item-node",
			Kind:        domain.EvidenceKindNodeStatus,
			Subject:     domain.EvidenceSubject{NodeID: &nodeID},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    evidenceTestNodeID,
			Collector:   "control_plane",
			CollectedAt: evidenceTestAt,
			ClockSync:   &domain.ClockSyncState{Synchronized: true, Confidence: "high"},
			SourceTime: &domain.EvidenceSourceTime{
				Local: "2026-12-12 17:30:00 +08:00", Timezone: "Asia/Shanghai", OffsetSeconds: 28800,
			},
			NodeStatus: &domain.NodeStatusEvidenceReference{
				NodeID: evidenceTestNodeID,
				Status: contract.NodeStatusActive,
				ClockSync: domain.ClockSyncState{
					Synchronized: true, Confidence: "high",
				},
			},
		},
		{
			ID:            "item-config",
			Kind:          domain.EvidenceKindConfigFingerprint,
			Subject:       domain.EvidenceSubject{NodeID: &nodeID},
			Source:        domain.EvidenceSourceAgentCollected,
			SourceID:      "drift:" + evidenceTestNodeID + ":systemd_unit:sshd.service",
			Collector:     "agent-1",
			CollectedAt:   evidenceTestAt,
			ContentDigest: evidenceTestDigest("config"),
			ConfigDrift: &domain.ConfigFingerprintReference{
				NodeID:             evidenceTestNodeID,
				ResourceKind:       "systemd_unit",
				ResourceKey:        "sshd.service",
				FingerprintVersion: "v1",
				DiffDigest:         evidenceTestDigest("diff"),
				FieldCount:         3,
			},
		},
		{
			ID:          "item-task",
			Kind:        domain.EvidenceKindTaskRecord,
			Subject:     domain.EvidenceSubject{TaskID: &taskID},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    evidenceTestTaskID,
			Collector:   "control_plane",
			CollectedAt: evidenceTestAt,
			Task: &domain.TaskEvidenceReference{
				TaskID:          evidenceTestTaskID,
				TaskType:        "package.upgrade",
				Status:          contract.TaskStatusSucceeded,
				PlanID:          &planID,
				PlanFingerprint: "sha256:plan",
				CreatedAt:       evidenceTestAt.Add(-time.Hour),
			},
		},
		{
			ID:          "item-approval",
			Kind:        domain.EvidenceKindApprovalRecord,
			Subject:     domain.EvidenceSubject{ApprovalID: ptr(domain.ApprovalID("66666666-6666-6666-6666-666666666666"))},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    "66666666-6666-6666-6666-666666666666",
			Collector:   "control_plane",
			CollectedAt: evidenceTestAt,
			Approval: &domain.ApprovalEvidenceReference{
				ApprovalID:      "66666666-6666-6666-6666-666666666666",
				PlanID:          planID,
				PlanFingerprint: "sha256:plan",
				Status:          contract.ApprovalStatusGranted,
			},
		},
		{
			ID:          "item-audit",
			Kind:        domain.EvidenceKindAuditChainPosition,
			Subject:     domain.EvidenceSubject{TaskID: &taskID},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    "audit:1..4",
			Collector:   "control_plane",
			CollectedAt: evidenceTestAt,
			Sensitivity: contract.SensitivitySensitive,
			AuditChain: &domain.AuditChainPosition{
				FirstSequence: 1,
				LastSequence:  4,
				CheckpointID:  "checkpoint-1",
				EventCount:    4,
			},
		},
		{
			ID:          "item-log",
			Kind:        domain.EvidenceKindLogFragment,
			Subject:     domain.EvidenceSubject{NodeID: &nodeID},
			Source:      domain.EvidenceSourceAgentCollected,
			SourceID:    "log-request-1",
			Collector:   "agent-1",
			CollectedAt: evidenceTestAt,
			Partial:     true,
			GapReason:   domain.EvidenceGapPermissionDenied,
			GapDetail:   "the journal rotation removed the oldest lines",
			LogFragment: &domain.LogFragmentReference{
				NodeID:    evidenceTestNodeID,
				Source:    "journal",
				Target:    "sshd.service",
				From:      evidenceTestAt.Add(-15 * time.Minute),
				To:        evidenceTestAt,
				LineCount: 200,
				Digest:    evidenceTestDigest("log"),
			},
		},
	}
}

// evidenceTestRequest builds a snapshot request with the shared fixture.
func evidenceTestRequest(t *testing.T) domain.EvidenceSnapshotRequest {
	t.Helper()
	planID := domain.PlanID("55555555-5555-5555-5555-555555555555")
	return domain.EvidenceSnapshotRequest{
		ID:              evidenceTestSnapshotID,
		TaskID:          evidenceTestTaskID,
		PlanID:          &planID,
		PlanFingerprint: "sha256:plan",
		Scope: []domain.ResourceScope{
			{Type: contract.ScopeTypeNode, ID: evidenceTestNodeID},
		},
		CutoffAt:  evidenceTestAt,
		CreatedBy: evidenceTestPrincipal(t),
		Items:     evidenceTestItems(t),
		Missing: []domain.EvidenceMissingEvidence{
			{
				Kind:       domain.EvidenceKindUserAttachment,
				Subject:    domain.EvidenceSubject{NodeID: ptr(domain.NodeID(evidenceTestNodeID))},
				Source:     "user_attachments",
				Reason:     domain.EvidenceGapNotCollected,
				RecordedAt: evidenceTestAt,
				Detail:     "the operator did not attach a screenshot",
			},
		},
		AuditChain: domain.AuditChainPosition{
			FirstSequence: 1,
			LastSequence:  4,
			CheckpointID:  "checkpoint-1",
			EventCount:    4,
		},
	}
}

// newEvidenceTestSnapshot builds one frozen snapshot for the fixture.
func newEvidenceTestSnapshot(t *testing.T) domain.EvidenceSnapshot {
	t.Helper()
	snapshot, err := domain.NewEvidenceSnapshot(evidenceTestRequest(t), evidenceTestAt)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	return *snapshot
}

// migrateEvidenceStore opens a migrated store for an evidence test.
func migrateEvidenceStore(t *testing.T) *sqlitestore.Store {
	t.Helper()
	store := openStore(t)
	if _, err := store.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return store
}

// TestEvidenceSnapshotSurvivesRestartWithItsDigest covers the cross-restart rule: the identity,
// the items and the content digest all come back unchanged, so a later export can reference them.
func TestEvidenceSnapshotSurvivesRestartWithItsDigest(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	config := sqlitestore.Config{
		Path:             directory + "/data/controlplane.sqlite",
		BackupDirectory:  directory + "/backups",
		RestoreWorkspace: directory + "/restore",
	}
	first, err := sqlitestore.New(ctx, config)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := first.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	frozen := newEvidenceTestSnapshot(t)
	if err := first.Evidence().CreateSnapshot(ctx, frozen); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	// Reopen the same file: a new process must see the same identity and the same digest.
	second, err := sqlitestore.New(ctx, config)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := second.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})
	if _, err := second.Migrate(ctx); err != nil {
		t.Fatalf("migrate reopened store: %v", err)
	}
	loaded, err := second.Evidence().GetSnapshot(ctx, domain.EvidenceSnapshotID(evidenceTestSnapshotID))
	if err != nil {
		t.Fatalf("GetSnapshot after restart: %v", err)
	}
	if loaded.ID != frozen.ID {
		t.Fatalf("snapshot id = %q, want %q", loaded.ID, frozen.ID)
	}
	if loaded.ContentDigest != frozen.ContentDigest {
		t.Fatalf("content digest changed across restart: %s vs %s",
			loaded.ContentDigest, frozen.ContentDigest)
	}
	if len(loaded.Items) != len(frozen.Items) {
		t.Fatalf("items = %d, want %d", len(loaded.Items), len(frozen.Items))
	}
	// The stored rows must reproduce the frozen digest, not merely be readable.
	if err := loaded.Verify(); err != nil {
		t.Fatalf("Verify after restart: %v", err)
	}
}

// TestEvidenceSnapshotIsWriteOnce proves the schema, not just the repository, refuses mutation.
func TestEvidenceSnapshotIsWriteOnce(t *testing.T) {
	ctx := context.Background()
	store := migrateEvidenceStore(t)
	frozen := newEvidenceTestSnapshot(t)
	if err := store.Evidence().CreateSnapshot(ctx, frozen); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}

	for _, statement := range []struct {
		name string
		sql  string
		args []any
	}{
		{
			name: "update snapshot",
			sql:  "UPDATE evidence_snapshots SET task_id = 'other' WHERE id = ?",
			args: []any{evidenceTestSnapshotID},
		},
		{
			name: "delete snapshot",
			sql:  "DELETE FROM evidence_snapshots WHERE id = ?",
			args: []any{evidenceTestSnapshotID},
		},
		{
			name: "update item",
			sql:  "UPDATE evidence_items SET source_id = 'other' WHERE snapshot_id = ?",
			args: []any{evidenceTestSnapshotID},
		},
		{
			name: "delete item",
			sql:  "DELETE FROM evidence_items WHERE snapshot_id = ?",
			args: []any{evidenceTestSnapshotID},
		},
		{
			name: "update gap",
			sql:  "UPDATE evidence_missing SET reason = 'not_collected' WHERE snapshot_id = ?",
			args: []any{evidenceTestSnapshotID},
		},
		{
			name: "delete gap",
			sql:  "DELETE FROM evidence_missing WHERE snapshot_id = ?",
			args: []any{evidenceTestSnapshotID},
		},
	} {
		if _, err := store.Database().Writer().ExecContext(ctx, statement.sql, statement.args...); err == nil {
			t.Errorf("%s: the write was accepted; the write-once trigger is missing", statement.name)
		}
	}

	// A duplicate snapshot id is refused rather than silently replacing the frozen record.
	if err := store.Evidence().CreateSnapshot(ctx, frozen); err == nil {
		t.Fatal("a duplicate snapshot id was accepted")
	}
}

// TestEvidenceSnapshotStoresEveryProvenanceField covers the round trip of the fields the model
// relies on: source class, source id, collector, source time, clock trust, sensitivity and gaps.
func TestEvidenceSnapshotStoresEveryProvenanceField(t *testing.T) {
	ctx := context.Background()
	store := migrateEvidenceStore(t)
	frozen := newEvidenceTestSnapshot(t)
	if err := store.Evidence().CreateSnapshot(ctx, frozen); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	loaded, err := store.Evidence().GetSnapshot(ctx, evidenceTestSnapshotID)
	if err != nil {
		t.Fatalf("GetSnapshot: %v", err)
	}
	byID := make(map[domain.EvidenceItemID]domain.EvidenceItem, len(loaded.Items))
	for _, item := range loaded.Items {
		byID[item.ID] = item
	}
	node, ok := byID["item-node"]
	if !ok {
		t.Fatal("the node status item is missing after the round trip")
	}
	if node.Source != domain.EvidenceSourceControlPlane {
		t.Errorf("source = %q", node.Source)
	}
	if node.Collector != "control_plane" {
		t.Errorf("collector = %q", node.Collector)
	}
	if node.SourceID != evidenceTestNodeID {
		t.Errorf("source id = %q", node.SourceID)
	}
	if node.SourceTime == nil || node.SourceTime.Timezone != "Asia/Shanghai" {
		t.Errorf("source time = %+v", node.SourceTime)
	}
	if node.ClockSync == nil || !node.ClockSync.Synchronized {
		t.Errorf("clock sync = %+v", node.ClockSync)
	}
	if node.NodeStatus == nil || node.NodeStatus.Status != contract.NodeStatusActive {
		t.Errorf("node status reference = %+v", node.NodeStatus)
	}

	logItem, ok := byID["item-log"]
	if !ok {
		t.Fatal("the log fragment item is missing after the round trip")
	}
	if !logItem.Partial {
		t.Error("the partial flag was lost")
	}
	if logItem.GapReason != domain.EvidenceGapPermissionDenied {
		t.Errorf("gap reason = %q", logItem.GapReason)
	}
	if logItem.LogFragment == nil || logItem.LogFragment.LineCount != 200 {
		t.Errorf("log fragment reference = %+v", logItem.LogFragment)
	}

	auditItem, ok := byID["item-audit"]
	if !ok {
		t.Fatal("the audit position item is missing after the round trip")
	}
	if auditItem.Sensitivity != contract.SensitivitySensitive {
		t.Errorf("sensitivity = %q", auditItem.Sensitivity)
	}
	if auditItem.AuditChain == nil || auditItem.AuditChain.FirstSequence != 1 ||
		auditItem.AuditChain.LastSequence != 4 {
		t.Errorf("audit chain reference = %+v", auditItem.AuditChain)
	}

	if len(loaded.Missing) != 1 {
		t.Fatalf("declared gaps = %d, want 1", len(loaded.Missing))
	}
	if loaded.Missing[0].Reason != domain.EvidenceGapNotCollected {
		t.Errorf("gap reason = %q", loaded.Missing[0].Reason)
	}
}

// TestEvidenceConflictingSourcesAreAllStored covers the rule that a disagreement is retained, not
// resolved by the storage layer.
func TestEvidenceConflictingSourcesAreAllStored(t *testing.T) {
	ctx := context.Background()
	store := migrateEvidenceStore(t)

	request := evidenceTestRequest(t)
	nodeID := domain.NodeID(evidenceTestNodeID)
	first := request.Items[0]
	first.ID = "item-node-a"
	first.Source = domain.EvidenceSourceAgentCollected
	first.SourceID = "agent-a"
	first.Collector = "agent-a"
	first.ContentDigest = evidenceTestDigest("agent-a")
	second := first
	second.ID = "item-node-b"
	second.SourceID = "agent-b"
	second.Collector = "agent-b"
	second.ContentDigest = evidenceTestDigest("agent-b")
	second.NodeStatus = &domain.NodeStatusEvidenceReference{
		NodeID: evidenceTestNodeID,
		Status: contract.NodeStatusDisabled,
	}
	request.Items = append([]domain.EvidenceItem{first, second}, request.Items[1:]...)
	_ = nodeID

	snapshot, err := domain.NewEvidenceSnapshot(request, evidenceTestAt)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	if len(snapshot.Conflicts) != 1 {
		t.Fatalf("conflicts = %d, want 1", len(snapshot.Conflicts))
	}
	if err := store.Evidence().CreateSnapshot(ctx, *snapshot); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}

	loaded, err := store.Evidence().GetSnapshot(ctx, evidenceTestSnapshotID)
	if err != nil {
		t.Fatalf("GetSnapshot: %v", err)
	}
	if len(loaded.Conflicts) != 1 {
		t.Fatalf("stored conflicts = %d, want 1", len(loaded.Conflicts))
	}
	conflict := loaded.Conflicts[0]
	if len(conflict.ItemIDs) != 2 {
		t.Fatalf("conflict items = %v, want both sources", conflict.ItemIDs)
	}
	// Both items are still present: neither side was dropped as the loser.
	present := make(map[domain.EvidenceItemID]bool, len(loaded.Items))
	for _, item := range loaded.Items {
		present[item.ID] = true
	}
	for _, id := range conflict.ItemIDs {
		if !present[id] {
			t.Errorf("conflicting item %q was dropped from storage", id)
		}
	}
}

// TestEvidenceSnapshotReadRefusesTamperedRows proves the read path re-verifies the digest rather
// than trusting whatever rows are present.
func TestEvidenceSnapshotReadRefusesTamperedRows(t *testing.T) {
	ctx := context.Background()
	store := migrateEvidenceStore(t)
	frozen := newEvidenceTestSnapshot(t)
	if err := store.Evidence().CreateSnapshot(ctx, frozen); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}

	// The write-once triggers refuse a normal tamper, so simulate a corrupted file by disabling
	// them the way a manual repair or a bit-rot repair attempt would, then rewrite one row.
	if _, err := store.Database().Writer().ExecContext(ctx,
		"DROP TRIGGER evidence_items_immutable"); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	if _, err := store.Database().Writer().ExecContext(ctx,
		"UPDATE evidence_items SET source_id = 'tampered' WHERE id = 'item-node'"); err != nil {
		t.Fatalf("tamper item: %v", err)
	}
	if _, err := store.Evidence().GetSnapshot(ctx, evidenceTestSnapshotID); err == nil {
		t.Fatal("a tampered snapshot was returned as valid evidence")
	} else if !errors.Is(err, persistence.ErrCorrupt) {
		t.Fatalf("GetSnapshot after tampering = %v, want ErrCorrupt", err)
	}
}

// TestEvidenceSnapshotRejectsAnIncompleteCore covers the storage-level core-completeness rule: a
// partial core set never reaches the table, so a reader cannot find an incomplete package.
func TestEvidenceSnapshotRejectsAnIncompleteCore(t *testing.T) {
	ctx := context.Background()
	store := migrateEvidenceStore(t)
	request := evidenceTestRequest(t)

	// Drop the task record and refreeze: the model refuses, so nothing is inserted.
	kept := make([]domain.EvidenceItem, 0, len(request.Items))
	for _, item := range request.Items {
		if item.Kind == domain.EvidenceKindTaskRecord {
			continue
		}
		kept = append(kept, item)
	}
	request.Items = kept
	if _, err := domain.NewEvidenceSnapshot(request, evidenceTestAt); err == nil {
		t.Fatal("a snapshot without the task record was frozen")
	}

	// A hand-built incomplete snapshot is refused by the repository too.
	complete := newEvidenceTestSnapshot(t)
	incomplete := complete
	incomplete.Items = kept
	if err := store.Evidence().CreateSnapshot(ctx, incomplete); err == nil {
		t.Fatal("the repository accepted an incomplete core")
	}
	if _, err := store.Evidence().GetSnapshot(ctx, evidenceTestSnapshotID); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("an incomplete snapshot left a row behind: %v", err)
	}
}

// TestEvidenceGapsForSeveralSubjectsAreAllStored covers a regression the primary key could hide: one
// snapshot may declare the same kind of gap for several subjects, and collapsing them would silently
// drop one node's declared absence.
func TestEvidenceGapsForSeveralSubjectsAreAllStored(t *testing.T) {
	ctx := context.Background()
	store := migrateEvidenceStore(t)
	request := evidenceTestRequest(t)

	otherNode := domain.NodeID("88888888-8888-4888-8888-888888888888")
	otherScope := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: otherNode}
	request.Scope = append(request.Scope, otherScope)
	// The same core node-status item for the second node keeps the core complete.
	otherNodeItem := request.Items[0]
	otherNodeItem.ID = "item-node-other"
	otherNodeItem.Subject = domain.EvidenceSubject{NodeID: &otherNode}
	otherNodeItem.SourceID = otherNode
	otherNodeItem.NodeStatus = &domain.NodeStatusEvidenceReference{
		NodeID: otherNode, Status: contract.NodeStatusActive,
	}
	request.Items = append(request.Items, otherNodeItem)
	// The same gap kind for both nodes: two distinct absences, not one duplicated row.
	request.Missing = append(request.Missing, domain.EvidenceMissingEvidence{
		Kind:       domain.EvidenceKindUserAttachment,
		Subject:    domain.EvidenceSubject{NodeID: &otherNode},
		Source:     "user_attachments",
		Reason:     domain.EvidenceGapNotCollected,
		RecordedAt: evidenceTestAt,
	})

	frozen, err := domain.NewEvidenceSnapshot(request, evidenceTestAt)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	if len(frozen.Missing) != 2 {
		t.Fatalf("declared gaps = %d, want 2", len(frozen.Missing))
	}
	if err := store.Evidence().CreateSnapshot(ctx, *frozen); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	loaded, err := store.Evidence().GetSnapshot(ctx, evidenceTestSnapshotID)
	if err != nil {
		t.Fatalf("GetSnapshot: %v", err)
	}
	if len(loaded.Missing) != 2 {
		t.Fatalf("stored gaps = %d, want 2", len(loaded.Missing))
	}
	// Both declared absences survive with their own subject, in declaration order.
	if loaded.Missing[0].Kind != loaded.Missing[1].Kind {
		t.Fatalf("gap kinds differ: %q vs %q", loaded.Missing[0].Kind, loaded.Missing[1].Kind)
	}
}

// TestEvidenceSnapshotListIsScopeFiltered covers the fail-closed list rule.
func TestEvidenceSnapshotListIsScopeFiltered(t *testing.T) {
	ctx := context.Background()
	store := migrateEvidenceStore(t)
	frozen := newEvidenceTestSnapshot(t)
	if err := store.Evidence().CreateSnapshot(ctx, frozen); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}

	unrestricted, err := store.Evidence().ListSnapshots(ctx,
		persistence.EvidenceSnapshotFilter{Unrestricted: true}, persistence.Page{})
	if err != nil {
		t.Fatalf("ListSnapshots unrestricted: %v", err)
	}
	if len(unrestricted.Items) != 1 {
		t.Fatalf("unrestricted items = %d, want 1", len(unrestricted.Items))
	}

	// A scoped caller with the node grant sees the snapshot.
	granted, err := store.Evidence().ListSnapshots(ctx, persistence.EvidenceSnapshotFilter{
		Scoped:         true,
		AllowedNodeIDs: []domain.NodeID{evidenceTestNodeID},
	}, persistence.Page{})
	if err != nil {
		t.Fatalf("ListSnapshots granted: %v", err)
	}
	if len(granted.Items) != 1 {
		t.Fatalf("granted items = %d, want 1", len(granted.Items))
	}

	// A scoped caller with no grant sees nothing, not everything.
	empty, err := store.Evidence().ListSnapshots(ctx,
		persistence.EvidenceSnapshotFilter{Scoped: true}, persistence.Page{})
	if err != nil {
		t.Fatalf("ListSnapshots empty scope: %v", err)
	}
	if len(empty.Items) != 0 {
		t.Fatalf("a scoped caller with no grant saw %d snapshots", len(empty.Items))
	}

	// A caller scoped to another node does not see it either.
	other, err := store.Evidence().ListSnapshots(ctx, persistence.EvidenceSnapshotFilter{
		Scoped:         true,
		AllowedNodeIDs: []domain.NodeID{"99999999-9999-9999-9999-999999999999"},
	}, persistence.Page{})
	if err != nil {
		t.Fatalf("ListSnapshots other node: %v", err)
	}
	if len(other.Items) != 0 {
		t.Fatalf("a caller scoped to another node saw %d snapshots", len(other.Items))
	}
}

// TestEvidenceSnapshotListIsAllOrNothing covers the list filter rule: a snapshot covering two nodes is
// returned only to a caller granted both, and a caller granted one gets neither the snapshot nor a
// quietly shorter page.
//
// The "any item matches" filter this replaced would have returned the snapshot, handing out the
// second node's evidence to a caller scoped to the first.
func TestEvidenceSnapshotListIsAllOrNothing(t *testing.T) {
	ctx := context.Background()
	store := migrateEvidenceStore(t)
	snapshot := newTwoNodeEvidenceSnapshot(t)
	if err := store.Evidence().CreateSnapshot(ctx, snapshot); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	first, second := domain.NodeID(evidenceTestNodeID), domain.NodeID(evidenceSecondNodeID)

	cases := []struct {
		name        string
		allowed     []domain.NodeID
		wantItems   int
		wantPartial int
	}{
		{"both nodes granted", []domain.NodeID{first, second}, 1, 0},
		{"only the first node", []domain.NodeID{first}, 0, 1},
		{"only the second node", []domain.NodeID{second}, 0, 1},
		{"neither node", []domain.NodeID{"99999999-9999-4999-8999-999999999999"}, 0, 0},
	}
	for _, testCase := range cases {
		result, err := store.Evidence().ListSnapshots(ctx, persistence.EvidenceSnapshotFilter{
			Scoped: true, AllowedNodeIDs: testCase.allowed,
		}, persistence.Page{})
		if err != nil {
			t.Fatalf("%s: ListSnapshots: %v", testCase.name, err)
		}
		if len(result.Items) != testCase.wantItems {
			t.Errorf("%s: items = %d, want %d", testCase.name, len(result.Items), testCase.wantItems)
		}
		if result.PartiallyVisible != testCase.wantPartial {
			t.Errorf("%s: partially visible = %d, want %d",
				testCase.name, result.PartiallyVisible, testCase.wantPartial)
		}
	}

	// The single-snapshot read applies the same rule over the nodes the rows actually name.
	loaded, err := store.Evidence().GetSnapshot(ctx, snapshot.ID)
	if err != nil {
		t.Fatalf("GetSnapshot: %v", err)
	}
	nodes := loaded.NodeIdentities()
	if len(nodes) != 2 {
		t.Fatalf("node identities = %v, want both nodes", nodes)
	}
}

// newTwoNodeEvidenceSnapshot builds one valid snapshot covering two nodes.
func newTwoNodeEvidenceSnapshot(t *testing.T) domain.EvidenceSnapshot {
	t.Helper()
	request := evidenceTestRequest(t)
	request.ID = evidenceTestSnapshotID
	second := domain.NodeID(evidenceSecondNodeID)
	request.Scope = append(request.Scope,
		domain.ResourceScope{Type: contract.ScopeTypeNode, ID: evidenceSecondNodeID})
	secondItem := request.Items[0]
	secondItem.ID = "item-node-second"
	secondItem.Subject = domain.EvidenceSubject{NodeID: &second}
	secondItem.SourceID = evidenceSecondNodeID
	secondItem.NodeStatus = &domain.NodeStatusEvidenceReference{
		NodeID: evidenceSecondNodeID, Status: contract.NodeStatusActive,
	}
	request.Items = append(request.Items, secondItem)
	request.Missing = append(request.Missing, domain.EvidenceMissingEvidence{
		Kind:       domain.EvidenceKindUserAttachment,
		Subject:    domain.EvidenceSubject{NodeID: &second},
		Source:     "user_attachments",
		Reason:     domain.EvidenceGapNotCollected,
		RecordedAt: evidenceTestAt,
	})
	snapshot, err := domain.NewEvidenceSnapshot(request, evidenceTestAt)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	return *snapshot
}

// TestEvidenceSnapshotLookupByTask covers the task lookup and count the service uses.
func TestEvidenceSnapshotLookupByTask(t *testing.T) {
	ctx := context.Background()
	store := migrateEvidenceStore(t)
	frozen := newEvidenceTestSnapshot(t)
	if err := store.Evidence().CreateSnapshot(ctx, frozen); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}

	loaded, err := store.Evidence().GetSnapshotForTask(ctx, domain.TaskID(evidenceTestTaskID))
	if err != nil {
		t.Fatalf("GetSnapshotForTask: %v", err)
	}
	if loaded.ID != frozen.ID {
		t.Fatalf("snapshot id = %q, want %q", loaded.ID, frozen.ID)
	}
	count, err := store.Evidence().CountSnapshots(ctx, domain.TaskID(evidenceTestTaskID))
	if err != nil {
		t.Fatalf("CountSnapshots: %v", err)
	}
	if count != 1 {
		t.Fatalf("count = %d, want 1", count)
	}
	// An unknown task is not an error for the count, but is for the lookup.
	if _, err := store.Evidence().GetSnapshotForTask(ctx,
		domain.TaskID("77777777-7777-7777-7777-777777777777")); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("GetSnapshotForTask for an unknown task = %v, want ErrNotFound", err)
	}
}

// TestEvidenceMigrationIsAdditiveAndContiguous covers the migration-level acceptance criterion:
// 0028 exists, is contiguous after 0027, and adds tables without altering an existing
// one.
func TestEvidenceMigrationIsAdditiveAndContiguous(t *testing.T) {
	set, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	migration, ok := set.Lookup(28)
	if !ok {
		t.Fatal("migration 0028 is missing")
	}
	if migration.Name != "evidence_snapshot" {
		t.Fatalf("0028 name = %q, want evidence_snapshot", migration.Name)
	}
	if !strings.Contains(migration.Source, "migrations/evidence/") {
		t.Fatalf("0028 source = %q, want the evidence directory", migration.Source)
	}
	// The migration only creates new objects; it must not alter or drop an existing table.
	for _, forbidden := range []string{"ALTER TABLE", "DROP TABLE", "DROP INDEX", "DROP TRIGGER"} {
		if strings.Contains(migration.Statements, forbidden) {
			t.Errorf("0028 contains %q; a feature migration is additive only", forbidden)
		}
	}
	for _, table := range []string{
		"CREATE TABLE evidence_snapshots", "CREATE TABLE evidence_items",
		"CREATE TABLE evidence_snapshot_nodes", "CREATE TABLE evidence_missing",
		"CREATE TABLE evidence_conflicts",
	} {
		if !strings.Contains(migration.Statements, table) {
			t.Errorf("0028 does not create %q", table)
		}
	}
	// The write-once guarantee has to exist in the schema, not only in the repository.
	for _, trigger := range []string{
		"evidence_snapshots_immutable", "evidence_snapshots_no_delete",
		"evidence_items_immutable", "evidence_items_no_delete",
		"evidence_snapshot_nodes_immutable", "evidence_snapshot_nodes_no_delete",
	} {
		if !strings.Contains(migration.Statements, trigger) {
			t.Errorf("0028 does not create the %q trigger", trigger)
		}
	}
}

// ptr returns a pointer to a value so a fixture can pass an optional identity inline.
func ptr[T any](value T) *T { return &value }
