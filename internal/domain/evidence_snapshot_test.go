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

// Issue #44 evidence snapshot model.
//
// These tests exercise the rules the storage layer and #46 rely on: a frozen snapshot cannot be
// modified, every item traces back to its original row, a core kind cannot be missing, a content
// digest detects a change, and two disagreeing sources are both retained.

// evidenceDigest returns a stable lowercase hex SHA-256 for a seed.
//
// It is derived rather than written as a literal so no hard-coded 64-character hex string in the
// tests can be mistaken for a real digest by the repository's secret scanner.
func evidenceDigest(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

// coreEvidenceItems builds one complete core set for the given task, plan fingerprint and audit
// interval, so a test can add or remove exactly the item it cares about.
func coreEvidenceItems(t *testing.T, collectedAt time.Time) []domain.EvidenceItem {
	t.Helper()
	nodeID := domain.NodeID("node-1")
	return []domain.EvidenceItem{
		{
			ID:          "item-node",
			Kind:        domain.EvidenceKindNodeStatus,
			Subject:     domain.EvidenceSubject{NodeID: &nodeID},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    "node-1",
			Collector:   "control_plane",
			CollectedAt: collectedAt,
			NodeStatus: &domain.NodeStatusEvidenceReference{
				NodeID: "node-1",
				Status: contract.NodeStatusActive,
				ClockSync: domain.ClockSyncState{
					Synchronized: true, Confidence: "high",
				},
			},
		},
		{
			ID:          "item-config",
			Kind:        domain.EvidenceKindConfigFingerprint,
			Subject:     domain.EvidenceSubject{NodeID: &nodeID},
			Source:      domain.EvidenceSourceAgentCollected,
			SourceID:    "drift:node-1:systemd_unit:sshd.service",
			Collector:   "agent-1",
			CollectedAt: collectedAt,
			ConfigDrift: &domain.ConfigFingerprintReference{
				NodeID:             "node-1",
				ResourceKind:       "systemd_unit",
				ResourceKey:        "sshd.service",
				FingerprintVersion: "v1",
				DiffDigest:         evidenceDigest("diff"),
				FieldCount:         2,
			},
		},
		{
			ID:          "item-task",
			Kind:        domain.EvidenceKindTaskRecord,
			Subject:     domain.EvidenceSubject{TaskID: ptr(domain.TaskID("task-1"))},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    "task-1",
			Collector:   "control_plane",
			CollectedAt: collectedAt,
			Task: &domain.TaskEvidenceReference{
				TaskID:    "task-1",
				TaskType:  "package.upgrade",
				Status:    contract.TaskStatusSucceeded,
				CreatedAt: collectedAt.Add(-time.Hour),
			},
		},
		{
			ID:          "item-approval",
			Kind:        domain.EvidenceKindApprovalRecord,
			Subject:     domain.EvidenceSubject{ApprovalID: ptr(domain.ApprovalID("approval-1"))},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    "approval-1",
			Collector:   "control_plane",
			CollectedAt: collectedAt,
			Approval: &domain.ApprovalEvidenceReference{
				ApprovalID: "approval-1",
				PlanID:     "plan-1",
				Status:     contract.ApprovalStatusGranted,
			},
		},
		{
			ID:          "item-audit",
			Kind:        domain.EvidenceKindAuditChainPosition,
			Subject:     domain.EvidenceSubject{TaskID: ptr(domain.TaskID("task-1"))},
			Source:      domain.EvidenceSourceControlPlane,
			SourceID:    "audit:1..4",
			Collector:   "control_plane",
			CollectedAt: collectedAt,
			AuditChain: &domain.AuditChainPosition{
				FirstSequence: 1,
				LastSequence:  4,
				CheckpointID:  "checkpoint-1",
				EventCount:    4,
			},
		},
	}
}

// snapshotRequest builds a request with the complete core set.
func snapshotRequest(t *testing.T, id string, items []domain.EvidenceItem,
	cutoff time.Time) domain.EvidenceSnapshotRequest {
	t.Helper()
	planID := domain.PlanID("plan-1")
	return domain.EvidenceSnapshotRequest{
		ID:              id,
		TaskID:          "task-1",
		PlanID:          &planID,
		PlanFingerprint: "sha256:plan",
		Scope: []domain.ResourceScope{
			{Type: contract.ScopeTypeNode, ID: "node-1"},
		},
		CutoffAt:  cutoff,
		CreatedBy: userPrincipal(t),
		Items:     items,
		AuditChain: domain.AuditChainPosition{
			FirstSequence: 1,
			LastSequence:  4,
			CheckpointID:  "checkpoint-1",
			EventCount:    4,
		},
	}
}

// TestEvidenceSnapshotFreezesScopeCutoffAndContent covers the write-once rule and the frozen
// coverage: a created snapshot carries its scope, cutoff and digest, and nothing can widen them.
func TestEvidenceSnapshotFreezesScopeCutoffAndContent(t *testing.T) {
	collectedAt := fixedNow
	cutoff := fixedNow
	request := snapshotRequest(t, "snapshot-1", coreEvidenceItems(t, collectedAt), cutoff)

	snapshot, err := domain.NewEvidenceSnapshot(request, collectedAt)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	if snapshot.ContentDigest == "" {
		t.Fatal("a frozen snapshot must carry a content digest")
	}
	if !snapshot.CutoffAt.Equal(cutoff) {
		t.Fatalf("cutoff = %s, want %s", snapshot.CutoffAt, cutoff)
	}
	if !snapshot.CollectedAt.Equal(collectedAt) {
		t.Fatalf("collected_at = %s, want %s", snapshot.CollectedAt, collectedAt)
	}
	if len(snapshot.Scope) != 1 {
		t.Fatalf("scope = %+v", snapshot.Scope)
	}
	if err := snapshot.Verify(); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// The frozen value is copied: mutating the caller's slice must not reach the snapshot.
	request.Scope[0].ID = "node-2"
	if snapshot.Scope[0].ID != "node-1" {
		t.Fatal("the snapshot scope aliases the caller's slice")
	}

	// Evidence collected after the cutoff can never join this snapshot.
	late := append(coreEvidenceItems(t, collectedAt), domain.EvidenceItem{
		ID:          "item-late",
		Kind:        domain.EvidenceKindUserAttachment,
		Subject:     domain.EvidenceSubject{NodeID: ptr(domain.NodeID("node-1"))},
		Source:      domain.EvidenceSourceUserUploaded,
		SourceID:    "attachment-1",
		Collector:   "user-1",
		CollectedAt: cutoff.Add(time.Minute),
	})
	if _, err := domain.NewEvidenceSnapshot(
		snapshotRequest(t, "snapshot-2", late, cutoff), collectedAt); err == nil {
		t.Fatal("an item collected after the cutoff was accepted")
	}
}

// TestEvidenceSnapshotContentDigestDetectsATamperedItem covers the integrity rule: any change to a
// frozen item changes the recomputed digest, so a modified snapshot cannot pass verification.
func TestEvidenceSnapshotContentDigestDetectsATamperedItem(t *testing.T) {
	snapshot, err := domain.NewEvidenceSnapshot(
		snapshotRequest(t, "snapshot-1", coreEvidenceItems(t, fixedNow), fixedNow), fixedNow)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	original := snapshot.ContentDigest

	// The snapshot sorts its items, so locate one by identity rather than by position.
	index := -1
	for position, item := range snapshot.Items {
		if item.ID == "item-node" {
			index = position
		}
	}
	if index < 0 {
		t.Fatal("the frozen snapshot lost its node status item")
	}

	// Change a provenance field without recomputing the digest: verification must fail.
	snapshot.Items[index].SourceID = "someone-else"
	err = snapshot.Verify()
	if !errors.Is(err, domain.ErrEvidenceIntegrity) {
		t.Fatalf("Verify after tampering = %v, want ErrEvidenceIntegrity", err)
	}

	// Restore the value: the same content produces the same digest again, which is what makes the
	// digest comparable across a restart.
	snapshot.Items[index].SourceID = "node-1"
	if err := snapshot.Verify(); err != nil {
		t.Fatalf("Verify after restoring content: %v", err)
	}
	if snapshot.ContentDigest != original {
		t.Fatalf("digest changed for identical content: %s vs %s", snapshot.ContentDigest, original)
	}
}

// TestEvidenceSnapshotDigestIsOrderIndependent proves the digest depends on content, not on the
// order items happened to be collected in.
func TestEvidenceSnapshotDigestIsOrderIndependent(t *testing.T) {
	items := coreEvidenceItems(t, fixedNow)
	reversed := make([]domain.EvidenceItem, len(items))
	for i, item := range items {
		reversed[len(items)-1-i] = item
	}
	first, err := domain.NewEvidenceSnapshot(
		snapshotRequest(t, "snapshot-1", items, fixedNow), fixedNow)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	second, err := domain.NewEvidenceSnapshot(
		snapshotRequest(t, "snapshot-1", reversed, fixedNow), fixedNow)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	if first.ContentDigest != second.ContentDigest {
		t.Fatalf("digest depends on item order: %s vs %s",
			first.ContentDigest, second.ContentDigest)
	}
	// A different snapshot identity is different content.
	third, err := domain.NewEvidenceSnapshot(
		snapshotRequest(t, "snapshot-2", items, fixedNow), fixedNow)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	if third.ContentDigest == first.ContentDigest {
		t.Fatal("two different snapshot ids produced the same digest")
	}
}

// TestEvidenceSnapshotDigestIgnoresTheCollectionInstant covers the documented exclusion: two
// collections of the same evidence describe the same content even when they ran at different
// instants, so #46 can compare a manifest with a snapshot without a false mismatch. The instant is
// still stored; it is simply not content.
func TestEvidenceSnapshotDigestIgnoresTheCollectionInstant(t *testing.T) {
	items := coreEvidenceItems(t, fixedNow)
	first, err := domain.NewEvidenceSnapshot(
		snapshotRequest(t, "snapshot-1", items, fixedNow), fixedNow)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	later := fixedNow.Add(2 * time.Hour)
	// The items keep their own instants; only the snapshot's collection instant moves.
	second, err := domain.NewEvidenceSnapshot(
		snapshotRequest(t, "snapshot-1", items, fixedNow), later)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	if !second.CollectedAt.After(first.CollectedAt) {
		t.Fatalf("collection instant did not move: %s vs %s", second.CollectedAt, first.CollectedAt)
	}
	if first.ContentDigest != second.ContentDigest {
		t.Fatalf("the collection instant changed the digest: %s vs %s",
			first.ContentDigest, second.ContentDigest)
	}
}

// TestEvidenceSnapshotDigestIsOrderIndependentForGaps covers the gap half of the canonical encoding:
// one snapshot may declare the same kind of gap for several subjects, so ordering by kind alone is
// not enough and two equal gap sets must produce one digest whatever order they arrived in.
func TestEvidenceSnapshotDigestIsOrderIndependentForGaps(t *testing.T) {
	items := coreEvidenceItems(t, fixedNow)
	nodeA, nodeB := domain.NodeID("node-a"), domain.NodeID("node-b")
	first := domain.EvidenceMissingEvidence{
		Kind: domain.EvidenceKindLogFragment, Subject: domain.EvidenceSubject{NodeID: &nodeA},
		Source: "agent_logs", Reason: domain.EvidenceGapRetentionElapsed, RecordedAt: fixedNow,
	}
	second := domain.EvidenceMissingEvidence{
		Kind: domain.EvidenceKindLogFragment, Subject: domain.EvidenceSubject{NodeID: &nodeB},
		Source: "agent_logs", Reason: domain.EvidenceGapRetentionElapsed, RecordedAt: fixedNow,
	}
	third := domain.EvidenceMissingEvidence{
		Kind: domain.EvidenceKindUserAttachment, Subject: domain.EvidenceSubject{NodeID: &nodeA},
		Source: "user_attachments", Reason: domain.EvidenceGapNotCollected, RecordedAt: fixedNow,
	}

	build := func(id string, gaps []domain.EvidenceMissingEvidence) domain.EvidenceSnapshot {
		request := snapshotRequest(t, id, items, fixedNow)
		request.Scope = append(request.Scope,
			domain.ResourceScope{Type: contract.ScopeTypeNode, ID: "node-a"},
			domain.ResourceScope{Type: contract.ScopeTypeNode, ID: "node-b"},
		)
		request.Missing = gaps
		snapshot, err := domain.NewEvidenceSnapshot(request, fixedNow)
		if err != nil {
			t.Fatalf("NewEvidenceSnapshot: %v", err)
		}
		return *snapshot
	}

	ordered := build("snapshot-1", []domain.EvidenceMissingEvidence{first, second, third})
	shuffled := build("snapshot-1", []domain.EvidenceMissingEvidence{third, first, second})
	if ordered.ContentDigest != shuffled.ContentDigest {
		t.Fatalf("the digest depends on gap order: %s vs %s",
			ordered.ContentDigest, shuffled.ContentDigest)
	}
	// A different gap set is different content.
	changed := build("snapshot-1", []domain.EvidenceMissingEvidence{first, third})
	if changed.ContentDigest == ordered.ContentDigest {
		t.Fatal("dropping a declared gap did not change the digest")
	}
}

// TestEvidenceSnapshotRefusesAnItemOutsideItsScope covers the write-path guard that makes a
// mixed-scope snapshot impossible: an item about a node the frozen scope omits is refused, because a
// write-once snapshot could never be narrowed afterwards and every read would disclose it.
func TestEvidenceSnapshotRefusesAnItemOutsideItsScope(t *testing.T) {
	items := coreEvidenceItems(t, fixedNow)
	outside := domain.NodeID("node-outside")

	// A node-status item for a node the scope does not name.
	for index, item := range items {
		if item.Kind != domain.EvidenceKindNodeStatus {
			continue
		}
		moved := items[index]
		moved.Subject = domain.EvidenceSubject{NodeID: &outside}
		moved.NodeStatus = &domain.NodeStatusEvidenceReference{
			NodeID: outside, Status: contract.NodeStatusActive,
		}
		broken := append(append([]domain.EvidenceItem(nil), items[:index]...),
			append([]domain.EvidenceItem{moved}, items[index+1:]...)...)
		if _, err := domain.NewEvidenceSnapshot(
			snapshotRequest(t, "snapshot-1", broken, fixedNow), fixedNow); err == nil {
			t.Fatal("an item about a node outside the frozen scope was accepted")
		}
	}

	// The same rule for a kind whose node identity lives in its reference rather than its subject.
	for index, item := range items {
		if item.Kind != domain.EvidenceKindConfigFingerprint {
			continue
		}
		moved := items[index]
		moved.Subject = domain.EvidenceSubject{}
		moved.Subject.TaskID = ptr(domain.TaskID("task-1"))
		moved.ConfigDrift = &domain.ConfigFingerprintReference{
			NodeID: outside, ResourceKind: "systemd_unit", ResourceKey: "sshd.service",
			FingerprintVersion: "v1", DiffDigest: evidenceDigest("diff"), FieldCount: 1,
		}
		broken := append(append([]domain.EvidenceItem(nil), items[:index]...),
			append([]domain.EvidenceItem{moved}, items[index+1:]...)...)
		if _, err := domain.NewEvidenceSnapshot(
			snapshotRequest(t, "snapshot-1", broken, fixedNow), fixedNow); err == nil {
			t.Fatal("a reference to a node outside the frozen scope was accepted")
		}
	}

	// A declared gap naming an out-of-scope node is refused too.
	request := snapshotRequest(t, "snapshot-1", items, fixedNow)
	request.Missing = []domain.EvidenceMissingEvidence{{
		Kind:       domain.EvidenceKindLogFragment,
		Subject:    domain.EvidenceSubject{NodeID: &outside},
		Source:     "agent_logs",
		Reason:     domain.EvidenceGapNotCollected,
		RecordedAt: fixedNow,
	}}
	if _, err := domain.NewEvidenceSnapshot(request, fixedNow); err == nil {
		t.Fatal("a declared gap for a node outside the frozen scope was accepted")
	}
}

// TestEvidenceCoreKindCannotBeMissingOrPartial covers the mandatory-core rule.
func TestEvidenceCoreKindCannotBeMissingOrPartial(t *testing.T) {
	items := coreEvidenceItems(t, fixedNow)
	for index, item := range items {
		if item.Kind != domain.EvidenceKindApprovalRecord {
			continue
		}
		without := append(append([]domain.EvidenceItem(nil), items[:index]...), items[index+1:]...)
		if _, err := domain.NewEvidenceSnapshot(
			snapshotRequest(t, "snapshot-1", without, fixedNow), fixedNow); err == nil {
			t.Fatalf("a snapshot without the %q core kind was accepted", item.Kind)
		}
	}
	// A partial core item is not a substitute for a complete one.
	partial := coreEvidenceItems(t, fixedNow)
	partial[0].Partial = true
	partial[0].GapReason = domain.EvidenceGapPermissionDenied
	if _, err := domain.NewEvidenceSnapshot(
		snapshotRequest(t, "snapshot-1", partial, fixedNow), fixedNow); err == nil {
		t.Fatal("a partial core item was accepted as complete core evidence")
	}
	// The same rule is exposed as a method so a reader can re-check a stored snapshot.
	snapshot, err := domain.NewEvidenceSnapshot(
		snapshotRequest(t, "snapshot-1", items, fixedNow), fixedNow)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	if err := snapshot.ValidateCore(); err != nil {
		t.Fatalf("ValidateCore on a complete snapshot: %v", err)
	}
}

// TestEvidenceOptionalKindMayBeMissingWithReason covers the "partial only with reason" rule for
// optional evidence, which is the difference between "not applicable" and "lost".
func TestEvidenceOptionalKindMayBeMissingWithReason(t *testing.T) {
	request := snapshotRequest(t, "snapshot-1", coreEvidenceItems(t, fixedNow), fixedNow)
	request.Missing = []domain.EvidenceMissingEvidence{{
		Kind:       domain.EvidenceKindLogFragment,
		Subject:    domain.EvidenceSubject{NodeID: ptr(domain.NodeID("node-1"))},
		Source:     "agent_logs",
		Reason:     domain.EvidenceGapRetentionElapsed,
		RecordedAt: fixedNow,
		Detail:     "source retention window closed before the export",
	}}
	if _, err := domain.NewEvidenceSnapshot(request, fixedNow); err != nil {
		t.Fatalf("a declared optional gap was rejected: %v", err)
	}

	// A core kind can never be recorded as missing; that is a blocked snapshot, not a gap.
	request.Missing[0].Kind = domain.EvidenceKindTaskRecord
	if _, err := domain.NewEvidenceSnapshot(request, fixedNow); err == nil {
		t.Fatal("a core kind was accepted as a declared gap")
	}

	// A gap without a reason or a time is unexplained and refused.
	request.Missing[0].Kind = domain.EvidenceKindLogFragment
	request.Missing[0].Reason = ""
	if _, err := domain.NewEvidenceSnapshot(request, fixedNow); err == nil {
		t.Fatal("a gap without a reason was accepted")
	}
	request.Missing[0].Reason = domain.EvidenceGapRetentionElapsed
	request.Missing[0].RecordedAt = domain.Timestamp{}
	if _, err := domain.NewEvidenceSnapshot(request, fixedNow); err == nil {
		t.Fatal("a gap without a recorded instant was accepted")
	}
}

// TestEvidenceItemRequiresATraceableSource covers the provenance rule: every item names the
// original record, who collected it and when.
func TestEvidenceItemRequiresATraceableSource(t *testing.T) {
	cases := map[string]func(*domain.EvidenceItem){
		"no source id":        func(item *domain.EvidenceItem) { item.SourceID = "" },
		"no collector":        func(item *domain.EvidenceItem) { item.Collector = "" },
		"no instant":          func(item *domain.EvidenceItem) { item.CollectedAt = domain.Timestamp{} },
		"no subject":          func(item *domain.EvidenceItem) { item.Subject = domain.EvidenceSubject{} },
		"bad source":          func(item *domain.EvidenceItem) { item.Source = "somewhere" },
		"bad kind":            func(item *domain.EvidenceItem) { item.Kind = "vibes" },
		"borrowed ref":        func(item *domain.EvidenceItem) { item.Task = &domain.TaskEvidenceReference{} },
		"missing ref":         func(item *domain.EvidenceItem) { item.NodeStatus = nil },
		"bad digest":          func(item *domain.EvidenceItem) { item.ContentDigest = "not-a-digest" },
		"unexplained partial": func(item *domain.EvidenceItem) { item.Partial = true },
	}
	for name, mutate := range cases {
		items := coreEvidenceItems(t, fixedNow)
		mutate(&items[0])
		if _, err := domain.NewEvidenceSnapshot(
			snapshotRequest(t, "snapshot-1", items, fixedNow), fixedNow); err == nil {
			t.Errorf("%s: an untraceable evidence item was accepted", name)
		}
	}

	// A derived copy must explain its processing chain; the original never claims one.
	items := coreEvidenceItems(t, fixedNow)
	items[1].Source = domain.EvidenceSourceFleetOpsProcessed
	if _, err := domain.NewEvidenceSnapshot(
		snapshotRequest(t, "snapshot-1", items, fixedNow), fixedNow); err == nil {
		t.Fatal("a processed item without a processing chain was accepted")
	}
	items[1].ProcessingChain = []domain.EvidenceProcessingStep{{
		Action:     "redact",
		Profile:    contract.RedactionProfileStandard,
		Rules:      []contract.RedactionRule{contract.RedactionRuleCredentialKeyName},
		FieldCount: 1,
		At:         fixedNow,
	}}
	if _, err := domain.NewEvidenceSnapshot(
		snapshotRequest(t, "snapshot-1", items, fixedNow), fixedNow); err != nil {
		t.Fatalf("a processed item with a processing chain was rejected: %v", err)
	}
}

// TestEvidenceConflictingSourcesAreBothRetained covers the "never silently pick a winner" rule.
func TestEvidenceConflictingSourcesAreBothRetained(t *testing.T) {
	items := coreEvidenceItems(t, fixedNow)
	nodeID := domain.NodeID("node-1")
	first := items[0]
	first.ID = "item-node-a"
	first.Source = domain.EvidenceSourceAgentCollected
	first.SourceID = "agent-a"
	first.Collector = "agent-a"
	first.ContentDigest = evidenceDigest("agent-a-says-running")
	second := first
	second.ID = "item-node-b"
	second.SourceID = "agent-b"
	second.Collector = "agent-b"
	second.ContentDigest = evidenceDigest("agent-b-says-failed")
	second.NodeStatus = &domain.NodeStatusEvidenceReference{
		NodeID: "node-1",
		Status: contract.NodeStatusDisabled,
	}

	// Replace the single core node-status item with the two disagreeing ones.
	conflicted := append([]domain.EvidenceItem{first, second}, items[1:]...)
	snapshot, err := domain.NewEvidenceSnapshot(
		snapshotRequest(t, "snapshot-1", conflicted, fixedNow), fixedNow)
	if err != nil {
		t.Fatalf("NewEvidenceSnapshot: %v", err)
	}
	// Both sources survive.
	if len(snapshot.Items) != len(conflicted) {
		t.Fatalf("items = %d, want %d; a conflicting source was dropped",
			len(snapshot.Items), len(conflicted))
	}
	if len(snapshot.Conflicts) != 1 {
		t.Fatalf("conflicts = %d, want 1", len(snapshot.Conflicts))
	}
	conflict := snapshot.Conflicts[0]
	if conflict.Kind != domain.EvidenceKindNodeStatus {
		t.Fatalf("conflict kind = %q", conflict.Kind)
	}
	if len(conflict.ItemIDs) != 2 {
		t.Fatalf("conflict items = %v, want both sources", conflict.ItemIDs)
	}
	if err := conflict.Validate(); err != nil {
		t.Fatalf("conflict Validate: %v", err)
	}
	// Neither item is marked as the winner: no field claims one supersedes the other.
	for _, item := range snapshot.Items {
		if item.ID == "item-node-a" || item.ID == "item-node-b" {
			if item.SourceID == "" {
				t.Fatal("a conflicting source lost its identity")
			}
		}
	}
	_ = nodeID

	// Agreement is not a conflict: same content digest and same source is one fact.
	agreeing := append([]domain.EvidenceItem{first, first}, items[1:]...)
	agreeing[1].ID = "item-node-a2"
	if _, err := domain.NewEvidenceSnapshot(
		snapshotRequest(t, "snapshot-3", agreeing, fixedNow), fixedNow); err != nil {
		t.Fatalf("NewEvidenceSnapshot with agreeing sources: %v", err)
	}
}

// TestEvidenceAuditChainPositionMustBeCoherent covers the reference-to-#33 rule: the snapshot
// records an interval or a checkpoint, and an incoherent interval is refused.
func TestEvidenceAuditChainPositionMustBeCoherent(t *testing.T) {
	position := domain.AuditChainPosition{FirstSequence: 5, LastSequence: 8, EventCount: 4}
	if err := position.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !position.Covers(6) || position.Covers(9) {
		t.Fatal("Covers is wrong")
	}
	for name, broken := range map[string]domain.AuditChainPosition{
		"zero first":     {FirstSequence: 0, LastSequence: 3, EventCount: 4},
		"reversed":       {FirstSequence: 8, LastSequence: 5, EventCount: 0},
		"count mismatch": {FirstSequence: 1, LastSequence: 4, EventCount: 3},
	} {
		if err := broken.Validate(); err == nil {
			t.Errorf("%s: an incoherent audit position was accepted", name)
		}
	}
	// The snapshot refuses an incoherent position outright.
	request := snapshotRequest(t, "snapshot-1", coreEvidenceItems(t, fixedNow), fixedNow)
	request.AuditChain = domain.AuditChainPosition{FirstSequence: 3, LastSequence: 1}
	if _, err := domain.NewEvidenceSnapshot(request, fixedNow); err == nil {
		t.Fatal("a snapshot with an incoherent audit interval was accepted")
	}
}

// TestEvidenceSnapshotRequiresAnIdentityAndScope keeps the identity rules structural.
func TestEvidenceSnapshotRequiresAnIdentityAndScope(t *testing.T) {
	base := snapshotRequest(t, "snapshot-1", coreEvidenceItems(t, fixedNow), fixedNow)

	noID := base
	noID.ID = ""
	if _, err := domain.NewEvidenceSnapshot(noID, fixedNow); err == nil {
		t.Fatal("a snapshot without an id was accepted")
	}
	noTask := base
	noTask.TaskID = ""
	if _, err := domain.NewEvidenceSnapshot(noTask, fixedNow); err == nil {
		t.Fatal("a snapshot without a task id was accepted")
	}
	noScope := base
	noScope.Scope = nil
	if _, err := domain.NewEvidenceSnapshot(noScope, fixedNow); err == nil {
		t.Fatal("a snapshot without a scope was accepted")
	}
	noCutoff := base
	noCutoff.CutoffAt = domain.Timestamp{}
	if _, err := domain.NewEvidenceSnapshot(noCutoff, fixedNow); err == nil {
		t.Fatal("a snapshot without a cutoff was accepted")
	}
	futureCutoff := base
	futureCutoff.CutoffAt = fixedNow.Add(time.Hour)
	if _, err := domain.NewEvidenceSnapshot(futureCutoff, fixedNow); err == nil {
		t.Fatal("a snapshot with a future cutoff was accepted")
	}
	// A duplicate item id would make the digest ambiguous.
	duplicated := base
	duplicated.Items = append(append([]domain.EvidenceItem(nil), base.Items...), base.Items[0])
	if _, err := domain.NewEvidenceSnapshot(duplicated, fixedNow); err == nil {
		t.Fatal("a repeated evidence item id was accepted")
	}
}
