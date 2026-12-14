package sqlitestore_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// TestAuditTableIsAppendOnly proves the schema itself refuses to rewrite audit history.
//
// #33 owns the hash chain and the AuditService, but the append-only property is a storage invariant
// that has to exist before that Issue can rely on it, so it is created and tested here.
func TestAuditTableIsAppendOnly(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	hash := fakeHexHash("audit-chain-link")
	insert := `INSERT INTO audit_events
		(sequence, id, occurred_at, recorded_at, action, outcome, actor_kind, actor_id,
		 transport, sensitivity, prev_hash, hash)
		VALUES (1, '12121212-1212-1212-1212-121212121212', ?, ?, 'profile.preferences_updated',
			'success', 'user', '33333333-3333-3333-3333-333333333333', 'rest', 'internal', ?, ?)`
	instant := "2026-01-01T00:00:00.000000000Z"
	if _, err := store.Database().Writer().ExecContext(ctx, insert, instant, instant, hash, hash); err != nil {
		t.Fatalf("insert audit event: %v", err)
	}

	if _, err := store.Database().Writer().ExecContext(ctx,
		"UPDATE audit_events SET action = 'tampered' WHERE sequence = 1"); err == nil {
		t.Fatal("UPDATE on audit_events succeeded; the append-only trigger is missing")
	}
	if _, err := store.Database().Writer().ExecContext(ctx,
		"DELETE FROM audit_events WHERE sequence = 1"); err == nil {
		t.Fatal("DELETE on audit_events succeeded; the append-only trigger is missing")
	}

	// A duplicate sequence and a duplicate id are both refused rather than forking or rewriting.
	if _, err := store.Database().Writer().ExecContext(ctx, insert, instant, instant, hash, hash); err == nil {
		t.Fatal("a duplicate audit sequence was accepted")
	}

	// An event without chain linkage is refused: an unlinked record cannot be verified as evidence.
	unlinked := `INSERT INTO audit_events
		(sequence, id, occurred_at, recorded_at, action, outcome, actor_kind, actor_id,
		 transport, sensitivity, prev_hash, hash)
		VALUES (2, '13131313-1313-1313-1313-131313131313', ?, ?, 'profile.read',
			'success', 'user', '33333333-3333-3333-3333-333333333333', 'rest', 'internal', ?, '')`
	if _, err := store.Database().Writer().ExecContext(ctx, unlinked, instant, instant, hash); err == nil {
		t.Fatal("an audit event without a chain hash was accepted")
	}

	// An Agent action without its owning user is refused: the permission ceiling must stay visible.
	agentWithoutOwner := `INSERT INTO audit_events
		(sequence, id, occurred_at, recorded_at, action, outcome, actor_kind, actor_id,
		 transport, sensitivity, prev_hash, hash)
		VALUES (3, '14141414-1414-1414-1414-141414141414', ?, ?, 'task.reported',
			'success', 'agent', '15151515-1515-1515-1515-151515151515', 'agent', 'internal', ?, ?)`
	if _, err := store.Database().Writer().ExecContext(ctx, agentWithoutOwner, instant, instant, hash, hash); err == nil {
		t.Fatal("an Agent audit event without an owning user was accepted")
	}
}

// TestPlanContentIsImmutable proves an approved plan's content cannot change under its approval.
func TestPlanContentIsImmutable(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	insert := `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, impact_provenance,
		 created_by_kind, created_by_id, created_at, expires_at)
		VALUES ('21212121-2121-2121-2121-212121212121', 'package.upgrade', 'high', 'proposed',
			'sha256:abc', '[]', '[]', '{}',
			'{"source":"empty","graph_version":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}',
			'user', '22222222-2222-2222-2222-222222222222', ?, ?)`
	instant := "2026-01-01T00:00:00.000000000Z"
	if _, err := store.Database().Writer().ExecContext(ctx, insert, instant, instant); err != nil {
		t.Fatalf("insert plan: %v", err)
	}

	// Changing the content behind an unchanged fingerprint is exactly the bypass the trigger exists
	// to stop.
	if _, err := store.Database().Writer().ExecContext(ctx,
		"UPDATE plans SET steps = '[{\"step_id\":\"sneaky\"}]' WHERE id = '21212121-2121-2121-2121-212121212121'"); err == nil {
		t.Fatal("a plan's steps were rewritten; the immutability trigger is missing")
	}
	if _, err := store.Database().Writer().ExecContext(ctx,
		"UPDATE plans SET risk = 'low' WHERE id = '21212121-2121-2121-2121-212121212121'"); err == nil {
		t.Fatal("a plan's risk was downgraded; the immutability trigger is missing")
	}
	if _, err := store.Database().Writer().ExecContext(ctx,
		"UPDATE plans SET impact = '{\"depth_limit_reached\":true}' WHERE id = '21212121-2121-2121-2121-212121212121'"); err == nil {
		t.Fatal("a plan's impact snapshot was rewritten; the immutability trigger is missing")
	}
	if _, err := store.Database().Writer().ExecContext(ctx,
		"UPDATE plans SET impact_provenance = '{\"source\":\"graph\"}' WHERE id = '21212121-2121-2121-2121-212121212121'"); err == nil {
		t.Fatal("a plan's impact provenance was rewritten; the provenance trigger is missing")
	}

	// The lifecycle may still move, and the execution binding may still be written once.
	if _, err := store.Database().Writer().ExecContext(ctx,
		"UPDATE plans SET status = 'approved' WHERE id = '21212121-2121-2121-2121-212121212121'"); err != nil {
		t.Fatalf("lifecycle update was refused: %v", err)
	}
	if _, err := store.Database().Writer().ExecContext(ctx,
		"UPDATE plans SET task_id = '31313131-3131-3131-3131-313131313131' WHERE id = '21212121-2121-2121-2121-212121212121'"); err != nil {
		t.Fatalf("first task binding was refused: %v", err)
	}
	// A second execution is forbidden, which is what keeps "one Plan ID, one execution" true.
	if _, err := store.Database().Writer().ExecContext(ctx,
		"UPDATE plans SET task_id = '32323232-3232-3232-3232-323232323232' WHERE id = '21212121-2121-2121-2121-212121212121'"); err == nil {
		t.Fatal("a plan was rebound to a second task")
	}
}

// TestNodeGroupForeignKeyIsEnforced proves deletes respected by the schema.
func TestNodeGroupForeignKeyIsEnforced(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	group, err := domain.NewNodeGroup("51515151-5151-5151-5151-515151515151", "production", timeAt(t))
	if err != nil {
		t.Fatalf("construct group: %v", err)
	}
	if err := store.NodeGroups().CreateNodeGroup(ctx, *group); err != nil {
		t.Fatalf("create group: %v", err)
	}

	node, err := domain.NewNode("61616161-6161-6161-6161-616161616161", "web-1", timeAt(t))
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	node.NodeGroupID = &group.ID
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}

	// A group with a member cannot be deleted out from under the node.
	if _, err := store.Database().Writer().ExecContext(ctx,
		"DELETE FROM node_groups WHERE id = ?", group.ID); err == nil {
		t.Fatal("a node group with a member was deleted")
	}

	members, err := store.NodeGroups().CountMembers(ctx, group.ID)
	if err != nil {
		t.Fatalf("count members: %v", err)
	}
	if members != 1 {
		t.Errorf("member count = %d, want 1", members)
	}

	// A node cannot reference a group that does not exist.
	orphan, err := domain.NewNode("62626262-6262-6262-6262-626262626262", "web-2", timeAt(t))
	if err != nil {
		t.Fatalf("construct orphan: %v", err)
	}
	missing := domain.NodeGroupID("99999999-9999-9999-9999-999999999999")
	orphan.NodeGroupID = &missing
	if err := store.Nodes().CreateNode(ctx, *orphan); !errors.Is(err, persistence.ErrConflict) {
		t.Fatalf("creating a node with an unknown group returned %v, want ErrConflict", err)
	}
}

// TestPaginationIsStableAcrossWrites proves keyset pagination does not skip or repeat rows.
//
// OFFSET pagination shifts when a row is inserted before the cursor; a page that silently repeats or
// skips a node is a correctness bug in an inventory view.
func TestPaginationIsStableAcrossWrites(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	for index := 0; index < 10; index++ {
		node, err := domain.NewNode(
			nodeID(index), nodeName(index), timeAt(t))
		if err != nil {
			t.Fatalf("construct node %d: %v", index, err)
		}
		if err := store.Nodes().CreateNode(ctx, *node); err != nil {
			t.Fatalf("create node %d: %v", index, err)
		}
	}

	seen := make(map[domain.NodeID]bool, 10)
	page := persistence.Page{Limit: 3}
	for pages := 0; pages < 10; pages++ {
		result, err := store.Nodes().ListNodes(ctx, persistence.NodeFilter{}, page)
		if err != nil {
			t.Fatalf("list page %d: %v", pages, err)
		}
		for _, node := range result.Items {
			if seen[node.ID] {
				t.Fatalf("node %s was returned twice", node.ID)
			}
			seen[node.ID] = true
		}
		if !result.HasMore {
			break
		}
		// Insert a row that sorts before the cursor: offset pagination would re-return a row here.
		// The identifier includes the page number, because reusing one would fail the primary key on
		// the second iteration and hide the behaviour under test.
		intruder, err := domain.NewNode(fmt.Sprintf("00000000-0000-0000-0000-%012d", 900+pages), "aaa-intruder", timeAt(t))
		if err != nil {
			t.Fatalf("construct intruder: %v", err)
		}
		if err := store.Nodes().CreateNode(ctx, *intruder); err != nil {
			t.Fatalf("create intruder: %v", err)
		}
		page.Cursor = result.NextCursor
	}
	if len(seen) < 10 {
		t.Fatalf("pagination returned %d of 10 nodes", len(seen))
	}

	// An invalid cursor is rejected rather than silently restarting from the first page, because a
	// silent restart would make a client loop forever.
	if _, err := store.Nodes().ListNodes(ctx, persistence.NodeFilter{}, persistence.Page{Cursor: "not-base64!!"}); !errors.Is(err, persistence.ErrEmptyPage) {
		t.Fatalf("invalid cursor returned %v, want ErrEmptyPage", err)
	}
}

// TestUserDirectoryCaseInsensitiveUsername proves a login name cannot collide by case.
func TestUserDirectoryCaseInsensitiveUsername(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID:       "71717171-7171-7171-7171-717171717171",
		Username: "Sage",
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID:       "72727272-7272-7272-7272-727272727272",
		Username: "sage",
	})
	if !errors.Is(err, persistence.ErrConflict) {
		t.Fatalf("creating a case-variant username returned %v, want ErrConflict", err)
	}
	account, err := store.Users().GetUserByUsername(ctx, "SAGE")
	if err != nil {
		t.Fatalf("resolve username case-insensitively: %v", err)
	}
	if account.ID != "71717171-7171-7171-7171-717171717171" {
		t.Errorf("resolved the wrong account: %s", account.ID)
	}
}

// TestDeletedAccountCannotBeReactivated proves the terminal state is enforced in storage.
func TestDeletedAccountCannotBeReactivated(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "81818181-8181-8181-8181-818181818181", "departing")
	if err := store.Users().UpdateUserStatus(ctx, userID, persistence.UserStatusDisabled); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if err := store.Users().UpdateUserStatus(ctx, userID, persistence.UserStatusDeleted); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := store.Users().UpdateUserStatus(ctx, userID, persistence.UserStatusActive); !errors.Is(err, persistence.ErrConflict) {
		t.Fatalf("reactivating a deleted account returned %v, want ErrConflict", err)
	}
}

// TestAgentIdentityRequiresOwningUser proves the authorization ceiling cannot be omitted.
func TestAgentIdentityRequiresOwningUser(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "91919191-9191-9191-9191-919191919191", "agent-owner")
	node, err := domain.NewNode("a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1", "agent-host", timeAt(t))
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	identity, err := domain.NewAgentIdentity("b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1", node.ID,
		"fingerprint", domain.AgentKeyAlgorithm("ml-dsa-65"), timeAt(t))
	if err != nil {
		t.Fatalf("construct identity: %v", err)
	}

	if err := store.Agents().CreateAgentIdentity(ctx, *identity, ""); !errors.Is(err, persistence.ErrInvalidRecord) {
		t.Fatalf("creating an identity without an owning user returned %v, want ErrInvalidRecord", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, userID); err != nil {
		t.Fatalf("create identity: %v", err)
	}
	loaded, err := store.Agents().GetAgentIdentity(ctx, identity.ID)
	if err != nil {
		t.Fatalf("read identity: %v", err)
	}
	if loaded.Status() != identity.Status() {
		t.Errorf("status = %q, want %q", loaded.Status(), identity.Status())
	}
	if loaded.PublicKeyFingerprint != "fingerprint" {
		t.Errorf("fingerprint = %q", loaded.PublicKeyFingerprint)
	}
}

// TestEnrollmentTokenIsStoredAsHashOnly proves the plaintext cannot reach the database.
func TestEnrollmentTokenIsStoredAsHashOnly(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "c1c1c1c1-c1c1-c1c1-c1c1-c1c1c1c1c1c1", "enroller")
	node, err := domain.NewNode("d1d1d1d1-d1d1-d1d1-d1d1-d1d1d1d1d1d1", "enroll-host", timeAt(t))
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	enrollment, err := domain.NewEnrollment("e1e1e1e1-e1e1-e1e1-e1e1-e1e1e1e1e1e1", node.ID,
		timeAt(t).Add(time.Hour), domain.Principal{Kind: "user", ID: userID}, timeAt(t))
	if err != nil {
		t.Fatalf("construct enrollment: %v", err)
	}
	// The consuming Agent must exist: consumed_by_agent_id is a foreign key, so a made-up id would
	// fail the constraint instead of testing single-use consumption.
	agent, err := domain.NewAgentIdentity("f1f1f1f1-f1f1-f1f1-f1f1-f1f1f1f1f1f1", node.ID,
		"fingerprint", contract.AgentKeyAlgorithmMLDsaX65, timeAt(t))
	if err != nil {
		t.Fatalf("construct agent identity: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *agent, userID); err != nil {
		t.Fatalf("create agent identity: %v", err)
	}
	// The digest is computed rather than written as a literal: a hard-coded 64-character hex string
	// next to a variable named for a token trips a secret scanner, and it is not the point of the
	// test. Deriving it also shows that the repository accepts only the hash of the token.
	digest := sha256.Sum256([]byte("one-time-bootstrap-token"))
	tokenHash := hex.EncodeToString(digest[:])

	// A raw token is refused rather than stored: only a SHA-256 hash is accepted.
	if err := store.Enrollments().CreateEnrollment(ctx, *enrollment, "plaintext-token"); !errors.Is(err, persistence.ErrInvalidRecord) {
		t.Fatalf("storing a plaintext token returned %v, want ErrInvalidRecord", err)
	}
	if err := store.Enrollments().CreateEnrollment(ctx, *enrollment, tokenHash); err != nil {
		t.Fatalf("create enrollment: %v", err)
	}

	consumed, err := store.Enrollments().ConsumeEnrollment(ctx, enrollment.ID, agent.ID, timeAt(t))
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	if consumed.Status() != "consumed" {
		t.Errorf("status = %q, want consumed", consumed.Status())
	}
	// A replay fails instead of enrolling twice.
	if _, err := store.Enrollments().ConsumeEnrollment(ctx, enrollment.ID, agent.ID, timeAt(t)); !errors.Is(err, persistence.ErrConflict) {
		t.Fatalf("replayed consumption returned %v, want ErrConflict", err)
	}
}

// TestConcurrentEnrollmentConsumptionIsSingleUse proves the bootstrap cannot be consumed twice under
// concurrent delivery, which is the at-least-once delivery reality.
func TestConcurrentEnrollmentConsumptionIsSingleUse(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "c2c2c2c2-c2c2-c2c2-c2c2-c2c2c2c2c2c2", "racer")
	node, err := domain.NewNode("d2d2d2d2-d2d2-d2d2-d2d2-d2d2d2d2d2d2", "race-host", timeAt(t))
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	enrollment, err := domain.NewEnrollment("e2e2e2e2-e2e2-e2e2-e2e2-e2e2e2e2e2e2", node.ID,
		timeAt(t).Add(time.Hour), domain.Principal{Kind: "user", ID: userID}, timeAt(t))
	if err != nil {
		t.Fatalf("construct enrollment: %v", err)
	}
	if err := store.Enrollments().CreateEnrollment(ctx, *enrollment,
		fakeHexHash("bootstrap-token-for-the-race")); err != nil {
		t.Fatalf("create enrollment: %v", err)
	}

	const racers = 8
	agentIDs := make([]domain.AgentIdentityID, racers)
	for slot := 0; slot < racers; slot++ {
		agent, err := domain.NewAgentIdentity(agentIdentityID(slot), node.ID,
			"fingerprint", contract.AgentKeyAlgorithmMLDsaX65, timeAt(t))
		if err != nil {
			t.Fatalf("construct racer agent %d: %v", slot, err)
		}
		if err := store.Agents().CreateAgentIdentity(ctx, *agent, userID); err != nil {
			t.Fatalf("create racer agent %d: %v", slot, err)
		}
		agentIDs[slot] = agent.ID
	}
	results := make(chan error, racers)
	for index := 0; index < racers; index++ {
		go func(slot int) {
			_, err := store.Enrollments().ConsumeEnrollment(ctx, enrollment.ID, agentIDs[slot], timeAt(t))
			results <- err
		}(index)
	}
	succeeded := 0
	for index := 0; index < racers; index++ {
		if err := <-results; err == nil {
			succeeded++
		} else if !errors.Is(err, persistence.ErrConflict) {
			t.Errorf("racer error = %v, want ErrConflict", err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("%d racers consumed the enrollment, want exactly 1", succeeded)
	}
}

// agentIdentityID renders a stable agent identifier for index-driven tests.
func agentIdentityID(index int) domain.AgentIdentityID {
	return fmt.Sprintf("11111111-1111-1111-1111-%012d", index)
}

// timeAt returns a fixed UTC instant so tests are deterministic.
func timeAt(t *testing.T) domain.Timestamp {
	t.Helper()
	parsed, err := time.Parse("2006-01-02T15:04:05.000000000Z07:00", "2026-01-01T00:00:00.000000000Z")
	if err != nil {
		t.Fatalf("parse fixed instant: %v", err)
	}
	return parsed
}

// nodeID renders a stable node identifier for index-driven tests.
//
// The schema requires a 36-character lowercase identifier, so the test uses the same UUID shape the
// API produces rather than a readable label: a test that inserts a label would be testing a row the
// schema refuses.
func nodeID(index int) domain.NodeID {
	return fmt.Sprintf("00000000-0000-0000-0000-%012d", index)
}

// nodeName renders a stable display name for index-driven tests.
func nodeName(index int) string {
	return fmt.Sprintf("node-%02d", index)
}

// TestAgentCapabilityScopeAndConstraintsRoundTrip proves the authorization ceiling survives storage.
//
// A capability is not just a kind: its scope says which resources it applies to and its constraints
// say under what limits. Both columns exist and both were previously written as empty defaults, so a
// granted capability silently widened to "everything this kind allows" and Issue #31 would have had
// nothing to compare against the owning user's permissions.
func TestAgentCapabilityScopeAndConstraintsRoundTrip(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "a2a2a2a2-a2a2-a2a2-a2a2-a2a2a2a2a2a2", "capability-owner")
	node, err := domain.NewNode("b2b2b2b2-b2b2-b2b2-b2b2-b2b2b2b2b2b2", "capability-host", timeAt(t))
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	group, err := domain.NewNodeGroup("c2c2c2c2-c2c2-c2c2-c2c2-c2c2c2c2c2c2", "capability-group", timeAt(t))
	if err != nil {
		t.Fatalf("construct group: %v", err)
	}
	if err := store.NodeGroups().CreateNodeGroup(ctx, *group); err != nil {
		t.Fatalf("create group: %v", err)
	}

	identity, err := domain.NewAgentIdentity("d2d2d2d2-d2d2-d2d2-d2d2-d2d2d2d2d2d2", node.ID,
		"fingerprint", contract.AgentKeyAlgorithmMLDsaX65, timeAt(t))
	if err != nil {
		t.Fatalf("construct identity: %v", err)
	}
	want := []domain.AgentCapability{
		{
			Kind: contract.AgentCapabilityKindMetrics,
			Scope: []domain.ResourceScope{
				{Type: contract.ScopeTypeNode, ID: node.ID},
				{Type: contract.ScopeTypeNodeGroup, ID: group.ID},
			},
			Constraints: map[string]string{
				"interval":   "30s",
				"max_series": "5000",
			},
		},
		{
			Kind: contract.AgentCapabilityKindInventory,
			Scope: []domain.ResourceScope{
				{Type: contract.ScopeTypeInstance},
			},
			Constraints: map[string]string{},
		},
	}
	identity.Capabilities = want
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, userID); err != nil {
		t.Fatalf("create identity: %v", err)
	}

	loaded, err := store.Agents().GetAgentIdentity(ctx, identity.ID)
	if err != nil {
		t.Fatalf("read identity: %v", err)
	}
	if len(loaded.Capabilities) != len(want) {
		t.Fatalf("capability count = %d, want %d", len(loaded.Capabilities), len(want))
	}
	// Capabilities are ordered by kind on read, so compare by kind rather than by position.
	byKind := make(map[domain.AgentCapabilityKind]domain.AgentCapability, len(loaded.Capabilities))
	for _, capability := range loaded.Capabilities {
		byKind[capability.Kind] = capability
	}
	for _, expected := range want {
		actual, ok := byKind[expected.Kind]
		if !ok {
			t.Fatalf("capability %q is missing after a round trip", expected.Kind)
		}
		if len(actual.Scope) != len(expected.Scope) {
			t.Fatalf("capability %q scope count = %d, want %d", expected.Kind, len(actual.Scope), len(expected.Scope))
		}
		for index, scope := range expected.Scope {
			if actual.Scope[index] != scope {
				t.Errorf("capability %q scope %d = %+v, want %+v", expected.Kind, index, actual.Scope[index], scope)
			}
		}
		if !reflect.DeepEqual(expected.Constraints, actual.Constraints) {
			t.Errorf("capability %q constraints = %v, want %v", expected.Kind, actual.Constraints, expected.Constraints)
		}
	}

	// The stored columns are JSON of the right shape, not an empty default.
	var scopes, constraints string
	if err := store.Database().Reader().QueryRowContext(ctx,
		"SELECT scopes, constraints FROM agent_capabilities WHERE agent_id = ? AND kind = ?",
		identity.ID, string(contract.AgentCapabilityKindMetrics)).Scan(&scopes, &constraints); err != nil {
		t.Fatalf("read the stored capability: %v", err)
	}
	if !strings.Contains(scopes, string(contract.ScopeTypeNodeGroup)) {
		t.Errorf("stored scopes = %q, want the node-group scope", scopes)
	}
	if !strings.Contains(constraints, "max_series") {
		t.Errorf("stored constraints = %q, want the max_series limit", constraints)
	}
}

// TestAgentCapabilityRejectsUnusableScope proves an impossible grant is refused rather than stored.
func TestAgentCapabilityRejectsUnusableScope(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "e2e2e2e2-e2e2-e2e2-e2e2-e2e2e2e2e2e2", "scope-owner")
	node, err := domain.NewNode("f3f3f3f3-f3f3-f3f3-f3f3-f3f3f3f3f3f3", "scope-host", timeAt(t))
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	identity, err := domain.NewAgentIdentity("a3a3a3a3-a3a3-a3a3-a3a3-a3a3a3a3a3a3", node.ID,
		"fingerprint", contract.AgentKeyAlgorithmMLDsaX65, timeAt(t))
	if err != nil {
		t.Fatalf("construct identity: %v", err)
	}

	cases := []struct {
		name  string
		scope []domain.ResourceScope
	}{
		{name: "undeclared scope type", scope: []domain.ResourceScope{{Type: "planet", ID: "x"}}},
		{name: "missing resource identifier", scope: []domain.ResourceScope{{Type: contract.ScopeTypeNode}}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			candidate := *identity
			candidate.Capabilities = []domain.AgentCapability{{
				Kind:  contract.AgentCapabilityKindMetrics,
				Scope: test.scope,
			}}
			err := store.Agents().CreateAgentIdentity(ctx, candidate, userID)
			if !errors.Is(err, persistence.ErrInvalidRecord) {
				t.Fatalf("creating a capability with %s returned %v, want ErrInvalidRecord", test.name, err)
			}
		})
	}
}
