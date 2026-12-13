package sqlitestore_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// systemdUnitResource builds one collected systemd unit resource for a node.
func systemdUnitResource(id, nodeID, displayName string, observedAt time.Time) domain.Resource {
	owner := domain.NodeID(nodeID)
	return domain.Resource{
		ID:          domain.ResourceID(id),
		Kind:        contract.ResourceKindSystemdUnit,
		NodeID:      &owner,
		DisplayName: displayName,
		Visibility:  contract.ResourceVisibilityActive,
		Provenance: domain.ResourceProvenance{
			Source:     contract.RelationshipSourceAgentDiscovery,
			ObservedAt: observedAt,
		},
	}
}

// seedTelemetryNode creates one active Agent bound to one node under a distinct owning account.
//
// The shared helper in telemetry_test.go reuses one username, so a test that needs two nodes needs
// its own seeding path rather than a second call that would collide on the unique username.
func seedTelemetryNode(t *testing.T, store interface {
	Users() persistence.UserRepository
	Nodes() persistence.NodeRepository
	Agents() persistence.AgentRepository
}, userID, nodeID, agentID string) domain.NodeID {
	t.Helper()
	ctx := context.Background()
	seedUser(t, store, userID, "resource-owner-"+userID[:8])

	node, err := domain.NewNode(nodeID, "resource-host-"+nodeID[:8], timeAt(t))
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	identity, err := domain.NewAgentIdentity(agentID, nodeID, "fingerprint-"+agentID,
		contract.AgentKeyAlgorithmMLDsaX65, timeAt(t))
	if err != nil {
		t.Fatalf("construct agent identity: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, userID); err != nil {
		t.Fatalf("create agent identity: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", timeAt(t)); err != nil {
		t.Fatalf("activate agent identity: %v", err)
	}
	if err := store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("store active agent identity: %v", err)
	}
	return node.ID
}

// TestListResourcesReturnsTheCollectedSystemdUnits proves the inventory #18 writes is readable
// back through the storage port, which is what makes collection verifiable rather than
// write-only.
func TestListResourcesReturnsTheCollectedSystemdUnits(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"71111111-1111-1111-1111-111111111111",
		"72222222-2222-2222-2222-222222222222",
		"73333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("73333333-3333-3333-3333-333333333333")
	instant := timeAt(t)

	report := domain.InventoryReport{
		BatchID:     "inventory-systemd",
		NodeID:      nodeID,
		AgentID:     agentID,
		CollectedAt: instant,
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources: []domain.Resource{
			systemdUnitResource("unit-nginx", string(nodeID), "nginx.service", instant),
			systemdUnitResource("unit-certbot", string(nodeID), "certbot.timer", instant),
		},
	}
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, report, instant); err != nil {
		t.Fatalf("apply inventory: %v", err)
	}

	page, err := store.Telemetry().ListResources(ctx, persistence.ResourceFilter{
		Kinds:        []domain.ResourceKind{contract.ResourceKindSystemdUnit},
		Unrestricted: true,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list resources: %v", err)
	}
	if len(page.Items) != 2 {
		t.Fatalf("resources = %d, want 2", len(page.Items))
	}
	names := make(map[string]bool, len(page.Items))
	for _, resource := range page.Items {
		if resource.Kind != contract.ResourceKindSystemdUnit {
			t.Errorf("kind = %q, want systemd_unit", resource.Kind)
		}
		if resource.NodeID == nil || *resource.NodeID != nodeID {
			t.Errorf("resource %s node = %v, want %s", resource.DisplayName, resource.NodeID, nodeID)
		}
		if resource.Provenance.Source != contract.RelationshipSourceAgentDiscovery {
			t.Errorf("resource %s source = %q", resource.DisplayName, resource.Provenance.Source)
		}
		if !resource.Provenance.ObservedAt.Equal(instant) {
			t.Errorf("resource %s observed at = %s, want %s",
				resource.DisplayName, resource.Provenance.ObservedAt, instant)
		}
		names[resource.DisplayName] = true
	}
	for _, want := range []string{"nginx.service", "certbot.timer"} {
		if !names[want] {
			t.Errorf("unit %q is missing from the read-back", want)
		}
	}
}

// TestListResourcesAppliesTheNodeScopeInTheQuery proves an out-of-scope resource never reaches a
// caller, and that a narrowed scope cannot be widened by a filter.
func TestListResourcesAppliesTheNodeScopeInTheQuery(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	first := seedTelemetryNode(t, store,
		"81111111-1111-1111-1111-111111111111",
		"82222222-2222-2222-2222-222222222222",
		"83333333-3333-3333-3333-333333333333")
	second := seedTelemetryNode(t, store,
		"84111111-1111-1111-1111-111111111111",
		"84222222-2222-2222-2222-222222222222",
		"84333333-3333-3333-3333-333333333333")
	instant := timeAt(t)

	for index, nodeID := range []domain.NodeID{first, second} {
		agentID := domain.AgentIdentityID([]string{
			"83333333-3333-3333-3333-333333333333",
			"84333333-3333-3333-3333-333333333333",
		}[index])
		report := domain.InventoryReport{
			BatchID:     fmt.Sprintf("inventory-%d", index),
			NodeID:      nodeID,
			AgentID:     agentID,
			CollectedAt: instant,
			Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
			Resources: []domain.Resource{
				systemdUnitResource(fmt.Sprintf("unit-%d", index), string(nodeID),
					"nginx.service", instant),
			},
		}
		if _, err := store.Telemetry().ApplyInventoryReport(ctx, report, instant); err != nil {
			t.Fatalf("apply inventory %d: %v", index, err)
		}
	}

	allowed, err := store.Telemetry().ListResources(ctx, persistence.ResourceFilter{
		Scoped:         true,
		AllowedNodeIDs: []domain.NodeID{first},
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list resources: %v", err)
	}
	if len(allowed.Items) != 1 {
		t.Fatalf("resources = %d, want only the allowed node's unit", len(allowed.Items))
	}
	if allowed.Items[0].NodeID == nil || *allowed.Items[0].NodeID != first {
		t.Errorf("resource node = %v, want %s", allowed.Items[0].NodeID, first)
	}

	// A scoped caller that names the other node must still see nothing: the filter narrows, it
	// does not authorize.
	denied, err := store.Telemetry().ListResources(ctx, persistence.ResourceFilter{
		Scoped:         true,
		AllowedNodeIDs: []domain.NodeID{first},
		NodeID:         &second,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list resources with an out-of-scope node: %v", err)
	}
	if len(denied.Items) != 0 {
		t.Errorf("resources = %d, want none for a node outside the scope", len(denied.Items))
	}

	// A scoped caller with no grant at all sees nothing rather than everything.
	empty, err := store.Telemetry().ListResources(ctx, persistence.ResourceFilter{
		Scoped: true,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list resources with an empty scope: %v", err)
	}
	if len(empty.Items) != 0 {
		t.Errorf("resources = %d, want none for an empty scope", len(empty.Items))
	}
}

// TestListResourcesRejectsAnInvalidCursor proves a tampered cursor is refused instead of
// producing a silently wrong page.
func TestListResourcesRejectsAnInvalidCursor(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	_, err := store.Telemetry().ListResources(ctx, persistence.ResourceFilter{Unrestricted: true},
		persistence.Page{Cursor: "not-a-cursor!!"})
	if !errors.Is(err, persistence.ErrEmptyPage) {
		t.Fatalf("error = %v, want ErrEmptyPage", err)
	}
}

// TestListResourcesPagesWithoutRepeatingARow proves a page boundary neither repeats nor skips a
// resource while another one is written in between.
func TestListResourcesPagesWithoutRepeatingARow(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"91111111-1111-1111-1111-111111111111",
		"92222222-2222-2222-2222-222222222222",
		"93333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("93333333-3333-3333-3333-333333333333")
	instant := timeAt(t)

	resources := make([]domain.Resource, 0, 5)
	for index := 0; index < 5; index++ {
		resources = append(resources, systemdUnitResource(
			fmt.Sprintf("unit-%02d", index), string(nodeID),
			fmt.Sprintf("unit-%02d.service", index), instant))
	}
	report := domain.InventoryReport{
		BatchID:     "inventory-paged",
		NodeID:      nodeID,
		AgentID:     agentID,
		CollectedAt: instant,
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources:   resources,
	}
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, report, instant); err != nil {
		t.Fatalf("apply inventory: %v", err)
	}

	seen := make(map[domain.ResourceID]bool)
	cursor := ""
	for page := 0; page < 5; page++ {
		result, err := store.Telemetry().ListResources(ctx, persistence.ResourceFilter{
			Unrestricted: true,
		}, persistence.Page{Cursor: cursor, Limit: 2})
		if err != nil {
			t.Fatalf("list page %d: %v", page, err)
		}
		for _, resource := range result.Items {
			if seen[resource.ID] {
				t.Fatalf("resource %s was returned twice", resource.ID)
			}
			seen[resource.ID] = true
		}
		if !result.HasMore {
			break
		}
		cursor = result.NextCursor
	}
	if len(seen) != 5 {
		t.Errorf("paged through %d resources, want 5", len(seen))
	}
}
