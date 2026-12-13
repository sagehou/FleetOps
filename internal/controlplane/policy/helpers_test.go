package policy_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/policy"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Fixed identifiers keep failure messages readable and satisfy the schema's UUID shape.
const (
	testUserID       = "11111111-1111-1111-1111-111111111111"
	testGroupID      = "22222222-2222-2222-2222-222222222222"
	testChildGroupID = "33333333-3333-3333-3333-333333333333"
	testNodeID       = "44444444-4444-4444-4444-444444444444"
	testOtherNodeID  = "55555555-5555-5555-5555-555555555555"
	testAgentID      = "66666666-6666-6666-6666-666666666666"
)

// testNow is the fixed epoch used by the policy fixtures.
var testNow = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

// testClock is a fixed domain clock, so a revision's timestamps are reproducible.
type testClock struct{ now time.Time }

// Now implements domain.Clock.
func (c testClock) Now() domain.Timestamp { return c.now.UTC() }

// newTestStore opens and migrates a temporary Control Plane store.
func newTestStore(t *testing.T) *sqlitestore.Store {
	t.Helper()
	ctx := context.Background()
	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return store
}

// seedPolicyUser creates the author account.
func seedPolicyUser(t *testing.T, store *sqlitestore.Store) {
	t.Helper()
	err := store.Users().CreateUser(context.Background(), persistence.UserAccount{
		ID:       testUserID,
		Username: "policy-owner-admin",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
}

// seedGroup creates one active node group with an optional parent.
func seedGroup(t *testing.T, store *sqlitestore.Store, id domain.NodeGroupID, parent *domain.NodeGroupID) *domain.NodeGroup {
	t.Helper()
	group, err := domain.NewNodeGroup(id, "group-"+id[len(id)-4:], testNow)
	if err != nil {
		t.Fatalf("construct group: %v", err)
	}
	group.ParentGroupID = parent
	if err := store.NodeGroups().CreateNodeGroup(context.Background(), *group); err != nil {
		t.Fatalf("create group: %v", err)
	}
	return group
}

// seedNode creates one node, optionally in a group.
func seedNode(t *testing.T, store *sqlitestore.Store, id domain.NodeID, groupID *domain.NodeGroupID) *domain.Node {
	t.Helper()
	node, err := domain.NewNode(id, "node-"+id[len(id)-4:], testNow)
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	node.NodeGroupID = groupID
	if err := store.Nodes().CreateNode(context.Background(), *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	return node
}

// seedActiveAgent creates and activates one Agent identity with two capabilities.
func seedActiveAgent(t *testing.T, store *sqlitestore.Store, nodeID domain.NodeID) {
	t.Helper()
	ctx := context.Background()
	identity, err := domain.NewAgentIdentity(testAgentID, nodeID, "fingerprint-"+testAgentID,
		contract.AgentKeyAlgorithmMLDsaX65, testNow)
	if err != nil {
		t.Fatalf("construct agent identity: %v", err)
	}
	identity.Capabilities = []domain.AgentCapability{
		{Kind: contract.AgentCapabilityKindMetrics, Scope: []domain.ResourceScope{domain.InstanceScope()}},
		{Kind: contract.AgentCapabilityKindInventory, Scope: []domain.ResourceScope{domain.InstanceScope()}},
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, testUserID); err != nil {
		t.Fatalf("create agent identity: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", testNow); err != nil {
		t.Fatalf("activate agent identity: %v", err)
	}
	if err := store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("store active agent identity: %v", err)
	}
}

// adminActor is an instance-scoped human caller.
func adminActor() app.Actor {
	return app.Actor{
		Principal: domain.Principal{
			Kind:        contract.PrincipalKindUser,
			ID:          testUserID,
			DisplayName: "Policy Admin",
		},
		Role:      domain.RoleOwner,
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
		Transport: domain.TransportREST,
	}
}

// agentActor is the principal a signed Agent request produces.
func agentActor() app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindAgent, ID: testAgentID},
		Capabilities: []domain.AgentCapabilityKind{
			contract.AgentCapabilityKindConfigSnapshot,
		},
		GrantsResolved: true,
		Transport:      domain.TransportAgent,
	}
}

// policyInput builds valid content; key must satisfy the Idempotency-Key contract.
func policyInput(key, name string, scope domain.CollectionPolicyScope, scopeID *string,
	normal domain.Seconds) app.CollectionPolicyInput {
	return app.CollectionPolicyInput{
		Name:       name,
		Scope:      scope,
		ScopeID:    scopeID,
		Categories: []domain.MetricCategory{contract.MetricCategoryBasic, contract.MetricCategoryDisk},
		Sampling: domain.SamplingPolicy{
			NormalSeconds:        normal,
			AnomalySeconds:       15,
			SevereAnomalySeconds: 5,
		},
		Upload: domain.UploadPolicy{
			NormalSeconds:               900,
			AnomalySeconds:              300,
			SevereAnomalyInitialSeconds: 60,
			CriticalEventsImmediate:     true,
		},
		IdempotencyKey: key,
	}
}

// newPolicyService builds the service over the store.
func newPolicyService(t *testing.T, store *sqlitestore.Store, audit app.AuditService) *policy.Service {
	t.Helper()
	config := policy.Config{
		Repository: store.Policies(),
		Nodes:      store.Nodes(),
		Groups:     store.NodeGroups(),
		Agents:     store.Agents(),
		Audit:      audit,
		Tx:         store,
		Clock:      testClock{now: testNow},
	}
	if recorder, ok := audit.(policy.AuditTxRecorder); ok {
		config.AuditTx = recorder
	}
	service, err := policy.New(config)
	if err != nil {
		t.Fatalf("build policy service: %v", err)
	}
	return service
}

// createPolicy creates content and fails the test on error.
func createPolicy(t *testing.T, service *policy.Service, actor app.Actor, input app.CollectionPolicyInput) domain.CollectionPolicy {
	t.Helper()
	result, err := service.CreateCollectionPolicy(context.Background(), actor, input)
	if err != nil {
		t.Fatalf("create policy %q: %v", input.Name, err)
	}
	return result.Value
}
