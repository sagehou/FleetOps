package policy_test

import (
	"context"
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/policy"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestAgentConfigSnapshotAndConditionalETag proves the Agent receives the resolved policy and
// a stable validator, and that a policy change creates a new revision without a restart.
func TestAgentConfigSnapshotAndConditionalETag(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newTestStore(t)
	seedPolicyUser(t, store, testUserID)
	node := seedNode(t, store, testNodeID, nil)
	seedActiveAgent(t, store, testUserID, node.ID, testAgentID)
	service := newPolicyService(t, store, nil)
	global := createPolicy(t, service, adminActor(), policyInput("idem-global-01", "global",
		contract.CollectionPolicyScopeGlobal, nil, 60))

	config, notModified, err := service.GetAgentConfig(ctx, agentActor(), "")
	if err != nil {
		t.Fatalf("read agent config: %v", err)
	}
	if notModified {
		t.Fatal("the first read must not be reported as not modified")
	}
	if config.Revision != 1 {
		t.Errorf("config revision = %d, want 1", config.Revision)
	}
	if config.ETag == "" {
		t.Fatal("the config snapshot has no ETag")
	}
	if config.Policy.ResolvedFrom != contract.CollectionPolicyScopeGlobal ||
		config.Policy.PolicyID != global.ID ||
		config.Policy.Sampling.NormalSeconds != 60 {
		t.Errorf("effective policy = %+v, want the global policy", config.Policy)
	}
	if config.HeartbeatInterval != 300 {
		t.Errorf("heartbeat interval = %d, want 300", config.HeartbeatInterval)
	}
	if config.Limits.OfflineBufferRetentionHours != 168 ||
		config.Limits.OfflineBufferMaxBytes != 64<<20 ||
		config.Limits.MaxLogLinesPerRequest != 1000 {
		t.Errorf("runtime limits = %+v, want the documented defaults", config.Limits)
	}
	if len(config.EnabledCapabilities) != 2 ||
		config.EnabledCapabilities[0] != contract.AgentCapabilityKindInventory ||
		config.EnabledCapabilities[1] != contract.AgentCapabilityKindMetrics {
		t.Errorf("capabilities = %v, want inventory then metrics", config.EnabledCapabilities)
	}

	unchanged, notModified, err := service.GetAgentConfig(ctx, agentActor(), config.ETag)
	if err != nil {
		t.Fatalf("conditional config read: %v", err)
	}
	if !notModified || unchanged.ETag != config.ETag {
		t.Errorf("conditional read = modified=%v etag=%q, want not modified", notModified, unchanged.ETag)
	}

	// A policy revision changes the configuration token and the validator.
	if _, err := service.ReviseCollectionPolicy(ctx, adminActor(), global.ID,
		policyInput("idem-global-02", "global", contract.CollectionPolicyScopeGlobal, nil, 30)); err != nil {
		t.Fatalf("revise global policy: %v", err)
	}
	updated, notModified, err := service.GetAgentConfig(ctx, agentActor(), config.ETag)
	if err != nil {
		t.Fatalf("read revised config: %v", err)
	}
	if notModified {
		t.Fatal("the old ETag was accepted after a policy revision")
	}
	if updated.Revision != 2 || updated.Policy.Sampling.NormalSeconds != 30 {
		t.Errorf("revised config = revision %d normal %d, want 2/30",
			updated.Revision, updated.Policy.Sampling.NormalSeconds)
	}
	if updated.ETag == config.ETag {
		t.Error("the ETag did not change with the configuration revision")
	}
	revision, err := service.CurrentConfigRevision(ctx, node.ID)
	if err != nil {
		t.Fatalf("read current config revision: %v", err)
	}
	if revision != 2 {
		t.Errorf("current config revision = %d, want 2", revision)
	}
}

// TestAgentConfigHonoursNodePolicy proves the snapshot uses the narrowest scope.
func TestAgentConfigHonoursNodePolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newTestStore(t)
	seedPolicyUser(t, store, testUserID)
	node := seedNode(t, store, testNodeID, nil)
	seedActiveAgent(t, store, testUserID, node.ID, testAgentID)
	service := newPolicyService(t, store, nil)
	createPolicy(t, service, adminActor(), policyInput("idem-global-01", "global",
		contract.CollectionPolicyScopeGlobal, nil, 60))
	createPolicy(t, service, adminActor(), policyInput("idem-node-001", "node",
		contract.CollectionPolicyScopeNode, ptrString(node.ID), 20))

	config, _, err := service.GetAgentConfig(ctx, agentActor(), "")
	if err != nil {
		t.Fatalf("read agent config: %v", err)
	}
	if config.Policy.ResolvedFrom != contract.CollectionPolicyScopeNode || config.Policy.Sampling.NormalSeconds != 20 {
		t.Errorf("effective policy = %s/%d, want node/20",
			config.Policy.ResolvedFrom, config.Policy.Sampling.NormalSeconds)
	}
}

// TestAgentConfigAuthorizationIsDenyByDefault covers the non-Agent and inactive cases.
func TestAgentConfigAuthorizationIsDenyByDefault(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newTestStore(t)
	seedPolicyUser(t, store, testUserID)
	node := seedNode(t, store, testNodeID, nil)
	seedActiveAgent(t, store, testUserID, node.ID, testAgentID)
	service := newPolicyService(t, store, nil)
	createPolicy(t, service, adminActor(), policyInput("idem-global-01", "global",
		contract.CollectionPolicyScopeGlobal, nil, 60))

	if _, _, err := service.GetAgentConfig(ctx, adminActor(), ""); !errors.Is(err, policy.ErrForbidden) {
		t.Errorf("human agent-config read error = %v, want ErrForbidden", err)
	}
	unknownAgent := app.Actor{Principal: domain.Principal{
		Kind: contract.PrincipalKindAgent,
		ID:   "abcdabcd-abcd-abcd-abcd-abcdabcdabcd",
	}}
	if _, _, err := service.GetAgentConfig(ctx, unknownAgent, ""); !errors.Is(err, policy.ErrForbidden) {
		t.Errorf("unknown agent error = %v, want ErrForbidden", err)
	}

	pendingNode := seedNode(t, store, testOtherNodeID, nil)
	pendingAgent := domain.AgentIdentityID("cdcdcdcd-cdcd-cdcd-cdcd-cdcdcdcdcdcd")
	identity, err := domain.NewAgentIdentity(pendingAgent, pendingNode.ID, "pending-fingerprint",
		contract.AgentKeyAlgorithmMLDsaX65, testNow)
	if err != nil {
		t.Fatalf("construct pending identity: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, testUserID); err != nil {
		t.Fatalf("create pending identity: %v", err)
	}
	pendingActor := app.Actor{Principal: domain.Principal{
		Kind: contract.PrincipalKindAgent,
		ID:   pendingAgent,
	}}
	if _, _, err := service.GetAgentConfig(ctx, pendingActor, ""); !errors.Is(err, policy.ErrForbidden) {
		t.Errorf("inactive agent error = %v, want ErrForbidden", err)
	}
}

// TestAgentConfigWithoutPolicy reports the documented no-policy state.
func TestAgentConfigWithoutPolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newTestStore(t)
	seedPolicyUser(t, store, testUserID)
	node := seedNode(t, store, testNodeID, nil)
	seedActiveAgent(t, store, testUserID, node.ID, testAgentID)
	service := newPolicyService(t, store, nil)

	if _, _, err := service.GetAgentConfig(ctx, agentActor(), ""); !errors.Is(err, policy.ErrNoPolicy) {
		t.Fatalf("no-policy agent config error = %v, want ErrNoPolicy", err)
	}
}

// TestAgentConfigETagNormalization accepts a weak validator and a comma-separated list.
func TestAgentConfigETagNormalization(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newTestStore(t)
	seedPolicyUser(t, store, testUserID)
	node := seedNode(t, store, testNodeID, nil)
	seedActiveAgent(t, store, testUserID, node.ID, testAgentID)
	service := newPolicyService(t, store, nil)
	createPolicy(t, service, adminActor(), policyInput("idem-global-01", "global",
		contract.CollectionPolicyScopeGlobal, nil, 60))

	config, _, err := service.GetAgentConfig(ctx, agentActor(), "")
	if err != nil {
		t.Fatalf("read agent config: %v", err)
	}
	if _, notModified, err := service.GetAgentConfig(ctx, agentActor(), "W/"+config.ETag); err != nil || !notModified {
		t.Errorf("weak ETag read = modified=%v err=%v, want not modified", notModified, err)
	}
	if _, notModified, err := service.GetAgentConfig(ctx, agentActor(), `"other", `+config.ETag); err != nil || !notModified {
		t.Errorf("ETag list read = modified=%v err=%v, want not modified", notModified, err)
	}
}
