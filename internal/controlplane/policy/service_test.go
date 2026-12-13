package policy_test

import (
	"context"
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/policy"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// fakeAudit records the events the policy service appends.
type fakeAudit struct {
	events []domain.AuditEvent
	err    error
}

// Record implements app.AuditService.
func (f *fakeAudit) Record(_ context.Context, event domain.AuditEvent) (domain.AuditEvent, error) {
	if f.err != nil {
		return domain.AuditEvent{}, f.err
	}
	f.events = append(f.events, event)
	return event, nil
}

// RecordTx implements policy.AuditTxRecorder.
func (f *fakeAudit) RecordTx(ctx context.Context, _ persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error) {
	return f.Record(ctx, event)
}

// ListAuditEvents implements app.AuditService.
func (f *fakeAudit) ListAuditEvents(context.Context, app.Actor, app.AuditFilter, app.PageRequest) (app.ListResult[domain.AuditEvent], error) {
	return app.ListResult[domain.AuditEvent]{}, nil
}

// TestCollectionPolicyThreeLevelPrecedence proves node > group > global resolution and the
// explicit nested-group rule.
func TestCollectionPolicyThreeLevelPrecedence(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newTestStore(t)
	seedPolicyUser(t, store)
	parent := seedGroup(t, store, testGroupID, nil)
	child := seedGroup(t, store, testChildGroupID, &parent.ID)
	groupNode := seedNode(t, store, testNodeID, &child.ID)
	parentNode := seedNode(t, store, testOtherNodeID, &parent.ID)
	standalone := seedNode(t, store, "77777777-7777-7777-7777-777777777777", nil)
	childOnly := seedNode(t, store, "88888888-8888-8888-8888-888888888888", &child.ID)

	service := newPolicyService(t, store, nil)
	actor := adminActor()
	global := createPolicy(t, service, actor, policyInput("idem-global-01", "global",
		contract.CollectionPolicyScopeGlobal, nil, 60))
	groupPolicy := createPolicy(t, service, actor, policyInput("idem-parent-01", "parent",
		contract.CollectionPolicyScopeNodeGroup, &parent.ID, 45))
	nodePolicy := createPolicy(t, service, actor, policyInput("idem-node-001", "node",
		contract.CollectionPolicyScopeNode, &groupNode.ID, 20))

	effective, err := service.EffectivePolicyForNode(ctx, actor, groupNode.ID)
	if err != nil {
		t.Fatalf("resolve node policy: %v", err)
	}
	if effective.ResolvedFrom != contract.CollectionPolicyScopeNode {
		t.Errorf("resolved_from = %q, want node", effective.ResolvedFrom)
	}
	if effective.PolicyID != nodePolicy.ID || effective.Sampling.NormalSeconds != 20 {
		t.Errorf("node policy did not win: id=%s normal=%d", effective.PolicyID, effective.Sampling.NormalSeconds)
	}

	effective, err = service.EffectivePolicyForNode(ctx, actor, parentNode.ID)
	if err != nil {
		t.Fatalf("resolve group policy: %v", err)
	}
	if effective.ResolvedFrom != contract.CollectionPolicyScopeNodeGroup || effective.Sampling.NormalSeconds != 45 {
		t.Errorf("group policy did not win: from=%q normal=%d", effective.ResolvedFrom, effective.Sampling.NormalSeconds)
	}
	if effective.PolicyID != groupPolicy.ID {
		t.Errorf("group policy id = %s, want %s", effective.PolicyID, groupPolicy.ID)
	}

	effective, err = service.EffectivePolicyForNode(ctx, actor, standalone.ID)
	if err != nil {
		t.Fatalf("resolve global policy: %v", err)
	}
	if effective.ResolvedFrom != contract.CollectionPolicyScopeGlobal || effective.PolicyID != global.ID {
		t.Errorf("global policy did not win: from=%q id=%s", effective.ResolvedFrom, effective.PolicyID)
	}

	// A node in the child group with no node policy inherits the child... but no child policy
	// exists, so the nearest ancestor (parent) wins. This is the explicit conflict rule for
	// nested groups: nearest active ancestor, not a merge of every ancestor.
	effective, err = service.EffectivePolicyForNode(ctx, actor, childOnly.ID)
	if err != nil {
		t.Fatalf("resolve nearest ancestor: %v", err)
	}
	if effective.Sampling.NormalSeconds != 45 || effective.ResolvedFrom != contract.CollectionPolicyScopeNodeGroup {
		t.Errorf("nearest ancestor = %d/%q, want 45/node_group", effective.Sampling.NormalSeconds, effective.ResolvedFrom)
	}

	// Archiving the child makes its (future) policy inert; the parent remains the nearest
	// active ancestor. The parent policy already wins here, so archive and add a child
	// policy to prove the rule rather than the absence of a policy.
	childPolicy := createPolicy(t, service, actor, policyInput("idem-child-01", "child",
		contract.CollectionPolicyScopeNodeGroup, &child.ID, 30))
	effective, err = service.EffectivePolicyForNode(ctx, actor, childOnly.ID)
	if err != nil {
		t.Fatalf("resolve child policy: %v", err)
	}
	if effective.Sampling.NormalSeconds != 30 {
		t.Errorf("child policy does not win over parent: normal=%d, want 30", effective.Sampling.NormalSeconds)
	}
	if err := child.ApplyTrigger("archived", testNow); err != nil {
		t.Fatalf("archive child group: %v", err)
	}
	if err := store.NodeGroups().UpdateNodeGroup(ctx, *child); err != nil {
		t.Fatalf("store archived child: %v", err)
	}
	effective, err = service.EffectivePolicyForNode(ctx, actor, childOnly.ID)
	if err != nil {
		t.Fatalf("resolve after archive: %v", err)
	}
	if effective.Sampling.NormalSeconds != 45 || effective.ResolvedFrom != contract.CollectionPolicyScopeNodeGroup {
		t.Errorf("archived group still contributes: normal=%d from=%q", effective.Sampling.NormalSeconds, effective.ResolvedFrom)
	}
	if childPolicy.ID == effective.PolicyID {
		t.Error("the archived group policy was still selected")
	}
}

// TestCollectionPolicyGroupCycleIsAConflict proves a corrupt ancestry fails loudly.
func TestCollectionPolicyGroupCycleIsAConflict(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newTestStore(t)
	seedPolicyUser(t, store)
	first := seedGroup(t, store, testGroupID, nil)
	second := seedGroup(t, store, testChildGroupID, &first.ID)
	// The schema catches a self-reference but not a longer cycle. Force one directly so the
	// resolver's own guard is what the test exercises.
	if _, err := store.Database().Writer().ExecContext(ctx,
		`UPDATE node_groups SET parent_group_id = ? WHERE id = ?`, second.ID, first.ID); err != nil {
		t.Fatalf("force group cycle: %v", err)
	}
	node := seedNode(t, store, testNodeID, &first.ID)
	service := newPolicyService(t, store, nil)

	if _, err := service.EffectivePolicyForNode(ctx, adminActor(), node.ID); !errors.Is(err, policy.ErrConflict) {
		t.Fatalf("cycle error = %v, want ErrConflict", err)
	}
}

// TestCollectionPolicyRejectsInvalidAndDuplicateContent keeps the last valid revision intact.
func TestCollectionPolicyRejectsInvalidAndDuplicateContent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newTestStore(t)
	seedPolicyUser(t, store)
	service := newPolicyService(t, store, nil)
	actor := adminActor()
	created := createPolicy(t, service, actor, policyInput("idem-global-01", "global",
		contract.CollectionPolicyScopeGlobal, nil, 60))

	invalid := policyInput("idem-invalid-01", "invalid", contract.CollectionPolicyScopeGlobal, nil, 60)
	invalid.Sampling.AnomalySeconds = 120 // slower than normal
	if _, err := service.ReviseCollectionPolicy(ctx, actor, created.ID, invalid); !errors.Is(err, policy.ErrInvalidPolicy) {
		t.Fatalf("invalid revise error = %v, want ErrInvalidPolicy", err)
	}
	current, err := service.GetCollectionPolicy(ctx, actor, created.ID)
	if err != nil {
		t.Fatalf("read policy after rejection: %v", err)
	}
	if current.Revision != 1 || current.Sampling.NormalSeconds != 60 {
		t.Errorf("rejected revision changed the head: revision=%d normal=%d",
			current.Revision, current.Sampling.NormalSeconds)
	}
	configRevision, err := store.Policies().ConfigRevision(ctx)
	if err != nil {
		t.Fatalf("read config revision: %v", err)
	}
	if configRevision != 1 {
		t.Errorf("a rejected revision bumped the config revision to %d, want 1", configRevision)
	}

	// A policy's scope is immutable.
	moved := policyInput("idem-invalid-02", "moved", contract.CollectionPolicyScopeNode, ptrString(testNodeID), 60)
	if _, err := service.ReviseCollectionPolicy(ctx, actor, created.ID, moved); !errors.Is(err, policy.ErrInvalidPolicy) {
		t.Fatalf("scope change error = %v, want ErrInvalidPolicy", err)
	}

	// A second policy in the same scope is a documented conflict.
	if _, err := service.CreateCollectionPolicy(ctx, actor,
		policyInput("idem-duplicate-1", "duplicate", contract.CollectionPolicyScopeGlobal, nil, 60)); !errors.Is(err, policy.ErrConflict) {
		t.Fatalf("duplicate scope error = %v, want ErrConflict", err)
	}

	// Unknown targets are rejected before any row is written.
	missing := "99999999-9999-9999-9999-999999999999"
	for name, input := range map[string]app.CollectionPolicyInput{
		"missing node":  policyInput("idem-missing-01", "missing node", contract.CollectionPolicyScopeNode, &missing, 60),
		"missing group": policyInput("idem-missing-02", "missing group", contract.CollectionPolicyScopeNodeGroup, &missing, 60),
	} {
		if _, err := service.CreateCollectionPolicy(ctx, actor, input); !errors.Is(err, policy.ErrInvalidPolicy) {
			t.Errorf("%s error = %v, want ErrInvalidPolicy", name, err)
		}
	}

	// Basic is mandatory, duplicate categories are rejected and the idempotency key is
	// checked before any write.
	noBasic := policyInput("idem-invalid-03", "no basic", contract.CollectionPolicyScopeNode, ptrString(testNodeID), 60)
	noBasic.Categories = []domain.MetricCategory{contract.MetricCategoryDisk}
	if _, err := service.CreateCollectionPolicy(ctx, actor, noBasic); !errors.Is(err, policy.ErrInvalidPolicy) {
		t.Errorf("missing basic error = %v, want ErrInvalidPolicy", err)
	}
	duplicateCategory := policyInput("idem-invalid-04", "duplicate category", contract.CollectionPolicyScopeNode, ptrString(testNodeID), 60)
	duplicateCategory.Categories = []domain.MetricCategory{contract.MetricCategoryBasic, contract.MetricCategoryBasic}
	if _, err := service.CreateCollectionPolicy(ctx, actor, duplicateCategory); !errors.Is(err, policy.ErrInvalidPolicy) {
		t.Errorf("duplicate category error = %v, want ErrInvalidPolicy", err)
	}
	noKey := policyInput("", "no key", contract.CollectionPolicyScopeNode, ptrString(testNodeID), 60)
	if _, err := service.CreateCollectionPolicy(ctx, actor, noKey); !errors.Is(err, policy.ErrInvalidPolicy) {
		t.Errorf("missing idempotency key error = %v, want ErrInvalidPolicy", err)
	}

	// An Agent principal cannot administer policies.
	if _, err := service.CreateCollectionPolicy(ctx, agentActor(),
		policyInput("idem-agent-001", "agent", contract.CollectionPolicyScopeNode, ptrString(testNodeID), 60)); !errors.Is(err, policy.ErrForbidden) {
		t.Errorf("agent create error = %v, want ErrForbidden", err)
	}

	// A valid revision advances the head.
	if _, err := service.ReviseCollectionPolicy(ctx, actor, created.ID,
		policyInput("idem-valid-01", "global", contract.CollectionPolicyScopeGlobal, nil, 30)); err != nil {
		t.Fatalf("valid revise: %v", err)
	}
	// The repository's compare-and-set rejects a stale head even when the service did not
	// observe the concurrent write. The head is now 2; a writer that still expects 1 loses.
	stale := current
	stale.Revision = 2
	stale.RevisionID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	_, err = store.Policies().ReviseCollectionPolicy(ctx, persistence.PolicyReviseRequest{
		Policy:           stale,
		ExpectedRevision: 1,
		ChangeSummary:    "revised:stale",
	})
	if !errors.Is(err, persistence.ErrPolicyRevisionStale) {
		t.Errorf("stale CAS error = %v, want ErrPolicyRevisionStale", err)
	}
}

// TestCollectionPolicyCreateIsIdempotent proves the replay contract.
func TestCollectionPolicyCreateIsIdempotent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newTestStore(t)
	seedPolicyUser(t, store)
	service := newPolicyService(t, store, nil)
	actor := adminActor()
	input := policyInput("idem-replay-1", "global", contract.CollectionPolicyScopeGlobal, nil, 60)

	first, err := service.CreateCollectionPolicy(ctx, actor, input)
	if err != nil {
		t.Fatalf("first create: %v", err)
	}
	if first.Replayed {
		t.Error("the first create was reported as a replay")
	}
	second, err := service.CreateCollectionPolicy(ctx, actor, input)
	if err != nil {
		t.Fatalf("replay create: %v", err)
	}
	if !second.Replayed || second.Value.ID != first.Value.ID {
		t.Errorf("replay = %+v, want the original policy and Replayed=true", second)
	}
	configRevision, err := store.Policies().ConfigRevision(ctx)
	if err != nil {
		t.Fatalf("read config revision: %v", err)
	}
	if configRevision != 1 {
		t.Errorf("replay bumped the config revision to %d, want 1", configRevision)
	}

	differentBody := input
	differentBody.Name = "different"
	if _, err := service.CreateCollectionPolicy(ctx, actor, differentBody); !errors.Is(err, policy.ErrIdempotencyConflict) {
		t.Fatalf("idempotency conflict error = %v, want ErrIdempotencyConflict", err)
	}
}

// TestCollectionPolicyAuditRecordsEveryAcceptedChange proves the audit hook.
func TestCollectionPolicyAuditRecordsEveryAcceptedChange(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newTestStore(t)
	seedPolicyUser(t, store)
	audit := &fakeAudit{}
	service := newPolicyService(t, store, audit)
	actor := adminActor()
	created := createPolicy(t, service, actor, policyInput("idem-audit-001", "global",
		contract.CollectionPolicyScopeGlobal, nil, 60))
	revisedInput := policyInput("idem-audit-002", "global", contract.CollectionPolicyScopeGlobal, nil, 30)
	if _, err := service.ReviseCollectionPolicy(ctx, actor, created.ID, revisedInput); err != nil {
		t.Fatalf("revise: %v", err)
	}

	if len(audit.events) != 2 {
		t.Fatalf("audit events = %d, want 2", len(audit.events))
	}
	if audit.events[0].Action != "collection_policy.created" || audit.events[1].Action != "collection_policy.revised" {
		t.Errorf("audit actions = %q, %q", audit.events[0].Action, audit.events[1].Action)
	}
	for index, event := range audit.events {
		if event.Sensitivity != contract.SensitivityInternal {
			t.Errorf("event %d sensitivity = %q, want internal", index, event.Sensitivity)
		}
		if len(event.Target) != 1 || event.Target[0].Type != contract.ScopeTypeInstance {
			t.Errorf("event %d target = %+v, want one instance scope", index, event.Target)
		}
		if event.Detail["policy_id"] != created.ID {
			t.Errorf("event %d policy id = %v, want %s", index, event.Detail["policy_id"], created.ID)
		}
	}
	if audit.events[1].Detail["revision"] != int64(2) {
		t.Errorf("revise audit revision = %v, want 2", audit.events[1].Detail["revision"])
	}

	// A rejected create must not produce an event.
	invalid := policyInput("idem-audit-003", "duplicate", contract.CollectionPolicyScopeGlobal, nil, 60)
	if _, err := service.CreateCollectionPolicy(ctx, actor, invalid); !errors.Is(err, policy.ErrConflict) {
		t.Fatalf("duplicate create error = %v, want ErrConflict", err)
	}
	if len(audit.events) != 2 {
		t.Errorf("a rejected create produced audit event count %d, want 2", len(audit.events))
	}
}

type failingAuditTx struct{}

func (failingAuditTx) RecordTx(context.Context, persistence.Repositories, domain.AuditEvent) (domain.AuditEvent, error) {
	return domain.AuditEvent{}, errors.New("audit unavailable")
}

// TestCollectionPolicyAuditIsTransactional proves the accepted change and its audit record
// are one unit: both are visible on success, a rejected business write produces no event, and
// an audit failure rolls the policy mutation back.
func TestCollectionPolicyAuditIsTransactional(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	seedPolicyUser(t, store)
	pair, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatalf("generate audit key: %v", err)
	}
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{
		Store:    store,
		Signer:   identity.PurposeSigner{Key: pair, Purpose: identity.SigningContextAuditCheckpoint},
		Verifier: identity.PurposeVerifier{Purpose: identity.SigningContextAuditCheckpoint, KeyID: pair.Fingerprint},
		Clock:    testClock{now: testNow},
	})
	if err != nil {
		t.Fatalf("build audit service: %v", err)
	}
	service, err := policy.New(policy.Config{
		Repository: store.Policies(),
		Nodes:      store.Nodes(),
		Groups:     store.NodeGroups(),
		Agents:     store.Agents(),
		Audit:      auditService,
		AuditTx:    auditService,
		Tx:         store,
		Clock:      testClock{now: testNow},
	})
	if err != nil {
		t.Fatalf("build policy service: %v", err)
	}
	actor := adminActor()
	created := createPolicy(t, service, actor, policyInput("idem-tx-001", "tx-global",
		contract.CollectionPolicyScopeGlobal, nil, 60))
	events, err := store.Audit().AuditRecords(ctx, 1, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("created policy audit records = %d, %v; want 1", len(events), err)
	}

	// A rejected business write must not append an audit event.
	duplicate := policyInput("idem-tx-002", "tx-global", contract.CollectionPolicyScopeGlobal, nil, 60)
	if _, err := service.CreateCollectionPolicy(ctx, actor, duplicate); !errors.Is(err, policy.ErrConflict) {
		t.Fatalf("duplicate create error = %v, want ErrConflict", err)
	}
	if events, err = store.Audit().AuditRecords(ctx, 1, 10); err != nil || len(events) != 1 {
		t.Fatalf("duplicate create audit records = %d, %v; want 1", len(events), err)
	}

	// An audit failure must roll the policy revision back instead of committing it alone.
	failing, err := policy.New(policy.Config{
		Repository: store.Policies(),
		Nodes:      store.Nodes(),
		Groups:     store.NodeGroups(),
		Agents:     store.Agents(),
		AuditTx:    failingAuditTx{},
		Tx:         store,
		Clock:      testClock{now: testNow},
	})
	if err != nil {
		t.Fatalf("build failing policy service: %v", err)
	}
	revisedInput := policyInput("idem-tx-003", "tx-global", contract.CollectionPolicyScopeGlobal, nil, 30)
	if _, err := failing.ReviseCollectionPolicy(ctx, actor, created.ID, revisedInput); err == nil {
		t.Fatal("revise succeeded despite audit failure")
	}
	stored, err := store.Policies().GetCollectionPolicy(ctx, created.ID)
	if err != nil {
		t.Fatalf("read rolled-back policy: %v", err)
	}
	if stored.Revision != 1 {
		t.Fatalf("rolled-back policy revision = %d, want 1", stored.Revision)
	}
	if events, err = store.Audit().AuditRecords(ctx, 1, 10); err != nil || len(events) != 1 {
		t.Fatalf("audit failure left %d audit records, %v; want 1", len(events), err)
	}
}

// TestEffectivePolicyForNodeAuthorization keeps effective reads inside the caller's scope.
func TestEffectivePolicyForNodeAuthorization(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newTestStore(t)
	seedPolicyUser(t, store)
	group := seedGroup(t, store, testGroupID, nil)
	node := seedNode(t, store, testNodeID, &group.ID)
	other := seedNode(t, store, testOtherNodeID, nil)
	service := newPolicyService(t, store, nil)
	createPolicy(t, service, adminActor(), policyInput("idem-global-01", "global",
		contract.CollectionPolicyScopeGlobal, nil, 60))

	nodeScoped := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: testUserID},
		Role:      domain.RoleViewer,
		Scopes:    []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: node.ID}},
	}
	if _, err := service.EffectivePolicyForNode(ctx, nodeScoped, node.ID); err != nil {
		t.Fatalf("node-scoped read failed: %v", err)
	}
	if _, err := service.EffectivePolicyForNode(ctx, nodeScoped, other.ID); !errors.Is(err, policy.ErrForbidden) {
		t.Errorf("cross-node read error = %v, want ErrForbidden", err)
	}
	groupScoped := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: testUserID},
		Role:      domain.RoleViewer,
		Scopes:    []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: group.ID}},
	}
	if _, err := service.EffectivePolicyForNode(ctx, groupScoped, node.ID); err != nil {
		t.Fatalf("group-scoped read failed: %v", err)
	}
	if _, err := service.GetCollectionPolicy(ctx, nodeScoped, "irrelevant"); !errors.Is(err, policy.ErrForbidden) {
		t.Errorf("node-scoped policy administration error = %v, want ErrForbidden", err)
	}
}

// TestEffectivePolicyForNodeWithoutPolicy reports the documented no-policy state.
func TestEffectivePolicyForNodeWithoutPolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newTestStore(t)
	seedPolicyUser(t, store)
	node := seedNode(t, store, testNodeID, nil)
	service := newPolicyService(t, store, nil)
	if _, err := service.EffectivePolicyForNode(ctx, adminActor(), node.ID); !errors.Is(err, policy.ErrNoPolicy) {
		t.Fatalf("no-policy error = %v, want ErrNoPolicy", err)
	}
}

// ptrString returns a pointer to value, for optional scope identifiers.
func ptrString(value string) *string {
	return &value
}
