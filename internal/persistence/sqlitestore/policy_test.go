package sqlitestore_test

import (
	"context"
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// collectionPolicyFixture builds one complete policy. The identity fields are supplied by the
// caller so a test can create several revisions of the same logical policy.
func collectionPolicyFixture(t *testing.T, id, revisionID, name string, scope domain.CollectionPolicyScope,
	scopeID *string, revision int64, normal domain.Seconds, author domain.UserID) domain.CollectionPolicy {
	t.Helper()
	now := timeAt(t)
	policy := domain.CollectionPolicy{
		ID:         id,
		Name:       name,
		Scope:      scope,
		ScopeID:    scopeID,
		Revision:   revision,
		RevisionID: revisionID,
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
		Anomaly:   domain.DefaultAnomalyPolicy(),
		CreatedAt: now,
		UpdatedAt: now,
		CreatedBy: domain.Principal{Kind: contract.PrincipalKindUser, ID: author},
	}
	if err := policy.Validate(); err != nil {
		t.Fatalf("build policy fixture: %v", err)
	}
	return policy
}

// TestPolicyMigrationAddsRevisionAuditAndConfigState proves migration 0004 is additive.
func TestPolicyMigrationAddsRevisionAuditAndConfigState(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	var changeSummary int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM pragma_table_info('collection_policy_revisions') WHERE name = 'change_summary'`,
	).Scan(&changeSummary); err != nil {
		t.Fatalf("read revision columns: %v", err)
	}
	if changeSummary != 1 {
		t.Fatalf("change_summary exists %d times, want 1", changeSummary)
	}
	for _, table := range []string{"policy_config_revision", "collection_policy_idempotency"} {
		var count int
		if err := store.Database().Reader().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table,
		).Scan(&count); err != nil {
			t.Fatalf("read table %s: %v", table, err)
		}
		if count != 1 {
			t.Errorf("table %s exists %d times, want 1", table, count)
		}
	}
	revision, err := store.Policies().ConfigRevision(ctx)
	if err != nil {
		t.Fatalf("read initial config revision: %v", err)
	}
	if revision != 0 {
		t.Errorf("initial config revision = %d, want 0", revision)
	}
}

// TestPolicyRepositoryStoresImmutableRevisions proves create, read, revise and history.
func TestPolicyRepositoryStoresImmutableRevisions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, nodeID(90), "policy-author")
	global := collectionPolicyFixture(t, nodeID(10), nodeID(11), "global", contract.CollectionPolicyScopeGlobal,
		nil, 1, 60, userID)

	created, err := store.Policies().CreateCollectionPolicy(ctx, persistence.PolicyCreateRequest{
		Policy:        global,
		ChangeSummary: "created",
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	if created.Replayed {
		t.Error("a first create must not report a replay")
	}
	configRevision, err := store.Policies().ConfigRevision(ctx)
	if err != nil {
		t.Fatalf("read config revision: %v", err)
	}
	if configRevision != 1 {
		t.Errorf("config revision after create = %d, want 1", configRevision)
	}

	loaded, err := store.Policies().GetCollectionPolicy(ctx, global.ID)
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	if loaded.RevisionID != global.RevisionID || loaded.Sampling.NormalSeconds != 60 {
		t.Errorf("loaded policy = %+v, want the created revision", loaded)
	}
	byScope, err := store.Policies().GetPolicyForScope(ctx, contract.CollectionPolicyScopeGlobal, nil)
	if err != nil {
		t.Fatalf("read policy by scope: %v", err)
	}
	if byScope.ID != global.ID {
		t.Errorf("policy by scope = %s, want %s", byScope.ID, global.ID)
	}

	revised := global
	revised.Revision = 2
	revised.RevisionID = nodeID(12)
	revised.Sampling.NormalSeconds = 30
	if _, err := store.Policies().ReviseCollectionPolicy(ctx, persistence.PolicyReviseRequest{
		Policy:           revised,
		ExpectedRevision: 1,
		ChangeSummary:    "revised:sampling",
	}); err != nil {
		t.Fatalf("revise policy: %v", err)
	}
	configRevision, err = store.Policies().ConfigRevision(ctx)
	if err != nil {
		t.Fatalf("read config revision: %v", err)
	}
	if configRevision != 2 {
		t.Errorf("config revision after revise = %d, want 2", configRevision)
	}

	history, err := store.Policies().ListPolicyRevisions(ctx, global.ID)
	if err != nil {
		t.Fatalf("list revisions: %v", err)
	}
	if len(history) != 2 {
		t.Fatalf("history has %d revisions, want 2", len(history))
	}
	if history[0].Policy.RevisionID != nodeID(11) || history[0].ChangeSummary != "created" {
		t.Errorf("first revision = %+v, want the created revision", history[0])
	}
	if history[1].Policy.RevisionID != nodeID(12) || history[1].ChangeSummary != "revised:sampling" {
		t.Errorf("second revision = %+v, want the revised revision", history[1])
	}
	if history[0].Policy.Sampling.NormalSeconds != 60 {
		t.Errorf("an old revision was rewritten: normal = %d, want 60",
			history[0].Policy.Sampling.NormalSeconds)
	}

	// A stale head must conflict rather than overwrite the newer revision.
	stale := global
	stale.Revision = 3
	stale.RevisionID = nodeID(13)
	_, err = store.Policies().ReviseCollectionPolicy(ctx, persistence.PolicyReviseRequest{
		Policy:           stale,
		ExpectedRevision: 1,
		ChangeSummary:    "revised:stale",
	})
	if !errors.Is(err, persistence.ErrPolicyRevisionStale) {
		t.Fatalf("stale revise error = %v, want ErrPolicyRevisionStale", err)
	}
	current, err := store.Policies().GetCollectionPolicy(ctx, global.ID)
	if err != nil {
		t.Fatalf("read policy after stale revise: %v", err)
	}
	if current.Revision != 2 || current.Sampling.NormalSeconds != 30 {
		t.Errorf("stale revise changed the head: revision=%d normal=%d", current.Revision, current.Sampling.NormalSeconds)
	}
}

// TestPolicyRepositoryRejectsDuplicateScope keeps one current policy per scope.
func TestPolicyRepositoryRejectsDuplicateScope(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, nodeID(90), "policy-author")
	first := collectionPolicyFixture(t, nodeID(10), nodeID(11), "global", contract.CollectionPolicyScopeGlobal,
		nil, 1, 60, userID)
	if _, err := store.Policies().CreateCollectionPolicy(ctx, persistence.PolicyCreateRequest{
		Policy:        first,
		ChangeSummary: "created",
	}); err != nil {
		t.Fatalf("create first policy: %v", err)
	}
	second := collectionPolicyFixture(t, nodeID(12), nodeID(13), "another global", contract.CollectionPolicyScopeGlobal,
		nil, 1, 60, userID)
	_, err := store.Policies().CreateCollectionPolicy(ctx, persistence.PolicyCreateRequest{
		Policy:        second,
		ChangeSummary: "created",
	})
	if !errors.Is(err, persistence.ErrPolicyScopeTaken) {
		t.Fatalf("duplicate scope error = %v, want ErrPolicyScopeTaken", err)
	}
	configRevision, err := store.Policies().ConfigRevision(ctx)
	if err != nil {
		t.Fatalf("read config revision: %v", err)
	}
	if configRevision != 1 {
		t.Errorf("a rejected create bumped the config revision to %d, want 1", configRevision)
	}
}

// TestPolicyIdempotentCreateReplaysAndConflicts proves the create replay contract.
func TestPolicyIdempotentCreateReplaysAndConflicts(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, nodeID(90), "policy-author")
	policy := collectionPolicyFixture(t, nodeID(10), nodeID(11), "global", contract.CollectionPolicyScopeGlobal,
		nil, 1, 60, userID)
	idempotency := &persistence.PolicyIdempotency{
		UserID:      userID,
		Key:         "idem-0001",
		RequestHash: "hash-one",
	}
	if _, err := store.Policies().CreateCollectionPolicy(ctx, persistence.PolicyCreateRequest{
		Policy:        policy,
		ChangeSummary: "created",
		Idempotency:   idempotency,
	}); err != nil {
		t.Fatalf("create policy: %v", err)
	}

	replayed, err := store.Policies().CreateCollectionPolicy(ctx, persistence.PolicyCreateRequest{
		Policy:        policy,
		ChangeSummary: "created",
		Idempotency:   idempotency,
	})
	if err != nil {
		t.Fatalf("replay policy create: %v", err)
	}
	if !replayed.Replayed || replayed.Policy.ID != policy.ID {
		t.Errorf("replay = %+v, want the original policy and Replayed=true", replayed)
	}
	configRevision, err := store.Policies().ConfigRevision(ctx)
	if err != nil {
		t.Fatalf("read config revision: %v", err)
	}
	if configRevision != 1 {
		t.Errorf("a replay bumped the config revision to %d, want 1", configRevision)
	}

	conflicting := idempotency
	conflicting.RequestHash = "hash-two"
	_, err = store.Policies().CreateCollectionPolicy(ctx, persistence.PolicyCreateRequest{
		Policy:        policy,
		ChangeSummary: "created",
		Idempotency:   conflicting,
	})
	if !errors.Is(err, persistence.ErrIdempotencyConflict) {
		t.Fatalf("idempotency conflict error = %v, want ErrIdempotencyConflict", err)
	}
}

// TestPolicyListPagination covers the cursor path and scope filter.
func TestPolicyListPagination(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, nodeID(90), "policy-author")
	for index, name := range []string{"alpha", "beta", "gamma"} {
		id := nodeID(20 + index)
		scopeID := nodeID(40 + index)
		policy := collectionPolicyFixture(t, id, nodeID(30+index), name, contract.CollectionPolicyScopeNode,
			&scopeID, 1, 60, userID)
		if _, err := store.Policies().CreateCollectionPolicy(ctx, persistence.PolicyCreateRequest{
			Policy:        policy,
			ChangeSummary: "created",
		}); err != nil {
			t.Fatalf("create policy %s: %v", name, err)
		}
	}
	first, err := store.Policies().ListCollectionPolicies(ctx, persistence.PolicyFilter{},
		persistence.Page{Limit: 2})
	if err != nil {
		t.Fatalf("list first page: %v", err)
	}
	if len(first.Items) != 2 || !first.HasMore || first.NextCursor == "" {
		t.Fatalf("first page = %+v, want two items and a cursor", first)
	}
	second, err := store.Policies().ListCollectionPolicies(ctx, persistence.PolicyFilter{},
		persistence.Page{Limit: 2, Cursor: first.NextCursor})
	if err != nil {
		t.Fatalf("list second page: %v", err)
	}
	if len(second.Items) != 1 || second.HasMore {
		t.Fatalf("second page = %+v, want one final item", second)
	}
	if first.Items[0].Name != "alpha" || first.Items[1].Name != "beta" || second.Items[0].Name != "gamma" {
		t.Errorf("pagination order = %q, %q, %q", first.Items[0].Name, first.Items[1].Name, second.Items[0].Name)
	}
	nodeScope := contract.CollectionPolicyScopeNode
	filtered, err := store.Policies().ListCollectionPolicies(ctx, persistence.PolicyFilter{Scope: &nodeScope},
		persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list by scope: %v", err)
	}
	if len(filtered.Items) != 3 {
		t.Errorf("scope filter returned %d policies, want 3", len(filtered.Items))
	}
}
