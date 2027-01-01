package resourcegraph_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// graphDenials writes authz.denied through the real audit chain, mirroring the production denial
// recorder. A fake that only counted calls would not prove the audit record exists.
type graphDenials struct {
	store *sqlitestore.Store
	clock domain.Clock
}

// RecordDenial implements app.DenialRecorder.
func (d *graphDenials) RecordDenial(ctx context.Context, actor app.Actor,
	target []domain.ResourceScope, reason string) error {
	eventID, err := idgen.UUID()
	if err != nil {
		return err
	}
	now := d.clock.Now()
	event := domain.AuditEvent{
		ID:         eventID,
		OccurredAt: now,
		RecordedAt: now,
		Action:     domain.AuditActionAuthorizationDenied,
		Outcome:    contract.AuditOutcomeDenied,
		Actor: domain.AuditActor{
			Principal:     actor.Principal,
			PrincipalKind: actor.Principal.Kind,
			OwningUserID:  actor.OwningUserID,
		},
		Target:      append([]domain.ResourceScope(nil), target...),
		Transport:   domain.TransportREST,
		Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile:            contract.RedactionProfileStandard,
			RulesApplied:       []contract.RedactionRule{},
			RedactedFields:     []string{},
			RedactedFieldCount: 0,
		},
		Detail: map[string]any{"reason": reason},
	}
	_, err = d.store.Audit().AppendAuditEvent(ctx, event)
	return err
}

// recordAdminEdge writes one active administrator edge.
func recordAdminEdge(t *testing.T, f *graphFixture, from, to domain.ResourceID,
	kind domain.RelationshipType) {
	t.Helper()
	if _, err := f.service.RecordAdminRelationship(context.Background(), f.instanceActor(),
		relationship(from, to, kind, domain.RelationshipSourceAdmin, instant())); err != nil {
		t.Fatalf("record admin edge %s -[%s]-> %s: %v", from, kind, to, err)
	}
}

// recordUnverifiedEdge writes one Agent-discovered edge, which is unverified by rule.
func recordUnverifiedEdge(t *testing.T, f *graphFixture, from, to domain.ResourceID,
	kind domain.RelationshipType) {
	t.Helper()
	if _, err := f.store.ResourceGraph().ApplyRelationships(context.Background(),
		[]domain.RelationshipObservation{relationship(from, to, kind,
			domain.RelationshipSourceAgentDiscovery, instant())}, instant()); err != nil {
		t.Fatalf("record unverified edge %s -[%s]-> %s: %v", from, kind, to, err)
	}
}

// recordStaleEdge writes one explicit operation edge whose presence state is stale. The storage
// contract accepts a declared visibility from an explicit source; this lets the test exercise the
// confidence mapping without a multi-snapshot aging sequence.
func recordStaleEdge(t *testing.T, f *graphFixture, from, to domain.ResourceID,
	kind domain.RelationshipType) {
	t.Helper()
	observation := relationship(from, to, kind,
		domain.RelationshipSourceOperationExecutor, instant())
	observation.Visibility = domain.RelationshipVisibilityStale
	if _, err := f.service.RecordOperationRelationships(context.Background(), serviceActor(),
		[]domain.RelationshipObservation{observation}); err != nil {
		t.Fatalf("record stale edge %s -[%s]-> %s: %v", from, kind, to, err)
	}
}

// denialEvents returns every authz.denied event in the fixture's audit chain.
func denialEvents(t *testing.T, f *graphFixture) []domain.AuditEvent {
	t.Helper()
	action := domain.AuditActionAuthorizationDenied
	page, err := f.store.Audit().ListAuditEvents(context.Background(),
		persistence.AuditEventFilter{Action: &action}, persistence.Page{Limit: 50})
	if err != nil {
		t.Fatalf("list denial events: %v", err)
	}
	return page.Items
}

// queryIDs returns the resource identities of a query result and their depths.
func queryIDs(result app.DependencyResult) map[domain.ResourceID]int {
	ids := make(map[domain.ResourceID]int, len(result.Items))
	for _, item := range result.Items {
		ids[item.Resource.ID] = item.Depth
	}
	return ids
}

// impactedIDs returns the identities of an impact list.
func impactedIDs(resources []domain.ImpactedResource) []domain.ResourceID {
	ids := make([]domain.ResourceID, 0, len(resources))
	for _, resource := range resources {
		ids = append(ids, resource.ResourceID)
	}
	return ids
}

// TestDependencyQueryFollowsTypedDirectionsAndDepth proves the direction vocabulary is applied to
// the stored arrow rather than to a generic graph walk, and that depth is a hard hop count.
func TestDependencyQueryFollowsTypedDirectionsAndDepth(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newGraphFixture(t)
	recordAdminEdge(t, f, f.nodeA, "project-a", domain.RelationshipTypeContains)
	recordAdminEdge(t, f, "project-a", "container-a", domain.RelationshipTypeContains)
	recordAdminEdge(t, f, "project-a", "container-b", domain.RelationshipTypeContains)
	recordAdminEdge(t, f, "container-a", f.nodeA, domain.RelationshipTypeRunsOn)
	recordAdminEdge(t, f, "project-b", "container-b", domain.RelationshipTypeDependsOn)

	depthOne, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: f.nodeA,
		Direction:  domain.ImpactDirectionDownstream,
		Depth:      1,
		Limit:      10,
	})
	if err != nil {
		t.Fatalf("downstream depth 1: %v", err)
	}
	one := queryIDs(depthOne)
	if len(one) != 2 || one["project-a"] != 1 || one["container-a"] != 1 {
		t.Fatalf("downstream depth 1 = %v, want project-a and container-a at depth 1", one)
	}
	if _, present := one["container-b"]; present {
		t.Fatalf("depth 1 reached container-b: %v", one)
	}

	depthTwo, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: f.nodeA,
		Direction:  domain.ImpactDirectionDownstream,
		Depth:      2,
		Limit:      10,
	})
	if err != nil {
		t.Fatalf("downstream depth 2: %v", err)
	}
	two := queryIDs(depthTwo)
	if len(two) != 3 || two["container-b"] != 2 || two["project-a"] != 1 {
		t.Fatalf("downstream depth 2 = %v, want container-b at depth 2", two)
	}
	if !depthTwo.DepthLimitReached {
		t.Error("depth 2 did not report that the graph continues beyond the requested depth")
	}

	filtered, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: f.nodeA,
		Direction:  domain.ImpactDirectionDownstream,
		Depth:      2,
		Types:      []domain.RelationshipType{domain.RelationshipTypeContains},
		Limit:      10,
	})
	if err != nil {
		t.Fatalf("filtered query: %v", err)
	}
	filteredIDs := queryIDs(filtered)
	if len(filteredIDs) != 3 || filteredIDs["container-a"] != 2 {
		t.Fatalf("contains-only query = %v, want container-a only through the contains path", filteredIDs)
	}

	upstream, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: "container-a",
		Direction:  domain.ImpactDirectionUpstream,
		Depth:      2,
		Types:      []domain.RelationshipType{domain.RelationshipTypeContains},
		Limit:      10,
	})
	if err != nil {
		t.Fatalf("upstream query: %v", err)
	}
	upstreamIDs := queryIDs(upstream)
	if len(upstreamIDs) != 2 || upstreamIDs["project-a"] != 1 || upstreamIDs[f.nodeA] != 2 {
		t.Fatalf("upstream contains query = %v, want project-a then node-a", upstreamIDs)
	}

	placement, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: "container-a",
		Direction:  domain.ImpactDirectionUpstream,
		Depth:      1,
		Types:      []domain.RelationshipType{domain.RelationshipTypeRunsOn},
		Limit:      10,
	})
	if err != nil {
		t.Fatalf("upstream runs_on query: %v", err)
	}
	if ids := queryIDs(placement); len(ids) != 1 || ids[f.nodeA] != 1 {
		t.Fatalf("upstream runs_on query = %v, want node-a at depth 1", ids)
	}

	if _, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: f.nodeA, Depth: 11,
	}); err == nil {
		t.Fatal("depth 11 was accepted")
	}
	if _, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: f.nodeA, Direction: "sideways",
	}); err == nil {
		t.Fatal("an undeclared direction was accepted")
	}
	if _, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: f.nodeA, Types: []domain.RelationshipType{"teleports"},
	}); err == nil {
		t.Fatal("an undeclared relationship type was accepted")
	}
}

// TestDependencyQueryDetectsCyclesAndDeduplicates proves a two-node cycle is traversed once and
// reported as a cycle instead of growing the result forever.
func TestDependencyQueryDetectsCyclesAndDeduplicates(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newGraphFixture(t)
	recordAdminEdge(t, f, "container-a", "project-a", domain.RelationshipTypeDependsOn)
	recordAdminEdge(t, f, "project-a", "container-a", domain.RelationshipTypeDependsOn)

	result, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: "container-a",
		Direction:  domain.ImpactDirectionDownstream,
		Depth:      5,
		Limit:      20,
	})
	if err != nil {
		t.Fatalf("cyclic query: %v", err)
	}
	if len(result.Items) != 1 || result.Items[0].Resource.ID != "project-a" {
		t.Fatalf("cyclic query items = %+v, want project-a exactly once", result.Items)
	}
	if !result.CycleDetected {
		t.Fatal("the cycle was not reported")
	}

	analysis, err := f.service.AnalyzeImpact(ctx, f.instanceActor(), app.ImpactRequest{
		Targets: []domain.ResourceID{"container-a"},
		Depth:   5,
	})
	if err != nil {
		t.Fatalf("cyclic impact: %v", err)
	}
	if !analysis.CycleDetected {
		t.Fatal("the impact cycle was not reported")
	}
	indirect := impactedIDs(analysis.Snapshot.IndirectlyAffected)
	if len(indirect) != 1 || indirect[0] != "project-a" {
		t.Fatalf("cyclic impact indirect = %v, want project-a once", indirect)
	}
}

// TestImpactAnalysisTransitiveClosureAndConfidence proves the frozen snapshot distinguishes
// certain from potential impact and carries the weakest relationship confidence.
func TestImpactAnalysisTransitiveClosureAndConfidence(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newGraphFixture(t)
	recordAdminEdge(t, f, f.nodeA, "project-a", domain.RelationshipTypeContains)
	recordUnverifiedEdge(t, f, "project-a", "container-a", domain.RelationshipTypeContains)
	recordStaleEdge(t, f, "project-a", "container-b", domain.RelationshipTypeContains)

	analysis, err := f.service.AnalyzeImpact(ctx, f.instanceActor(), app.ImpactRequest{
		Targets: []domain.ResourceID{f.nodeA},
		Depth:   3,
	})
	if err != nil {
		t.Fatalf("analyze impact: %v", err)
	}
	snapshot := analysis.Snapshot
	if len(snapshot.DirectlyChanged) != 1 || snapshot.DirectlyChanged[0].ResourceID != f.nodeA {
		t.Fatalf("directly changed = %+v, want the node", snapshot.DirectlyChanged)
	}
	if snapshot.DirectlyChanged[0].Confidence != domain.ImpactConfidenceActive {
		t.Errorf("direct confidence = %q, want active", snapshot.DirectlyChanged[0].Confidence)
	}
	indirect := impactedIDs(snapshot.IndirectlyAffected)
	if len(indirect) != 3 {
		t.Fatalf("indirect = %v, want project-a, container-a and container-b", indirect)
	}
	confidence := make(map[domain.ResourceID]domain.ImpactConfidence)
	paths := make(map[domain.ResourceID][]domain.ResourceID)
	for _, resource := range snapshot.IndirectlyAffected {
		confidence[resource.ResourceID] = resource.Confidence
		paths[resource.ResourceID] = resource.Path
	}
	if confidence["project-a"] != domain.ImpactConfidenceActive {
		t.Errorf("project-a confidence = %q, want active", confidence["project-a"])
	}
	if confidence["container-a"] != domain.ImpactConfidenceUnverified {
		t.Errorf("container-a confidence = %q, want unverified", confidence["container-a"])
	}
	if confidence["container-b"] != domain.ImpactConfidenceStale {
		t.Errorf("container-b confidence = %q, want stale", confidence["container-b"])
	}
	if len(paths["container-a"]) != 2 || paths["container-a"][0] != "project-a" ||
		paths["container-a"][1] != "container-a" {
		t.Errorf("container-a path = %v, want the complete visible path", paths["container-a"])
	}
	if got := []domain.ResourceID{f.nodeA, "project-a"}; !reflect.DeepEqual(analysis.Certain, got) {
		t.Errorf("certain = %v, want %v", analysis.Certain, got)
	}
	if got := []domain.ResourceID{"container-a", "container-b"}; !reflect.DeepEqual(analysis.Potential, got) {
		t.Errorf("potential = %v, want %v", analysis.Potential, got)
	}
	if len(snapshot.BlockedRelationships) != 2 {
		t.Fatalf("blocked relationships = %d, want the unverified and stale edges",
			len(snapshot.BlockedRelationships))
	}
	if snapshot.DepthLimitReached {
		t.Error("depth 3 reached a limit on a two-hop graph")
	}

	// A Critical plan's blocking rule consumes the frozen list directly.
	assessment, err := domain.AssessRisk([]string{"docker.container.restart"},
		[]domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: f.nodeA}}, snapshot)
	if err != nil {
		t.Fatalf("assess risk: %v", err)
	}
	if len(snapshot.BlockingRelationships()) != 2 {
		t.Errorf("blocking relationships = %d, want the unverified and stale edges",
			len(snapshot.BlockingRelationships()))
	}
	if assessment.Risk != contract.RiskLevelMedium || !assessment.RequiresApproval {
		t.Errorf("risk = %s, requires approval = %t; want medium with approval",
			assessment.Risk, assessment.RequiresApproval)
	}
}

// TestImpactSnapshotIsReproducibleAndPlanReady proves the same graph produces the same snapshot
// content and the same #25 plan fingerprint, independent of insertion order and capture time.
func TestImpactSnapshotIsReproducibleAndPlanReady(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newGraphFixture(t)
	recordAdminEdge(t, f, f.nodeA, "project-a", domain.RelationshipTypeContains)
	recordAdminEdge(t, f, "project-a", "container-a", domain.RelationshipTypeContains)
	recordAdminEdge(t, f, "project-a", "container-b", domain.RelationshipTypeContains)

	first, err := f.service.AnalyzeImpact(ctx, f.instanceActor(), app.ImpactRequest{
		Targets: []domain.ResourceID{f.nodeA},
		Depth:   3,
	})
	if err != nil {
		t.Fatalf("first analysis: %v", err)
	}
	second, err := f.service.AnalyzeImpact(ctx, f.instanceActor(), app.ImpactRequest{
		Targets: []domain.ResourceID{f.nodeA},
		Depth:   3,
	})
	if err != nil {
		t.Fatalf("second analysis: %v", err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("two analyses of the same graph differ:\n%+v\n%+v", first, second)
	}
	if first.Snapshot.CapturedAt.IsZero() {
		t.Fatal("the snapshot has no capture instant")
	}
	digest := domain.ImpactSnapshotDigest(first.Snapshot)
	if digest != domain.ImpactSnapshotDigest(second.Snapshot) {
		t.Fatal("the snapshot digest is not reproducible")
	}
	later := first.Snapshot
	later.CapturedAt = later.CapturedAt.Add(time.Hour)
	if digest != domain.ImpactSnapshotDigest(later) {
		t.Fatal("the digest included the capture instant")
	}

	// The snapshot is directly assignable to the #25 plan content and is fingerprinted.
	plan := func(id domain.PlanID, impact domain.ImpactSnapshot) string {
		value := &domain.Plan{
			ID:               id,
			TaskType:         "docker.container.restart",
			Risk:             contract.RiskLevelHigh,
			RequiresApproval: true,
			DryRunOnly:       false,
			Targets: []domain.ResourceScope{
				{Type: contract.ScopeTypeNode, ID: f.nodeA},
			},
			Steps: []domain.PlanStep{{
				StepID:         "restart",
				Operation:      "docker.container.restart",
				DependsOn:      []string{},
				FailurePolicy:  contract.TaskStepFailurePolicyStopDependents,
				ParametersHash: "sha256:0123456789abcdef",
				ParameterNames: []string{},
				Reversible:     true,
			}},
			Impact: impact,
		}
		fingerprint, err := domain.PlanFingerprint(value)
		if err != nil {
			t.Fatalf("plan fingerprint: %v", err)
		}
		return fingerprint
	}
	if plan("plan-one", first.Snapshot) != plan("plan-two", later) {
		t.Fatal("the plan fingerprint changed with a different capture instant")
	}
}

// TestImpactScopeFilteringHidesResourcesAndPaths proves an invisible resource does not appear in a
// result, a path or an error message, and that a concrete out-of-scope read is a redacted 403 with
// an authz.denied event.
func TestImpactScopeFilteringHidesResourcesAndPaths(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newGraphFixture(t)
	// project-a and container-a are on node A; container-b is on node B. container-b depends on
	// project-a, so a change to project-a would affect container-b for an instance-scoped caller.
	recordAdminEdge(t, f, "container-a", "project-a", domain.RelationshipTypeDependsOn)
	recordAdminEdge(t, f, "container-b", "project-a", domain.RelationshipTypeDependsOn)
	actor := f.nodeActor(t, f.nodeA)

	query, err := f.service.QueryRelationships(ctx, actor, app.DependencyQuery{
		ResourceID: "project-a",
		Direction:  domain.ImpactDirectionDownstream,
		Depth:      2,
		Limit:      20,
	})
	if err != nil {
		t.Fatalf("scoped query: %v", err)
	}
	if ids := queryIDs(query); len(ids) != 1 || ids["container-a"] != 1 {
		t.Fatalf("scoped query = %v, want only container-a", ids)
	}
	if strings.Contains(fmt.Sprintf("%+v", query), "container-b") {
		t.Fatalf("the scoped query leaked container-b:\n%+v", query)
	}

	analysis, err := f.service.AnalyzeImpact(ctx, actor, app.ImpactRequest{
		Targets: []domain.ResourceID{"project-a"},
		Depth:   2,
	})
	if err != nil {
		t.Fatalf("scoped impact: %v", err)
	}
	if ids := impactedIDs(analysis.Snapshot.IndirectlyAffected); len(ids) != 1 || ids[0] != "container-a" {
		t.Fatalf("scoped indirect = %v, want only container-a", ids)
	}
	if strings.Contains(fmt.Sprintf("%+v", analysis), "container-b") {
		t.Fatalf("the scoped analysis leaked container-b:\n%+v", analysis)
	}

	// The execution precondition must refuse because the full impact set contains an invisible
	// resource. The error is redacted and the refusal is audited.
	if _, err := f.service.VerifyImpactComplete(ctx, actor, app.ImpactRequest{
		Targets: []domain.ResourceID{"project-a"},
		Depth:   2,
	}); err == nil {
		t.Fatal("an impact scope with an invisible resource was accepted for execution")
	} else {
		var authErr *app.AuthError
		if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePermissionDenied {
			t.Fatalf("execution refusal = %v, want permission_denied", err)
		}
		if strings.Contains(err.Error(), "container-b") {
			t.Fatalf("the refusal leaked container-b: %v", err)
		}
	}

	if _, err := f.service.QueryRelationships(ctx, actor, app.DependencyQuery{
		ResourceID: "container-b",
	}); err == nil {
		t.Fatal("a concrete out-of-scope resource was accepted")
	} else {
		var authErr *app.AuthError
		if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePermissionDenied {
			t.Fatalf("out-of-scope read = %v, want permission_denied", err)
		}
		if strings.Contains(err.Error(), "container-b") {
			t.Fatalf("the refusal leaked the identity: %v", err)
		}
	}
	if _, err := f.service.AnalyzeImpact(ctx, actor, app.ImpactRequest{
		Targets: []domain.ResourceID{"container-b"},
	}); err == nil {
		t.Fatal("an out-of-scope impact target was accepted")
	}

	denials := denialEvents(t, f)
	if len(denials) < 3 {
		t.Fatalf("denial events = %d, want at least 3", len(denials))
	}
	for _, event := range denials {
		if event.Outcome != contract.AuditOutcomeDenied {
			t.Errorf("denial outcome = %q, want denied", event.Outcome)
		}
		if len(event.Target) != 0 {
			t.Errorf("denial event named a target scope: %+v", event.Target)
		}
	}
}

// TestImpactExcludesTombstonedResources proves a retired identity is not part of a live impact
// snapshot and is only reachable through the explicit historical query.
func TestImpactExcludesTombstonedResources(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newGraphFixture(t)
	recordAdminEdge(t, f, f.nodeA, "container-a", domain.RelationshipTypeContains)
	inserted, err := f.store.ResourceGraph().TombstoneResource(ctx, domain.ResourceTombstone{
		ResourceID:   "container-a",
		State:        domain.TombstoneRemoved,
		Reason:       "container rebuilt",
		TombstonedAt: instant(),
	})
	if err != nil {
		t.Fatalf("tombstone container-a: %v", err)
	}
	if !inserted {
		t.Fatal("the tombstone was not recorded")
	}

	active, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: f.nodeA,
		Direction:  domain.ImpactDirectionDownstream,
		Depth:      2,
	})
	if err != nil {
		t.Fatalf("active query: %v", err)
	}
	if ids := queryIDs(active); len(ids) != 0 {
		t.Fatalf("active query = %v, want no tombstoned resource", ids)
	}

	historical, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: f.nodeA,
		Direction:  domain.ImpactDirectionDownstream,
		Depth:      2,
		Historical: true,
	})
	if err != nil {
		t.Fatalf("historical query: %v", err)
	}
	if len(historical.Items) != 1 || historical.Items[0].Resource.ID != "container-a" {
		t.Fatalf("historical query = %+v, want container-a", historical.Items)
	}
	if historical.Items[0].Resource.Visibility != domain.RelationshipVisibilityRemoved {
		t.Errorf("historical visibility = %q, want removed", historical.Items[0].Resource.Visibility)
	}

	analysis, err := f.service.AnalyzeImpact(ctx, f.instanceActor(), app.ImpactRequest{
		Targets: []domain.ResourceID{f.nodeA},
		Depth:   2,
	})
	if err != nil {
		t.Fatalf("impact with a tombstone: %v", err)
	}
	if ids := impactedIDs(analysis.Snapshot.IndirectlyAffected); len(ids) != 0 {
		t.Fatalf("impact included a tombstoned resource: %v", ids)
	}

	if _, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: "container-a",
	}); err == nil {
		t.Fatal("a tombstoned root was accepted without the historical mode")
	}
	if _, err := f.service.AnalyzeImpact(ctx, f.instanceActor(), app.ImpactRequest{
		Targets: []domain.ResourceID{"container-a"},
	}); err == nil {
		t.Fatal("a tombstoned impact target was accepted")
	}
}

// TestImpactAnnotatesOpenConflictsWithoutChoosingASide proves the effective edge is marked as
// disputed, the candidate target is not silently installed, and the candidate identity never
// appears in the result.
func TestImpactAnnotatesOpenConflictsWithoutChoosingASide(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newGraphFixture(t)
	if _, err := f.service.RecordOperationRelationships(ctx, serviceActor(),
		[]domain.RelationshipObservation{relationship("container-a", "project-a",
			domain.RelationshipTypeRunsOn, domain.RelationshipSourceOperationExecutor, instant())}); err != nil {
		t.Fatalf("record effective runs_on: %v", err)
	}
	if _, err := f.service.RecordOperationRelationships(ctx, serviceActor(),
		[]domain.RelationshipObservation{relationship("container-a", "project-b",
			domain.RelationshipTypeRunsOn, domain.RelationshipSourceOperationExecutor,
			instant().Add(time.Minute))}); err != nil {
		t.Fatalf("record conflicting runs_on: %v", err)
	}
	conflicts, err := f.service.ListConflicts(ctx, f.instanceActor(),
		app.RelationshipConflictFilter{}, app.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("list conflicts: %v", err)
	}
	if len(conflicts.Items) != 1 {
		t.Fatalf("open conflicts = %d, want 1", len(conflicts.Items))
	}
	candidateID := conflicts.Items[0].ID

	result, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: "project-a",
		Direction:  domain.ImpactDirectionDownstream,
		Depth:      1,
		Limit:      10,
	})
	if err != nil {
		t.Fatalf("query with an open conflict: %v", err)
	}
	if len(result.Items) != 1 || result.Items[0].Resource.ID != "container-a" {
		t.Fatalf("query items = %+v, want container-a", result.Items)
	}
	if len(result.Items[0].Path) != 1 {
		t.Fatalf("query path = %+v, want one step", result.Items[0].Path)
	}
	step := result.Items[0].Path[0]
	if step.Edge.To != "project-a" {
		t.Errorf("effective target = %q, want project-a; the candidate was silently installed",
			step.Edge.To)
	}
	if !step.Edge.Conflicted {
		t.Fatal("the disputed edge was not annotated")
	}
	if len(step.Edge.OpenConflictIDs) != 1 || step.Edge.OpenConflictIDs[0] != candidateID {
		t.Errorf("conflict ids = %v, want %s", step.Edge.OpenConflictIDs, candidateID)
	}
	if strings.Contains(fmt.Sprintf("%+v", result), "project-b") {
		t.Fatalf("the query exposed the candidate target:\n%+v", result)
	}

	analysis, err := f.service.AnalyzeImpact(ctx, f.instanceActor(), app.ImpactRequest{
		Targets: []domain.ResourceID{"project-a"},
		Depth:   1,
	})
	if err != nil {
		t.Fatalf("impact with an open conflict: %v", err)
	}
	if len(analysis.Edges) != 1 || !analysis.Edges[0].Conflicted {
		t.Fatalf("impact edges = %+v, want one annotated disputed edge", analysis.Edges)
	}
	if strings.Contains(fmt.Sprintf("%+v", analysis), "project-b") {
		t.Fatalf("the impact analysis exposed the candidate target:\n%+v", analysis)
	}
}

// TestDependencyQueryPaginationAndStableOrdering proves pages are a deterministic slice of the
// same closure and that the page bound is clamped rather than widened.
func TestDependencyQueryPaginationAndStableOrdering(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newGraphFixture(t)
	extra := make([]domain.Resource, 0, 5)
	for index := 1; index <= 5; index++ {
		id := fmt.Sprintf("impact-%d", index)
		extra = append(extra, seedResource(id, contract.ResourceKindContainer, f.nodeA))
	}
	if _, err := f.store.Telemetry().ApplyInventoryReport(ctx, domain.InventoryReport{
		BatchID:     "impact-extra",
		NodeID:      f.nodeA,
		AgentID:     f.agentA,
		CollectedAt: instant(),
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources:   extra,
	}, instant(), domain.RelationshipPolicy{}); err != nil {
		t.Fatalf("seed extra resources: %v", err)
	}
	for _, resource := range extra {
		recordAdminEdge(t, f, f.nodeA, resource.ID, domain.RelationshipTypeContains)
	}

	seen := make(map[domain.ResourceID]struct{})
	cursor := ""
	pages := 0
	for {
		page, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
			ResourceID: f.nodeA,
			Direction:  domain.ImpactDirectionDownstream,
			Depth:      1,
			Limit:      2,
			Cursor:     cursor,
		})
		if err != nil {
			t.Fatalf("page %d: %v", pages, err)
		}
		if page.Page.Limit != 2 {
			t.Fatalf("page limit = %d, want 2", page.Page.Limit)
		}
		for _, item := range page.Items {
			if _, duplicate := seen[item.Resource.ID]; duplicate {
				t.Fatalf("page %d repeated %s", pages, item.Resource.ID)
			}
			seen[item.Resource.ID] = struct{}{}
		}
		pages++
		if !page.Page.HasMore {
			break
		}
		if page.Page.NextCursor == "" {
			t.Fatal("a page with more rows returned no cursor")
		}
		cursor = page.Page.NextCursor
		if pages > 10 {
			t.Fatal("pagination did not terminate")
		}
	}
	if len(seen) != 5 || pages != 3 {
		t.Fatalf("pages = %d, distinct ids = %d; want 3 pages of 5", pages, len(seen))
	}
	for _, id := range []domain.ResourceID{"impact-1", "impact-2", "impact-3", "impact-4", "impact-5"} {
		if _, present := seen[id]; !present {
			t.Errorf("pagination missed %s", id)
		}
	}

	clamped, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: f.nodeA,
		Direction:  domain.ImpactDirectionDownstream,
		Depth:      1,
		Limit:      10000,
	})
	if err != nil {
		t.Fatalf("clamped query: %v", err)
	}
	if clamped.Page.Limit != domain.MaxImpactLimit {
		t.Errorf("clamped limit = %d, want %d", clamped.Page.Limit, domain.MaxImpactLimit)
	}
	if _, err := f.service.QueryRelationships(ctx, f.instanceActor(), app.DependencyQuery{
		ResourceID: f.nodeA, Cursor: "not-a-cursor",
	}); err == nil {
		t.Fatal("an invalid cursor was accepted")
	}
}

// TestImpactLimitsRejectOversizedInputs proves the hard bounds fail closed before any storage
// work is performed.
func TestImpactLimitsRejectOversizedInputs(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newGraphFixture(t)
	if _, err := f.service.AnalyzeImpact(ctx, f.instanceActor(), app.ImpactRequest{}); err == nil {
		t.Fatal("an empty target set was accepted")
	}
	targets := make([]domain.ResourceID, domain.MaxImpactDirectTargets+1)
	for index := range targets {
		targets[index] = fmt.Sprintf("target-%05d", index)
	}
	if _, err := f.service.AnalyzeImpact(ctx, f.instanceActor(), app.ImpactRequest{
		Targets: targets,
	}); err == nil {
		t.Fatal("a target set above the snapshot limit was accepted")
	}
	if _, err := f.service.AnalyzeImpact(ctx, f.instanceActor(), app.ImpactRequest{
		Targets: []domain.ResourceID{f.nodeA},
		Depth:   11,
	}); err == nil {
		t.Fatal("depth 11 was accepted")
	}
	if _, err := f.service.AnalyzeImpact(ctx, f.instanceActor(), app.ImpactRequest{
		Targets: []domain.ResourceID{f.nodeA},
		Types:   []domain.RelationshipType{"teleports"},
	}); err == nil {
		t.Fatal("an undeclared relationship type was accepted")
	}
}

// TestVerifyImpactCompleteForTaskDoesNotRecordDenials proves the Task Engine's non-auditing
// verification variant enforces the same human-only and hidden-scope rules without writing a
// denial while the caller may hold the SQLite writer transaction.
func TestVerifyImpactCompleteForTaskDoesNotRecordDenials(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newGraphFixture(t)
	recordAdminEdge(t, f, "container-a", "project-a", domain.RelationshipTypeDependsOn)
	recordAdminEdge(t, f, "container-b", "project-a", domain.RelationshipTypeDependsOn)
	before := len(denialEvents(t, f))
	scoped := f.nodeActor(t, f.nodeA)
	if _, err := f.service.VerifyImpactCompleteForTask(ctx, scoped, app.ImpactRequest{
		Targets: []domain.ResourceID{"project-a"}, Depth: 2,
	}); err == nil {
		t.Fatal("a hidden impact scope was accepted for task verification")
	} else {
		var authErr *app.AuthError
		if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePermissionDenied {
			t.Fatalf("hidden impact refusal = %v, want permission_denied", err)
		}
	}
	agent := app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-task-precheck"},
		Permissions: []domain.Permission{domain.PermissionGraphRead, domain.PermissionResourcesRead},
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
	}
	if _, err := f.service.VerifyImpactCompleteForTask(ctx, agent, app.ImpactRequest{
		Targets: []domain.ResourceID{"container-a"}, Depth: 1,
	}); err == nil {
		t.Fatal("an agent actor was accepted for task impact verification")
	}
	if after := len(denialEvents(t, f)); after != before {
		t.Fatalf("task impact verification wrote %d denial audits", after-before)
	}
	if _, err := f.service.VerifyImpactCompleteForTask(ctx, f.instanceActor(), app.ImpactRequest{
		Targets: []domain.ResourceID{"project-a"}, Depth: 2,
	}); err != nil {
		t.Fatalf("complete authorized task impact verification: %v", err)
	}
}
