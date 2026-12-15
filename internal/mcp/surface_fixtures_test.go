package mcp_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// Fakes for the Issue #35 surface. Each one embeds the full application interface so it can
// be assigned to app.Services; only the read the surface under test actually uses is
// implemented, and an unexpected call panics in the standard Go way (nil embedded method).

// fakeTelemetry serves collected resources.
type fakeTelemetry struct {
	app.TelemetryService
	resources []domain.Resource
	err       error
	calls     int
}

// ListResources implements the collected-resource read.
func (f *fakeTelemetry) ListResources(_ context.Context, _ app.Actor, filter app.ResourceFilter, page app.PageRequest) (app.ListResult[domain.Resource], error) {
	f.calls++
	if f.err != nil {
		return app.ListResult[domain.Resource]{}, f.err
	}
	limit := page.Limit
	if limit <= 0 {
		limit = len(f.resources)
	}
	matched := make([]domain.Resource, 0, len(f.resources))
	for _, resource := range f.resources {
		if filter.NodeID != nil && (resource.NodeID == nil || *resource.NodeID != *filter.NodeID) {
			continue
		}
		if len(filter.Kinds) > 0 && !containsKind(filter.Kinds, resource.Kind) {
			continue
		}
		matched = append(matched, resource)
	}
	hasMore := len(matched) > limit
	if hasMore {
		matched = matched[:limit]
	}
	return app.ListResult[domain.Resource]{Items: matched, Page: app.Page{Limit: limit, HasMore: hasMore}}, nil
}

// containsKind reports whether kinds includes the kind.
func containsKind(kinds []domain.ResourceKind, kind domain.ResourceKind) bool {
	for _, candidate := range kinds {
		if candidate == kind {
			return true
		}
	}
	return false
}

// fakeResourceGraph serves typed relationship edges.
type fakeResourceGraph struct {
	app.ResourceGraphService
	relationships []domain.Relationship
	err           error
	calls         int
}

// ListRelationships implements the graph read.
func (f *fakeResourceGraph) ListRelationships(_ context.Context, _ app.Actor, _ app.ResourceGraphFilter, page app.PageRequest) (app.ListResult[domain.Relationship], error) {
	f.calls++
	if f.err != nil {
		return app.ListResult[domain.Relationship]{}, f.err
	}
	limit := page.Limit
	if limit <= 0 {
		limit = len(f.relationships)
	}
	items := f.relationships
	hasMore := len(items) > limit
	if hasMore {
		items = items[:limit]
	}
	return app.ListResult[domain.Relationship]{Items: items, Page: app.Page{Limit: limit, HasMore: hasMore}}, nil
}

// fakeDrift serves configuration-drift records.
type fakeDrift struct {
	app.DriftService
	records []domain.DriftRecord
	err     error
	calls   int
}

// ListDrifts implements the drift list read.
func (f *fakeDrift) ListDrifts(_ context.Context, _ app.Actor, filter app.DriftFilter, page app.PageRequest) (app.ListResult[domain.DriftRecord], error) {
	f.calls++
	if f.err != nil {
		return app.ListResult[domain.DriftRecord]{}, f.err
	}
	limit := page.Limit
	if limit <= 0 {
		limit = len(f.records)
	}
	matched := make([]domain.DriftRecord, 0, len(f.records))
	for _, record := range f.records {
		if filter.NodeID != nil && record.NodeID != *filter.NodeID {
			continue
		}
		if filter.ResourceKey != "" && record.ResourceKey != filter.ResourceKey {
			continue
		}
		if len(filter.Kinds) > 0 && !containsString(filter.Kinds, record.Kind) {
			continue
		}
		if len(filter.States) > 0 && !containsState(filter.States, record.State) {
			continue
		}
		matched = append(matched, record)
	}
	hasMore := len(matched) > limit
	if hasMore {
		matched = matched[:limit]
	}
	return app.ListResult[domain.DriftRecord]{Items: matched, Page: app.Page{Limit: limit, HasMore: hasMore}}, nil
}

// GetDrift implements the single-record read.
func (f *fakeDrift) GetDrift(_ context.Context, _ app.Actor, nodeID domain.NodeID, kind string, resourceKey string) (domain.DriftRecord, error) {
	for _, record := range f.records {
		if record.NodeID == nodeID && record.Kind == kind && record.ResourceKey == resourceKey {
			return record, nil
		}
	}
	return domain.DriftRecord{}, errors.New("drift not found")
}

// containsString reports whether values includes value.
func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

// containsState reports whether states includes state.
func containsState(states []domain.DriftState, state domain.DriftState) bool {
	for _, candidate := range states {
		if candidate == state {
			return true
		}
	}
	return false
}

// fakePolicies serves collection-policy revisions.
type fakePolicies struct {
	app.PolicyService
	policies []domain.CollectionPolicy
}

// ListCollectionPolicies implements the policy list.
func (f *fakePolicies) ListCollectionPolicies(_ context.Context, _ app.Actor, _ app.FilterScope, page app.PageRequest) (app.ListResult[domain.CollectionPolicy], error) {
	limit := page.Limit
	if limit <= 0 {
		limit = len(f.policies)
	}
	items := f.policies
	hasMore := len(items) > limit
	if hasMore {
		items = items[:limit]
	}
	return app.ListResult[domain.CollectionPolicy]{Items: items, Page: app.Page{Limit: limit, HasMore: hasMore}}, nil
}

// GetCollectionPolicy implements the single-policy read.
func (f *fakePolicies) GetCollectionPolicy(_ context.Context, _ app.Actor, id string) (domain.CollectionPolicy, error) {
	for _, policy := range f.policies {
		if policy.ID == id {
			return policy, nil
		}
	}
	return domain.CollectionPolicy{}, errors.New("policy not found")
}

// fakeLogs serves one bounded log excerpt.
type fakeLogs struct {
	app.LogService
	result domain.LogResult
	err    error
	query  app.LogQueryInput
	calls  int
}

// Query implements the log query.
func (f *fakeLogs) Query(_ context.Context, _ app.Actor, _ domain.NodeID, input app.LogQueryInput) (domain.LogResult, error) {
	f.calls++
	f.query = input
	if f.err != nil {
		return domain.LogResult{}, f.err
	}
	return f.result, nil
}

// fakePlans serves Dry Run plans.
type fakePlans struct {
	app.PlanService
	plans []domain.Plan
}

// GetPlan implements the plan read.
func (f *fakePlans) GetPlan(_ context.Context, _ app.Actor, id domain.PlanID) (domain.Plan, error) {
	for _, plan := range f.plans {
		if plan.ID == id {
			return plan, nil
		}
	}
	return domain.Plan{}, errors.New("plan not found")
}

// fakeSurfaceTasks serves the durable task read and cancellation.
type fakeSurfaceTasks struct {
	app.TaskService
	tasks      []domain.Task
	cancelCall int
	getCalls   int
}

// ListTasks implements the task list.
func (f *fakeSurfaceTasks) ListTasks(_ context.Context, _ app.Actor, _ app.TaskFilter, page app.PageRequest) (app.ListResult[domain.Task], error) {
	limit := page.Limit
	if limit <= 0 {
		limit = len(f.tasks)
	}
	items := f.tasks
	hasMore := len(items) > limit
	if hasMore {
		items = items[:limit]
	}
	return app.ListResult[domain.Task]{Items: items, Page: app.Page{Limit: limit, HasMore: hasMore}}, nil
}

// GetTask implements the single-task read.
func (f *fakeSurfaceTasks) GetTask(_ context.Context, _ app.Actor, id domain.TaskID) (domain.Task, error) {
	f.getCalls++
	for _, task := range f.tasks {
		if task.ID == id {
			return task, nil
		}
	}
	return domain.Task{}, errors.New("task not found")
}

// CancelTask implements the cancellation write.
func (f *fakeSurfaceTasks) CancelTask(_ context.Context, _ app.Actor, id domain.TaskID, _ app.CancellationReason) (app.TaskCancellation, error) {
	f.cancelCall++
	for _, task := range f.tasks {
		if task.ID == id {
			return app.TaskCancellation{Task: task}, nil
		}
	}
	return app.TaskCancellation{}, errors.New("task not found")
}

// fakeOperationService is the controlled-operation service the four write tools use.
type fakeOperationService struct {
	app.OperationService
	plan domain.Plan
	task domain.Task
}

// PlanAction returns the configured plan.
func (f *fakeOperationService) PlanAction(context.Context, app.Actor, app.ActionPlanInput) (app.IdempotentResult[domain.Plan], error) {
	return app.IdempotentResult[domain.Plan]{Value: f.plan}, nil
}

// ExecuteApprovedAction returns the configured task.
func (f *fakeOperationService) ExecuteApprovedAction(context.Context, app.Actor, domain.PlanID, string, string) (app.IdempotentResult[domain.Task], error) {
	return app.IdempotentResult[domain.Task]{Value: f.task}, nil
}

// testSurfaceTask builds a hydrated task.
func testSurfaceTask(t *testing.T, status domain.TaskStatus) domain.Task {
	t.Helper()
	task, err := domain.HydrateTask("task-1", status, "package_upgrade", contract.RiskLevelMedium,
		domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-1"})
	if err != nil {
		t.Fatalf("hydrate task: %v", err)
	}
	return *task
}

// testSurfacePlan builds a hydrated plan.
func testSurfacePlan(t *testing.T, id string) domain.Plan {
	t.Helper()
	plan, err := domain.HydratePlan(id, contract.PlanStatusProposed, "package_upgrade",
		contract.RiskLevelMedium, "sha256:abcd")
	if err != nil {
		t.Fatalf("hydrate plan: %v", err)
	}
	return *plan
}

// testSurfaceDrift builds one drift record.
func testSurfaceDrift(nodeID string, kind string, key string) domain.DriftRecord {
	return domain.DriftRecord{
		NodeID:             nodeID,
		Kind:               kind,
		ResourceKey:        key,
		DisplayName:        "nginx.service",
		State:              domain.DriftStateActive,
		ChangeType:         "modified",
		Classification:     "unplanned_change",
		Severity:           contract.SeverityWarning,
		FingerprintVersion: "fleetops.config-fingerprint/v1",
		DiffDigest:         "sha256:drift",
		FieldCount:         1,
		OccurrenceCount:    2,
		FirstDetectedAt:    time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC),
		LastDetectedAt:     time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC),
	}
}

// testSurfacePolicy builds one collection policy.
func testSurfacePolicy(id string) domain.CollectionPolicy {
	return domain.CollectionPolicy{
		ID:         id,
		Name:       "baseline",
		Scope:      contract.CollectionPolicyScopeGlobal,
		Revision:   3,
		RevisionID: id + "-r3",
		Categories: []domain.MetricCategory{contract.MetricCategoryBasic},
		CreatedAt:  time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC),
		UpdatedAt:  time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC),
		CreatedBy:  domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-1"},
	}
}

// testSurfaceRelationship builds one graph edge.
func testSurfaceRelationship(from, to string) domain.Relationship {
	return domain.Relationship{
		FromResourceID: from,
		ToResourceID:   to,
		Type:           contract.RelationshipTypeContains,
		Source:         contract.RelationshipSourceAgentDiscovery,
		Visibility:     contract.ResourceVisibilityUnverified,
		Confidence:     0.9,
		ObservedAt:     time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC),
		LastSeenAt:     time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC),
		Revision:       1,
	}
}

// surfaceServices assembles the fakes for one server.
func surfaceServices(nodes *fakeNodeService, telemetry *fakeTelemetry, graph *fakeResourceGraph,
	drift *fakeDrift, policies *fakePolicies, logs *fakeLogs, plans *fakePlans, tasks *fakeSurfaceTasks) app.Services {
	return app.Services{
		Nodes:         nodes,
		Telemetry:     telemetry,
		ResourceGraph: graph,
		Drift:         drift,
		Policies:      policies,
		Logs:          logs,
		Plans:         plans,
		Tasks:         tasks,
	}
}

// allSurfaceActions returns the complete action grant used by surface tests.
func allSurfaceActions() map[mcp.Action][]string {
	return map[mcp.Action][]string{
		mcp.ActionListNodes:         {"*"},
		mcp.ActionReadNode:          {"*"},
		mcp.ActionReadNodeMetrics:   {"*"},
		mcp.ActionListResources:     {"*"},
		mcp.ActionListRelationships: {"*"},
		mcp.ActionListPolicies:      {"*"},
		mcp.ActionReadPolicy:        {"*"},
		mcp.ActionListDrifts:        {"*"},
		mcp.ActionQueryLogs:         {"*"},
		mcp.ActionListTasks:         {"*"},
		mcp.ActionReadTask:          {"*"},
		mcp.ActionOperateTask:       {"*"},
		mcp.ActionReadPlan:          {"*"},
		mcp.ActionPlanOperation:     {"*"},
		mcp.ActionRestartService:    {"*"},
		mcp.ActionRestartContainer:  {"*"},
		mcp.ActionExecuteOperation:  {"*"},
		mcp.ActionListSkills:        {"*"},
		mcp.ActionInvokeSkill:       {"*"},
	}
}

// newSurfaceServer builds a server around the fakes.
func newSurfaceServer(t *testing.T, authorizer mcp.Authorizer, services app.Services) *mcp.Server {
	t.Helper()
	server, err := mcp.NewServer(mcp.Config{
		Services:   services,
		Authorizer: authorizer,
		Info:       mcp.ServerInfo{Name: "fleetops", Version: "test"},
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	return server
}

// delayedNodeService is a node reader with a controllable delay, error and concurrency count.
type delayedNodeService struct {
	*fakeNodeService
	mu      sync.Mutex
	delay   time.Duration
	fail    bool
	block   bool
	getCall int
}

// GetNode implements the node read with the configured behaviour.
func (f *delayedNodeService) GetNode(ctx context.Context, actor app.Actor, id domain.NodeID) (domain.Node, error) {
	f.mu.Lock()
	f.getCall++
	fail := f.fail
	block := f.block
	delay := f.delay
	f.mu.Unlock()
	if block {
		<-ctx.Done()
		return domain.Node{}, ctx.Err()
	}
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return domain.Node{}, ctx.Err()
		}
	}
	if fail {
		return domain.Node{}, errors.New("upstream unavailable")
	}
	return f.fakeNodeService.GetNode(ctx, actor, id)
}

// calls reports the GetNode count.
func (f *delayedNodeService) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.getCall
}

// setFail toggles the failure.
func (f *delayedNodeService) setFail(value bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = value
}

// setBlock toggles a context-blocking read.
func (f *delayedNodeService) setBlock(value bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.block = value
}

// mutableClock is a manually advanced clock for the freshness cache.
type mutableClock struct {
	now time.Time
}

// Now reports the fake instant.
func (c *mutableClock) Now() time.Time { return c.now }

// advance moves the clock.
func (c *mutableClock) advance(delta time.Duration) { c.now = c.now.Add(delta) }

// promptCall builds a prompts/get request with the routing name matching the body.
func promptCall(actor app.Actor, arguments map[string]string) mcp.Call {
	return request(actor, "prompts/get", mcp.PromptDiagnoseNode, map[string]any{"name": mcp.PromptDiagnoseNode, "arguments": arguments})
}

// completeCall builds a completion/complete request.
func completeCall(actor app.Actor, refType, name, uri, argument string, context map[string]string, limit int) mcp.Call {
	return request(actor, "completion/complete", "", map[string]any{
		"ref":      map[string]any{"type": refType, "name": name, "uri": uri},
		"argument": map[string]any{"name": argument, "value": ""},
		"context":  map[string]any{"arguments": context},
		"limit":    limit,
	})
}

// textOf returns the prompt text of a successful prompts/get result.
func textOf(t *testing.T, result map[string]any) string {
	t.Helper()
	messages, ok := result["messages"].([]any)
	if !ok || len(messages) == 0 {
		t.Fatalf("prompt result has no messages: %+v", result)
	}
	message := messages[0].(map[string]any)
	content, ok := message["content"].(map[string]any)
	if !ok {
		t.Fatalf("prompt message has no content: %+v", message)
	}
	text, ok := content["text"].(string)
	if !ok {
		t.Fatalf("prompt content has no text: %+v", content)
	}
	return text
}

// completionValuesOf returns the values of a successful completion result.
func completionValuesOf(t *testing.T, result map[string]any) ([]string, bool) {
	t.Helper()
	completion, ok := result["completion"].(map[string]any)
	if !ok {
		t.Fatalf("result has no completion object: %+v", result)
	}
	raw, ok := completion["values"].([]any)
	if !ok {
		t.Fatalf("completion has no values array: %+v", completion)
	}
	values := make([]string, 0, len(raw))
	for _, value := range raw {
		text, ok := value.(string)
		if !ok {
			t.Fatalf("completion value is not a string: %+v", value)
		}
		values = append(values, text)
	}
	hasMore, _ := completion["hasMore"].(bool)
	return values, hasMore
}

// containsValue reports whether values includes value.
func containsValue(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
