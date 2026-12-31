package healthchecks_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/healthchecks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/harness/fixtures"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Fixture identifiers are stable strings, never secrets.
const (
	testUserID  = domain.UserID("11111111-1111-4111-8111-111111111111")
	testNodeID  = domain.NodeID("22222222-2222-4222-8222-222222222222")
	testNode2ID = domain.NodeID("33333333-3333-4333-8333-333333333333")
	testAgentID = domain.AgentIdentityID("44444444-4444-4444-8444-444444444444")
	testTaskID  = domain.TaskID("55555555-5555-4555-8555-555555555555")
)

// testNow is the fixed epoch for every fixture.
var testNow = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

// testClock is a mutable clock so a retry can be advanced without sleeping.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

// Now implements domain.Clock.
func (c *testClock) Now() domain.Timestamp {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now.UTC()
}

// Advance moves the clock forward.
func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// pingCall is one recorded check-in.
type pingCall struct {
	URL  string
	Kind domain.HealthcheckPingKind
}

// fakeAPI is a scriptable Healthchecks adapter.
type fakeAPI struct {
	mu sync.Mutex

	checks  map[string]domain.HealthcheckCheck
	created []domain.HealthcheckCheckInput
	paused  []string
	pings   []pingCall
	next    int

	createErr error
	getErr    error
	pauseErr  error

	pingResult healthchecks.PingResult
}

// newFakeAPI returns an empty adapter that reports success by default.
func newFakeAPI() *fakeAPI {
	return &fakeAPI{
		checks:     make(map[string]domain.HealthcheckCheck),
		next:       1,
		pingResult: healthchecks.PingResult{Outcome: domain.HealthcheckAttemptDelivered, StatusCode: 200},
	}
}

// GetCheck reads a seeded check.
func (f *fakeAPI) GetCheck(_ context.Context, checkUUID string) (domain.HealthcheckCheck, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return domain.HealthcheckCheck{}, f.getErr
	}
	check, ok := f.checks[checkUUID]
	if !ok {
		return domain.HealthcheckCheck{}, &healthchecks.APIError{
			Operation: "get_check", Code: "endpoint_missing", Retryable: false,
			Err: errors.New("seeded check does not exist"),
		}
	}
	return check, nil
}

// CreateCheck stores one managed check.
func (f *fakeAPI) CreateCheck(_ context.Context, input domain.HealthcheckCheckInput) (domain.HealthcheckCheck, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return domain.HealthcheckCheck{}, f.createErr
	}
	uuid := fmt.Sprintf("check-%d", f.next)
	f.next++
	check := domain.HealthcheckCheck{
		UUID:          uuid,
		Name:          input.Name,
		PingURL:       "https://hc.example/ping/" + uuid,
		Status:        "new",
		PeriodSeconds: input.PeriodSeconds,
		GraceSeconds:  input.GraceSeconds,
	}
	f.checks[uuid] = check
	f.created = append(f.created, input)
	return check, nil
}

// PauseCheck records a successful pause.
func (f *fakeAPI) PauseCheck(_ context.Context, checkUUID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pauseErr != nil {
		return f.pauseErr
	}
	f.paused = append(f.paused, checkUUID)
	return nil
}

// Ping records one check-in.
func (f *fakeAPI) Ping(_ context.Context, pingURL string, kind domain.HealthcheckPingKind) healthchecks.PingResult {
	call := pingCall{URL: pingURL, Kind: kind}
	f.mu.Lock()
	f.pings = append(f.pings, call)
	result := f.pingResult
	f.mu.Unlock()
	return result
}

// DefaultPingURL derives a URL for a created check.
func (f *fakeAPI) DefaultPingURL(checkUUID string) string {
	return "https://hc.example/ping/" + checkUUID
}

// seedCheck stores one existing check.
func (f *fakeAPI) seedCheck(check domain.HealthcheckCheck) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if check.PingURL == "" {
		check.PingURL = "https://hc.example/ping/" + check.UUID
	}
	f.checks[check.UUID] = check
}

// setPauseError changes the next pause result.
func (f *fakeAPI) setPauseError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pauseErr = err
}

// setPingResult changes the default check-in result.
func (f *fakeAPI) setPingResult(result healthchecks.PingResult) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pingResult = result
}

// recordedPings copies the check-in ledger.
func (f *fakeAPI) recordedPings() []pingCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]pingCall(nil), f.pings...)
}

// pauseCalls copies the pause ledger.
func (f *fakeAPI) pauseCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.paused...)
}

// createdChecks copies the create ledger.
func (f *fakeAPI) createdChecks() []domain.HealthcheckCheckInput {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]domain.HealthcheckCheckInput(nil), f.created...)
}

// fixture is one migrated Control Plane store with a real audit chain and the service.
type fixture struct {
	store   *sqlitestore.Store
	service *healthchecks.Service
	api     *fakeAPI
	clock   *testClock
	audit   *controlplaneaudit.Service
	logs    *bytes.Buffer
	dbPath  string
}

// newFixture opens a migrated store and builds the real service around the fake adapter.
func newFixture(t *testing.T, configure func(*healthchecks.Config)) *fixture {
	t.Helper()
	ctx := context.Background()
	directory := t.TempDir()
	dbPath := filepath.Join(directory, "data", "controlplane.sqlite")
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             dbPath,
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate store: %v", err)
	}
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: testUserID, Username: "healthcheck-owner", DisplayName: "Healthcheck Owner",
		Status: persistence.UserStatusActive, CreatedAt: testNow, UpdatedAt: testNow,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := store.Auth().SetRole(ctx, testUserID, domain.RoleOperator, testUserID, testNow); err != nil {
		t.Fatalf("set owner role: %v", err)
	}
	if err := store.Auth().SetScopes(ctx, testUserID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		t.Fatalf("set owner scopes: %v", err)
	}
	for _, node := range []struct {
		id       domain.NodeID
		disabled bool
	}{
		{testNodeID, false},
		{testNode2ID, true},
	} {
		built, buildErr := domain.NewNode(node.id, "hc-"+node.id[len(node.id)-4:], testNow)
		if buildErr != nil {
			t.Fatalf("build node: %v", buildErr)
		}
		if node.disabled {
			if triggerErr := built.ApplyTrigger("operator_disabled", testNow); triggerErr != nil {
				t.Fatalf("disable node: %v", triggerErr)
			}
		}
		if err := store.Nodes().CreateNode(ctx, *built); err != nil {
			t.Fatalf("create node: %v", err)
		}
	}

	clock := &testClock{now: testNow}
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: clock})
	if err != nil {
		t.Fatalf("build audit service: %v", err)
	}
	logs := &bytes.Buffer{}
	api := newFakeAPI()
	config := healthchecks.Config{
		Store:  store,
		API:    api,
		Audit:  auditService,
		Clock:  clock,
		Retry:  domain.HealthcheckRetryPolicy{MaxAttempts: 3, BaseDelay: 60, MaxDelay: 300},
		Queue:  domain.HealthcheckQueuePolicy{MaxPending: 20, PendingTTL: 3600, MaxPingsPerRun: 20, MaxBindingsPerRun: 20, FailureThreshold: 3},
		Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	if configure != nil {
		configure(&config)
	}
	service, err := healthchecks.New(config)
	if err != nil {
		t.Fatalf("build healthcheck service: %v", err)
	}
	return &fixture{
		store: store, service: service, api: api, clock: clock, audit: auditService,
		logs: logs, dbPath: dbPath,
	}
}

// operatorActor is an instance-scoped human with the node permissions.
func operatorActor() app.Actor {
	return app.Actor{
		Principal: domain.Principal{
			Kind: contract.PrincipalKindUser, ID: testUserID, DisplayName: "Healthcheck Operator",
		},
		Permissions: []domain.Permission{
			domain.PermissionNodesRead, domain.PermissionNodesWrite,
			domain.PermissionTasksRead, domain.PermissionTasksOperate,
		},
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
		Transport: domain.TransportREST,
	}
}

// agentActor is the seeded Agent principal on the first node.
func agentActor() app.Actor {
	owner := testUserID
	return app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: testAgentID},
		OwningUserID:   &owner,
		Permissions:    []domain.Permission{domain.PermissionSystemdUnitWrite},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
		GrantsResolved: true,
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}},
		Transport:      domain.TransportAgent,
	}
}

// seedAgent creates the active Agent identity the task-engine isolation test claims with.
func (f *fixture) seedAgent(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	identity, err := domain.NewAgentIdentity(testAgentID, testNodeID, "fingerprint-healthcheck",
		contract.AgentKeyAlgorithmMLDsaX65, testNow)
	if err != nil {
		t.Fatalf("build agent identity: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", testNow); err != nil {
		t.Fatalf("activate agent identity: %v", err)
	}
	identity.Capabilities = []domain.AgentCapability{{Kind: contract.AgentCapabilityKindSystemdLifecycle}}
	if err := f.store.Agents().CreateAgentIdentity(ctx, *identity, testUserID); err != nil {
		t.Fatalf("create agent identity: %v", err)
	}
	if err := fixtures.SeedTaskGrants(ctx, f.store.RBAC(), testUserID, testAgentID, testNow,
		domain.PermissionSystemdUnitWrite); err != nil {
		t.Fatal(err)
	}
}

// createManaged binds one managed check to a node/task type.
func (f *fixture) createManaged(t *testing.T, nodeID domain.NodeID, taskType string) domain.HealthcheckBinding {
	t.Helper()
	binding, err := f.service.CreateCheck(context.Background(), operatorActor(), domain.HealthcheckCreateInput{
		NodeID: nodeID, TaskType: taskType, CheckName: "check-" + taskType, PeriodSeconds: 60, GraceSeconds: 30,
	})
	if err != nil {
		t.Fatalf("create managed check for %s: %v", taskType, err)
	}
	return binding
}

// bindExisting binds one seeded check to a node/task type.
func (f *fixture) bindExisting(t *testing.T, nodeID domain.NodeID, taskType, checkUUID string) domain.HealthcheckBinding {
	t.Helper()
	binding, err := f.service.BindCheck(context.Background(), operatorActor(), domain.HealthcheckBindInput{
		NodeID: nodeID, TaskType: taskType, CheckUUID: checkUUID,
	})
	if err != nil {
		t.Fatalf("bind existing check for %s: %v", taskType, err)
	}
	return binding
}

// storeBinding reads one binding back from storage.
func (f *fixture) storeBinding(t *testing.T, id string) domain.HealthcheckBinding {
	t.Helper()
	binding, err := f.store.Healthchecks().GetBinding(context.Background(), id)
	if err != nil {
		t.Fatalf("read binding %s: %v", id, err)
	}
	return binding
}

// seedTask inserts one approved task a seeded Agent can claim.
func (f *fixture) seedTask(t *testing.T) domain.Task {
	t.Helper()
	ctx := context.Background()
	task, err := domain.NewTask(testTaskID, domain.OperationSystemdRestart, contract.RiskLevelHigh,
		domain.Principal{Kind: contract.PrincipalKindUser, ID: testUserID}, testNow)
	if err != nil {
		t.Fatalf("build task: %v", err)
	}
	task.PlanFingerprint = "sha256:healthcheck-task"
	task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}}
	step, err := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial, domain.OperationSystemdRestart)
	if err != nil {
		t.Fatalf("build task step: %v", err)
	}
	step.ParametersHash = "sha256:healthcheck-task-parameters"
	step.FailurePolicy = contract.TaskStepFailurePolicyStopTask
	task.Steps = []domain.TaskStep{*step}
	expires := testNow.Add(2 * time.Hour)
	task.ExpiresAt = &expires
	if err := task.ApplyTrigger("approval_not_required", testNow); err != nil {
		t.Fatalf("approve task: %v", err)
	}
	if err := f.store.Tasks().CreateTask(ctx, *task); err != nil {
		t.Fatalf("create task: %v", err)
	}
	return *task
}

// pingsFor reads the stored check-ins of one binding.
func (f *fixture) pingsFor(t *testing.T, bindingID string) []domain.HealthcheckPing {
	t.Helper()
	pings, err := f.store.Healthchecks().ListPings(context.Background(), domain.HealthcheckPingFilter{
		BindingID: &bindingID,
	}, 50)
	if err != nil {
		t.Fatalf("list pings: %v", err)
	}
	return pings
}

// auditEvents returns the audit events with one action.
func (f *fixture) auditEvents(t *testing.T, action string) []domain.AuditEvent {
	t.Helper()
	filter := persistence.AuditEventFilter{Action: &action}
	page, err := f.store.Audit().ListAuditEvents(context.Background(), filter, persistence.Page{Limit: 100})
	if err != nil {
		t.Fatalf("list audit events for %s: %v", action, err)
	}
	return page.Items
}
