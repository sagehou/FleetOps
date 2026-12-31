package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/harness/fault"
	"github.com/sagehou/FleetOps/internal/harness/process"
	"github.com/sagehou/FleetOps/internal/harness/store"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestBusyWriterIsRetriedAndBounded proves a write against a busy datastore is
// retried a bounded number of times and then fails visibly, rather than blocking
// forever or acknowledging work it never persisted.
func TestBusyWriterIsRetriedAndBounded(t *testing.T) {
	c := newCase(t, "busy-writer-is-retried-and-bounded", "store", "#4", "persistence.1",
		"a busy datastore produces a bounded, observable retry and a visible failure")

	path := filepath.Join(t.TempDir(), "busy.db")
	db, err := store.Open(path, store.Options{BusyTimeout: 0})
	c.NoError(err, "open datastore")

	defer func() {
		_ = db.Close()
	}()

	// A second writer holds the lock, exactly as a concurrent transaction would.
	holder, err := db.Begin()
	c.NoError(err, "hold the writer lock")
	c.Step("a competing writer holds the lock")

	attempts, err := fault.Busy(
		func() error { return db.Put("tasks", "task-1", []byte("accepted")) },
		3,
		func(err error) bool { return errors.Is(err, store.ErrBusy) },
		time.Millisecond,
	)
	c.Detail("attempts", len(attempts))

	if err == nil {
		c.Fail("the write succeeded while another writer held the lock")
	}
	c.Require(len(attempts) == 3, "retries = %d, want 3 (the budget must be finite)", len(attempts))
	c.Step("write failed with %v after %d bounded attempts", err, len(attempts))

	// Nothing may be recorded for a write that never committed.
	_, found, err := db.Get("tasks", "task-1")
	c.NoError(err, "read back after the failed write")
	c.Require(!found, "a failed write must not leave a record behind")

	c.NoError(holder.Rollback(), "release the writer lock")

	// With the lock released the same write must succeed, which proves the
	// failure above was contention rather than a broken datastore.
	c.NoError(db.Put("tasks", "task-1", []byte("accepted")), "write after the lock is released")

	_, found, err = db.Get("tasks", "task-1")
	c.NoError(err, "read back after the successful write")
	c.Require(found, "the record must be present after a successful commit")
	c.Step("the write succeeded once contention ended")
	c.Pass()
}

// TestDiskFullFailsClosed proves a commit that does not fit is refused before
// anything is written, so the component never acknowledges unpersisted work.
func TestDiskFullFailsClosed(t *testing.T) {
	c := newCase(t, "disk-full-fails-closed", "store", "#4", "persistence.1",
		"a full datastore refuses the commit and leaves no partial record")

	path := filepath.Join(t.TempDir(), "full.db")
	db, err := store.Open(path, store.Options{})
	c.NoError(err, "open datastore")

	defer func() {
		_ = db.Close()
	}()

	c.NoError(db.Put("tasks", "task-0", []byte("accepted")), "write a record before pressure")
	before := db.Stats()
	c.Detail("recordsBefore", before.Records)

	// Cap the datastore at exactly what it already holds, so any further append
	// must fail.
	db.SetCapacityBytes(before.UsedBytes)
	c.Step("capacity capped at %d bytes", before.UsedBytes)

	err = db.Put("tasks", "task-1", []byte(strings.Repeat("x", 4096)))
	if err == nil {
		c.Fail("the datastore accepted a write beyond its capacity")
	}
	c.Require(errors.Is(err, store.ErrDiskFull), "error = %v, want a disk-full error", err)
	c.Step("write refused: %v", err)

	after := db.Stats()
	c.Require(after.Records == before.Records, "records changed from %d to %d for a refused write", before.Records, after.Records)

	_, found, err := db.Get("tasks", "task-1")
	c.NoError(err, "read back the refused record")
	c.Require(!found, "a refused write must not appear in the datastore")
	c.Step("the refused record is absent and the record count is unchanged")
	c.Pass()
}

// TestRestartRecoversCommittedRecords proves a process killed mid-append
// recovers exactly the committed records and discards the torn tail.
func TestRestartRecoversCommittedRecords(t *testing.T) {
	c := newCase(t, "restart-recovers-committed-records", "store", "#28", "persistence.1",
		"an interrupted append is truncated on recovery and committed records survive")

	dir := t.TempDir()
	path := filepath.Join(dir, "restart.db")

	db, err := store.Open(path, store.Options{})
	c.NoError(err, "open datastore")

	for i := 1; i <= 3; i++ {
		c.NoError(db.Put("tasks", fmt.Sprintf("task-%d", i), []byte("accepted")), "write a committed record")
	}
	committed := db.Stats().Records
	c.NoError(db.Close(), "close the datastore cleanly")
	c.Detail("committedRecords", committed)
	c.Step("committed %d records", committed)

	// Append a partial record, which is what a crash during fsync leaves behind.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	c.NoError(err, "open the datastore for a torn append")
	_, err = file.WriteString(`{"namespace":"tasks","key":"task-4","va`)
	c.NoError(err, "append a torn record")
	c.NoError(file.Close(), "close the torn append")

	reopened, err := store.Open(path, store.Options{})
	c.NoError(err, "reopen the datastore after the crash")

	defer func() {
		_ = reopened.Close()
	}()

	stats := reopened.Stats()
	c.Detail("recoveredRecords", stats.Records)
	c.Require(stats.Records == committed, "recovered %d records, want %d", stats.Records, committed)
	c.Require(stats.Recovered, "the datastore should report that it recovered from a torn append")
	c.Step("recovered %d committed records and dropped the torn tail", stats.Records)

	keys, err := reopened.Keys("tasks")
	c.NoError(err, "list recovered keys")
	c.Require(len(keys) == committed, "key count = %d, want %d", len(keys), committed)
	c.Require(!containsString(keys, "task-4"), "the torn record must not appear as a key")
	c.Step("recovered keys: %v", keys)
	c.Pass()
}

// TestDuplicateDeliveryIsDeduplicated proves an at-least-once redelivery is
// applied once, which is the invariant the Control Plane depends on.
func TestDuplicateDeliveryIsDeduplicated(t *testing.T) {
	c := newCase(t, "duplicate-delivery-idempotent", "fault", "#10", "persistence.2",
		"a redelivered batch with the same identity is deduplicated, not applied twice")

	db, err := store.Open(filepath.Join(t.TempDir(), "dedupe.db"), store.Options{})
	c.NoError(err, "open datastore")

	defer func() {
		_ = db.Close()
	}()

	duplication := fault.NewDuplication()
	identity := "batch-2026-12-12T00:00:00Z-agent-1"
	payload := []byte(`{"samples":3}`)
	// The receiver is idempotent: it compares the stable batch identity before it
	// appends, which is the contract the Agent upload path must honour.
	deliver := func(id string, body []byte) (bool, error) {
		_, found, err := db.Get("batches", id)
		if err != nil {
			return false, err
		}
		if found {
			return true, nil
		}

		return false, db.Put("batches", id, body)
	}

	results, err := duplication.Deliver(identity, payload, 3, deliver)
	c.NoError(err, "deliver the batch three times")

	c.Require(len(results) == 3, "attempts = %d, want 3", len(results))
	c.Require(!results[0].Duplicate, "the first delivery must be new")
	for _, result := range results[1:] {
		c.Require(result.Duplicate, "attempt %d must be recognized as a duplicate", result.Attempt)
	}
	c.Step("first delivery accepted, later deliveries deduplicated")

	keys, err := db.Keys("batches")
	c.NoError(err, "list stored batches")
	c.Require(len(keys) == 1, "stored batches = %d, want exactly 1", len(keys))
	c.Require(duplication.Deliveries(identity) == 3, "attempts recorded = %d, want 3", duplication.Deliveries(identity))
	c.Step("exactly one record was stored for three deliveries")
	c.Pass()
}

// TestNetworkResetIsTreatedAsRetryable proves a transport interruption is
// classified as retryable, so a component retries instead of reporting a
// permanent failure to the user.
func TestNetworkResetIsTreatedAsRetryable(t *testing.T) {
	c := newCase(t, "network-reset-is-retryable", "fault", "#53", "",
		"a reset or truncated reply is classified as a retryable transport failure")

	ctx, cancel := timeoutContext(t, 30*time.Second)
	defer cancel()
	// The proxy sits in front of a reachable service and then breaks the network.
	target := startEchoServer(t)
	proxy, err := fault.NewNetwork(target)
	c.NoError(err, "start the fault proxy")

	defer func() {
		_ = proxy.Close()
	}()

	client := newHTTPProbe(proxy.URL())

	status, err := client.get(ctx, "/ok")
	c.NoError(err, "pass-through request")
	c.Require(status == 200, "pass-through status = %d, want 200", status)
	c.Step("pass-through request succeeded")

	proxy.ResetNext(1)
	_, err = client.get(ctx, "/ok")
	c.Require(err != nil, "a reset request must fail")
	c.Require(fault.IsConnectionError(err), "error %v should be classified as a transport failure", err)
	c.Step("reset classified as retryable: %v", err)

	// After the fault budget is spent the proxy heals itself, so the same
	// request succeeds and a component can complete its retry.
	status, err = client.get(ctx, "/ok")
	c.NoError(err, "request after the injected reset")
	c.Require(status == 200, "status after healing = %d, want 200", status)
	c.Require(proxy.Failures() == 1, "injected failures = %d, want 1", proxy.Failures())
	c.Step("the next request succeeded and exactly one fault was injected")
	c.Pass()
}

// TestRealBinariesRestart proves the supervised Control Plane and Agent
// processes stop and start again.
//
// This case deliberately asserts only what it can observe: process lifecycle,
// start counts and liveness. It makes no claim about persisted work, because the
// datastore is still a test double; the durability claim is the skipped case
// below.
func TestRealBinariesRestart(t *testing.T) {
	c := newCase(t, "real-binaries-restart", "topology", "#53", "",
		"the supervised Control Plane and Agent processes restart and come back up")

	ctx, cancel := timeoutContext(t, 3*time.Minute)
	defer cancel()

	binaries := binariesDir()
	if binaries == "" {
		c.Skip("no built binaries: FLEETOPS_HARNESS_BINARIES is unset (make go-build populates it)")
	}

	topo := startProcessTopology(ctx, t, binaries)

	components := []struct {
		name       string
		supervisor *process.Supervisor
		hard       bool
	}{
		{name: "controlplane", supervisor: topo.ControlPlane, hard: true},
		{name: "agent", supervisor: topo.Agent, hard: false},
	}

	for _, component := range components {
		restarter := fault.Restart{
			Restarter:   supervisorAdapter{component.supervisor},
			SettleDelay: 200 * time.Millisecond,
		}

		before, after, err := restarter.Inject(ctx, component.hard)
		c.NoError(err, "restart "+component.name)
		c.Require(after == before+1, "%s start count went %d -> %d, want exactly one restart", component.name, before, after)
		c.Require(component.supervisor.Alive(), "%s is not alive after the restart", component.name)
		c.Step("%s restarted (start %d -> %d) and is alive", component.name, before, after)
	}

	c.Pass()
}

// TestControlPlaneRestartPreservesAcceptedWork is the durability case.
//
// "Accepted work" is a task, so the assertion needs the real Task Engine and a real
// migrated database rather than the topology's documented test double. The case
// therefore closes the database, reopens the same file as a fresh process would, and
// asserts that the claim the Control Plane acknowledged is still there and still
// authoritative: the lease, the attempt row and the state all survive, and the
// expired-lease sweep recovers the work instead of losing it.
//
// The supervision half (the real binary coming back up under its supervisor) is
// covered by topology/real-binaries-restart; this case is about the data.
func TestControlPlaneRestartPreservesAcceptedWork(t *testing.T) {
	c := newCase(t, "control-plane-restart-preserves-accepted-work", "fault", "#4", "persistence.1",
		"accepted work survives a Control Plane restart, asserted against the real repository")

	ctx := context.Background()
	directory := t.TempDir()
	config := sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	}
	store, err := sqlitestore.New(ctx, config)
	if err != nil {
		c.Fail("open store: %v", err)
		return
	}
	if _, err := store.Migrate(ctx); err != nil {
		_ = store.Close()
		c.Fail("migrate: %v", err)
		return
	}
	instant := time.Now().UTC()
	userID := domain.UserID("11111111-2222-4111-8111-111111111111")
	nodeID := domain.NodeID("22222222-3333-4222-8222-222222222222")
	agentID := domain.AgentIdentityID("33333333-4444-4333-8333-333333333333")
	planID := domain.PlanID("44444444-5555-4444-8444-444444444444")
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: userID, Username: "restart-owner", DisplayName: "Restart Owner",
		Status: persistence.UserStatusActive, CreatedAt: instant, UpdatedAt: instant,
	}); err != nil {
		_ = store.Close()
		c.Fail("create user: %v", err)
		return
	}
	if err := store.Auth().SetRole(ctx, userID, domain.RoleOperator, userID, instant); err != nil {
		_ = store.Close()
		c.Fail("set owner role: %v", err)
		return
	}
	if err := store.Auth().SetScopes(ctx, userID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		_ = store.Close()
		c.Fail("set owner scopes: %v", err)
		return
	}
	node, err := domain.NewNode(nodeID, "restart-node", instant)
	if err != nil {
		_ = store.Close()
		c.Fail("build node: %v", err)
		return
	}
	if err := node.ApplyTrigger("enrollment_completed", instant); err != nil {
		_ = store.Close()
		c.Fail("activate node: %v", err)
		return
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		_ = store.Close()
		c.Fail("create node: %v", err)
		return
	}
	identity, err := domain.NewAgentIdentity(agentID, nodeID, "fingerprint-restart",
		contract.AgentKeyAlgorithmMLDsaX65, instant)
	if err != nil {
		_ = store.Close()
		c.Fail("build agent: %v", err)
		return
	}
	if err := identity.ApplyTrigger("enrollment_consumed", instant); err != nil {
		_ = store.Close()
		c.Fail("activate agent: %v", err)
		return
	}
	identity.Capabilities = []domain.AgentCapability{{Kind: contract.AgentCapabilityKindSystemdLifecycle}}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, userID); err != nil {
		_ = store.Close()
		c.Fail("create agent: %v", err)
		return
	}
	steps := `[{"step_id":"restart","operation":"systemd.unit.restart","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
	targets := `[{"scope_type":"node","scope_id":"` + nodeID + `"}]`
	planTargets := []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: nodeID}}
	plan := &domain.Plan{
		TaskType: "systemd.unit.restart",
		Risk:     contract.RiskLevelHigh,
		Targets:  planTargets,
		Steps: []domain.PlanStep{{
			StepID:         "restart",
			Operation:      "systemd.unit.restart",
			DependsOn:      []string{},
			FailurePolicy:  contract.TaskStepFailurePolicyStopDependents,
			ParametersHash: "sha256:params",
		}},
	}
	plan.TargetKey = domain.PlanTargetsDigest(planTargets)
	fingerprint, err := domain.PlanFingerprint(plan)
	if err != nil {
		_ = store.Close()
		c.Fail("fingerprint plan: %v", err)
		return
	}
	provenance := `{"source":"empty","graph_version":"` + domain.ImpactSnapshotDigest(domain.ImpactSnapshot{}) + `"}`
	if _, err := store.Database().Writer().ExecContext(ctx, `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, requires_approval,
		 dry_run_only, created_by_kind, created_by_id, created_at, expires_at, target_key,
		 impact_provenance)
		VALUES (?, 'systemd.unit.restart', 'high', 'approved', ?, ?, ?, '{}', 0, 0,
		        'user', ?, ?, ?, ?, ?)`,
		planID, fingerprint, targets, steps, userID,
		instant.Format("2006-01-02T15:04:05.000000000Z"),
		instant.Add(2*time.Hour).Format("2006-01-02T15:04:05.000000000Z"),
		plan.TargetKey, provenance); err != nil {
		_ = store.Close()
		c.Fail("insert plan: %v", err)
		return
	}
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store})
	if err != nil {
		_ = store.Close()
		c.Fail("build audit service: %v", err)
		return
	}
	engine, err := tasks.New(tasks.Config{Store: store, AuditTx: auditService, Tx: store, ReadTx: store})
	if err != nil {
		_ = store.Close()
		c.Fail("build task engine: %v", err)
		return
	}
	owner := userID
	seedUnitWriteGrants(ctx, c, store, userID, agentID, instant)
	operator := app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: userID},
		Role:        domain.RoleOperator,
		Permissions: append(domain.PermissionsForRole(domain.RoleOperator), domain.PermissionSystemdUnitWrite),
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
		Transport:   domain.TransportREST,
	}
	agentActor := app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: agentID},
		OwningUserID:   &owner,
		Permissions:    []domain.Permission{domain.PermissionSystemdUnitWrite},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
		GrantsResolved: true,
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: nodeID}},
		Transport:      domain.TransportAgent,
	}

	submitted, err := engine.SubmitTask(ctx, operator, planID, "", "restart-case-key")
	c.NoError(err, "submit the task")
	if err != nil {
		_ = store.Close()
		return
	}
	taskID := submitted.Value.ID
	claim, err := engine.ClaimTask(ctx, agentActor, app.ClaimInput{
		AgentID:               agentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	})
	c.NoError(err, "claim the task")
	c.Require(claim.Task != nil, "the Agent must be able to claim the task")
	c.Step("the Control Plane acknowledged the claim for task %s", taskID)

	// The process "dies" here. A restart is a fresh open of the same file.
	if err := store.Close(); err != nil {
		c.Fail("close store: %v", err)
		return
	}
	reopened, err := sqlitestore.New(ctx, config)
	if err != nil {
		c.Fail("reopen store: %v", err)
		return
	}
	defer func() { _ = reopened.Close() }()
	if _, err := reopened.Migrate(ctx); err != nil {
		c.Fail("migrate after restart: %v", err)
		return
	}
	auditAfter, err := controlplaneaudit.New(controlplaneaudit.Config{Store: reopened})
	c.NoError(err, "rebuild the audit service")
	if err != nil {
		return
	}
	restarted, err := tasks.New(tasks.Config{Store: reopened, AuditTx: auditAfter, Tx: reopened, ReadTx: reopened})
	c.NoError(err, "rebuild the task engine")
	if err != nil {
		return
	}
	stored, err := restarted.GetTask(ctx, operator, taskID)
	c.NoError(err, "read the task after the restart")
	if err != nil {
		return
	}
	c.Require(stored.Status() == contract.TaskStatusClaimed,
		"the acknowledged claim must survive the restart, got %q", stored.Status())
	c.Require(stored.ClaimedByAgentID != nil && *stored.ClaimedByAgentID == agentID,
		"the lease holder must survive the restart")
	c.Require(stored.LeaseExpiresAt != nil, "the lease deadline must survive the restart")
	c.Step("the acknowledged claim survived the restart")

	attempts, err := restarted.TaskAttempts(ctx, operator, taskID)
	c.NoError(err, "read the attempt ledger")
	c.Require(len(attempts) == 1 && attempts[0].Attempt == 1,
		"the attempt ledger must survive the restart, got %d rows", len(attempts))

	// The Agent never comes back. The recovered engine must return the work to the
	// queue rather than mark it failed: an unanswered lease says nothing about whether
	// the work happened.
	deadline := time.Now().UTC().Add(2 * time.Minute)
	recovered, err := restarted.ExpireLeases(ctx, deadline)
	c.NoError(err, "sweep expired leases after the restart")
	c.Require(len(recovered) == 1 && recovered[0].Status() == contract.TaskStatusApproved,
		"a lapsed lease must return the task to the queue, got %d recovered", len(recovered))
	after, err := restarted.GetTask(ctx, operator, taskID)
	c.NoError(err, "read the recovered task")
	c.Require(after.FinishedAt == nil, "a recovered task must not be finished")
	c.Step("the recovered task is claimable again after the restart")
	c.Pass()
}

// TestAgentRestartKeepsLocalState proves the real Agent's local SQLite state
// survives a restart.
//
// Issue #5 landed a genuine local database and a `-check` diagnostic that opens
// it and reports health, so this case no longer has to rely on a test double. It
// restarts the supervised binary and then asks the binary itself to reopen the
// same directory and report: a state directory that did not survive, or a
// database that no longer opens, fails the case.
func TestAgentRestartKeepsLocalState(t *testing.T) {
	c := newCase(t, "agent-restart-preserves-local-state", "topology", "#5", "",
		"the real Agent reopens its local SQLite state after a restart and reports healthy")

	ctx, cancel := timeoutContext(t, 3*time.Minute)
	defer cancel()

	binaries := binariesDir()
	if binaries == "" {
		c.Skip("no built binaries: FLEETOPS_HARNESS_BINARIES is unset (make go-build populates it)")
	}

	topo := startProcessTopology(ctx, t, binaries)
	dataDir := topo.AgentDataDir()
	c.Detail("agentDataDir", dataDir)

	restarter := fault.Restart{Restarter: supervisorAdapter{topo.Agent}, SettleDelay: 200 * time.Millisecond}
	before, after, err := restarter.Inject(ctx, false)
	c.NoError(err, "restart the Agent gracefully")
	c.Require(after == before+1, "start count went %d -> %d, want exactly one restart", before, after)
	c.Step("Agent restarted gracefully: start %d -> %d", before, after)

	// Ask the product binary itself to reopen the state directory. The report is
	// the product's own answer, not the harness's opinion of a double.
	report, err := inspectAgentHealth(ctx, filepath.Join(binaries, "fleetops-agent"), dataDir)
	c.NoError(err, "reopen the Agent's local state after the restart")
	c.Require(report["State"] == "ok", "agent health after restart = %v, want ok", report["State"])

	database, _ := report["Database"].(map[string]any)
	c.Require(database["State"] == "ok", "agent database health = %v, want ok", database["State"])
	c.Step("the product reopened its local database and reported %v", report["State"])
	c.Pass()
}

// inspectAgentHealth runs the Agent's own -check diagnostic against a state
// directory and decodes the JSON report.
func inspectAgentHealth(ctx context.Context, binary, dataDir string) (map[string]any, error) {
	cmd := exec.CommandContext(ctx, binary, "-check", "-data-dir", dataDir) // #nosec G204 // fixed binary and flag set
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("agent -check: %w", err)
	}

	// The check writes structured log lines to the same stream before the report;
	// the last JSON object is the report.
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		var report map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &report); err == nil && report["State"] != nil {
			return report, nil
		}
	}

	return nil, fmt.Errorf("agent -check produced no health report")
}

// containsString reports whether values contains want.
func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}

	return false
}
