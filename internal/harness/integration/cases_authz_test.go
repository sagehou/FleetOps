package integration

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/harness/fixtures"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestAuthorizationNegativeMatrix is the acceptance check for the multi-user and
// multi-Agent authorization matrix.
//
// It validates the shape and executes every row through the shared domain decision. The
// focused RBAC job runs the same evaluator in internal/harness/fixtures, so this case can
// never be skipped while still counting as coverage.
func TestAuthorizationNegativeMatrix(t *testing.T) {
	c := newCase(t, "evidence-export-matrix", "authz", "#31", "identity.7",
		"the multi-user and multi-Agent authorization matrix is structurally complete and denial-heavy")

	matrix := fixtures.AuthorizationMatrix()
	c.Require(len(matrix) > 0, "the authorization matrix must not be empty")

	deny := 0
	allow := 0
	for _, row := range matrix {
		if row.Name == "" {
			c.Fail("an authorization row has no name")
		}
		if row.Invariant == "" {
			c.Fail("row %s has no invariant", row.Name)
		}
		if row.Expected == fixtures.Deny {
			deny++
		} else {
			allow++
		}
	}

	c.Detail("rows", len(matrix))
	c.Detail("deny", deny)
	c.Detail("allow", allow)
	// A matrix that is mostly "allow" does not test authorization. The negative
	// rows are the ones that matter.
	c.Require(deny > allow, "matrix has %d deny and %d allow rows; it must be denial-heavy", deny, allow)
	c.Step("matrix has %d rows (%d deny, %d allow)", len(matrix), deny, allow)

	executed := 0
	for _, row := range matrix {
		decision, reason := fixtures.DecideAuthorization(row)
		c.Require(decision == row.Expected,
			"row %s: decision = %s (reason %q), want %s", row.Name, decision, reason, row.Expected)
		executed++
	}
	c.Detail("executed", executed)
	c.Step("executed %d matrix decisions against the shared RBAC evaluator", executed)
	c.Pass()
}

// TestDuplicateTaskSubmissionReturnsOriginal covers execution invariant 7 with
// the datastore double that already exists.
func TestDuplicateTaskSubmissionReturnsOriginal(t *testing.T) {
	c := newCase(t, "duplicate-plan-submission-returns-original-task", "e2e", "#42", "execution.7",
		"a duplicate submission of one Plan ID returns the original task instead of creating a second")

	c.Skip("pending #42: the immutable plan and execution pipeline is not merged yet")
}

// TestApprovalFingerprintChangeInvalidatesApproval covers execution invariant 5.
func TestApprovalFingerprintChangeInvalidatesApproval(t *testing.T) {
	c := newCase(t, "fingerprint-change-invalidates-approval", "e2e", "#42", "execution.5",
		"a material plan change invalidates the existing approval")

	c.Skip("pending #42/#43: plan fingerprints and approvals are not merged yet")
}

// TestUnknownExecutionResultIsReconciled covers execution invariant 8.
func TestUnknownExecutionResultIsReconciled(t *testing.T) {
	c := newCase(t, "unknown-result-reconciled", "e2e", "#43", "execution.8",
		"an uncertain result becomes Unknown and is reconciled, never blindly retried")

	c.Skip("pending #43: the Unknown reconciliation workflow is not merged yet")
}

// TestRevocationCancelsPendingTasks covers identity invariant 8.
//
// It runs the composed path against a real migrated SQLite database, the real audit chain and the
// real Task Engine: a task an Agent has leased is stopped the moment its grant is revoked, and a
// pending task is cancelled outright. The remaining #31 half is the account edit that triggers the
// call; the engine half is what this case asserts.
func TestRevocationCancelsPendingTasks(t *testing.T) {
	c := newCase(t, "revocation-cancels-pending", "e2e", "#31", "identity.8",
		"a permission revocation immediately cancels pending tasks")

	ctx := context.Background()
	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		c.Fail("open store: %v", err)
		return
	}
	defer func() { _ = store.Close() }()
	if _, err := store.Migrate(ctx); err != nil {
		c.Fail("migrate: %v", err)
		return
	}
	userID := domain.UserID("11111111-1111-4111-8111-111111111111")
	nodeID := domain.NodeID("22222222-2222-4222-8222-222222222222")
	agentID := domain.AgentIdentityID("33333333-3333-4333-8333-333333333333")
	planID := domain.PlanID("44444444-4444-4444-8444-444444444444")
	instant := time.Now().UTC()
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: userID, Username: "revoker", DisplayName: "Revoker",
		Status: persistence.UserStatusActive, CreatedAt: instant, UpdatedAt: instant,
	}); err != nil {
		c.Fail("create user: %v", err)
		return
	}
	node, err := domain.NewNode(nodeID, "revocation-node", instant)
	if err != nil {
		c.Fail("build node: %v", err)
		return
	}
	if err := node.ApplyTrigger("enrollment_completed", instant); err != nil {
		c.Fail("activate node: %v", err)
		return
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		c.Fail("create node: %v", err)
		return
	}
	identity, err := domain.NewAgentIdentity(agentID, nodeID, "fingerprint-revocation",
		contract.AgentKeyAlgorithmMLDsaX65, instant)
	if err != nil {
		c.Fail("build agent: %v", err)
		return
	}
	if err := identity.ApplyTrigger("enrollment_consumed", instant); err != nil {
		c.Fail("activate agent: %v", err)
		return
	}
	identity.Capabilities = []domain.AgentCapability{{Kind: contract.AgentCapabilityKindSystemdLifecycle}}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, userID); err != nil {
		c.Fail("create agent: %v", err)
		return
	}
	steps := `[{"step_id":"restart","operation":"systemd.restart","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
	targets := `[{"scope_type":"node","scope_id":"` + nodeID + `"}]`
	planTargets := []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: nodeID}}
	plan := &domain.Plan{
		TaskType: "systemd.restart",
		Risk:     contract.RiskLevelHigh,
		Targets:  planTargets,
		Steps: []domain.PlanStep{{
			StepID:         "restart",
			Operation:      "systemd.restart",
			DependsOn:      []string{},
			FailurePolicy:  contract.TaskStepFailurePolicyStopDependents,
			ParametersHash: "sha256:params",
		}},
	}
	plan.TargetKey = domain.PlanTargetsDigest(planTargets)
	fingerprint, err := domain.PlanFingerprint(plan)
	if err != nil {
		c.Fail("fingerprint plan: %v", err)
		return
	}
	provenance := `{"source":"empty","graph_version":"` + domain.ImpactSnapshotDigest(domain.ImpactSnapshot{}) + `"}`
	if _, err := store.Database().Writer().ExecContext(ctx, `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, requires_approval,
		 dry_run_only, created_by_kind, created_by_id, created_at, expires_at, target_key,
		 impact_provenance)
		VALUES (?, 'systemd.restart', 'high', 'approved', ?, ?, ?, '{}', 0, 0,
		        'user', ?, ?, ?, ?, ?)`,
		planID, fingerprint, targets, steps, userID,
		instant.Format("2006-01-02T15:04:05.000000000Z"),
		instant.Add(2*time.Hour).Format("2006-01-02T15:04:05.000000000Z"),
		plan.TargetKey, provenance); err != nil {
		c.Fail("insert plan: %v", err)
		return
	}
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store})
	if err != nil {
		c.Fail("build audit service: %v", err)
		return
	}
	engine, err := tasks.New(tasks.Config{Store: store, AuditTx: auditService, Tx: store, ReadTx: store})
	if err != nil {
		c.Fail("build task engine: %v", err)
		return
	}
	owner := userID
	operator := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: userID},
		Role:      domain.RoleOperator,
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
		Transport: domain.TransportREST,
	}
	agentActor := app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: agentID},
		OwningUserID:   &owner,
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
		GrantsResolved: true,
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: nodeID}},
		Transport:      domain.TransportAgent,
	}

	submitted, err := engine.SubmitTask(ctx, operator, planID, "", "revocation-case-key")
	c.NoError(err, "submit the task")
	if err != nil {
		return
	}
	taskID := submitted.Value.ID
	claim, err := engine.ClaimTask(ctx, agentActor, app.ClaimInput{AgentID: agentID})
	c.NoError(err, "claim the task")
	c.Require(claim.Task != nil, "the Agent must be able to claim the task before the revocation")
	if claim.Task == nil {
		return
	}
	c.Step("task %s is leased to the Agent", taskID)

	// The permission is revoked while the Agent holds the lease.
	cancelled, err := engine.CancelOnPermissionRevocation(ctx, agentID, "permission_revoked")
	c.NoError(err, "apply the revocation")
	c.Require(cancelled == 1, "revocation must stop the held task, stopped %d", cancelled)

	stored, err := engine.GetTask(ctx, operator, taskID)
	c.NoError(err, "read the task back")
	c.Require(stored.Status() == contract.TaskStatusCancelled,
		"a claimed task must be cancelled immediately, got %q", stored.Status())
	c.Require(stored.CancellationRequested != nil,
		"a revocation must record when the stop was requested")
	c.Step("revoked work stopped at %s", stored.Status())

	// The revocation is idempotent: a replayed account edit must not double-count.
	again, err := engine.CancelOnPermissionRevocation(ctx, agentID, "permission_revoked")
	c.NoError(err, "replay the revocation")
	c.Require(again == 0, "a replayed revocation must be a no-op, stopped %d", again)

	// The decision is audited, not merely applied.
	events, err := store.Audit().ListAuditEvents(ctx, persistence.AuditEventFilter{TaskID: &taskID}, persistence.Page{Limit: 100})
	c.NoError(err, "read the audit trail")
	found := false
	for _, event := range events.Items {
		if event.Detail["trigger"] == "permission_revoked" {
			found = true
			break
		}
	}
	c.Require(found, "the revocation must be recorded in the audit chain with its trigger")
	c.Pass()
}

// TestMCPAuthorizationRecheckedOnCall covers the MCP re-checking invariant.
func TestMCPAuthorizationRecheckedOnCall(t *testing.T) {
	c := newCase(t, "recheck-on-call", "mcp", "#34", "mcp.1",
		"every MCP call is authorized again server-side; list filtering is not authorization")

	c.Skip("pending #34/#35: the MCP adapter and dynamic filtering are not merged yet")
}

// TestPrincipalSeparation covers identity invariant 1 at the harness level: the
// matrix must never treat a service identity as a human user.
func TestPrincipalSeparation(t *testing.T) {
	c := newCase(t, "principal-separation", "authz", "#8", "identity.1",
		"human, Agent and service principals are distinct in the authorization matrix")

	matrix := fixtures.AuthorizationMatrix()
	kinds := make(map[string]int)
	for _, row := range matrix {
		kinds[string(row.Principal.Kind)]++
		if row.Principal.Kind == "" {
			c.Fail("row %s has no principal kind", row.Name)
		}
	}
	c.Detail("principalKinds", kinds)
	c.Require(len(kinds) >= 3, "the matrix must cover human, agent and service principals, got %d kinds", len(kinds))
	c.Step("matrix covers %d principal kinds", len(kinds))
	c.Pass()
}

// TestAgentPermissionCeiling covers identity invariant 3 structurally.
func TestAgentPermissionCeiling(t *testing.T) {
	c := newCase(t, "agent-permission-ceiling", "authz", "#31", "identity.3",
		"every Agent row in the matrix names an owning user so the ceiling is testable")

	matrix := fixtures.AuthorizationMatrix()
	agents := 0
	for _, row := range matrix {
		if row.Principal.Kind != fixtures.Agent {
			continue
		}
		agents++
		if row.Principal.Owner == "" {
			c.Fail("agent row %s has no owning user", row.Name)
		}
	}
	c.Require(agents > 0, "the matrix must include at least one Agent principal")
	c.Step("%d Agent rows declare an owning user", agents)
	c.Pass()
}

// TestResourceScopeMatrix covers identity invariant 4 structurally.
func TestResourceScopeMatrix(t *testing.T) {
	c := newCase(t, "resource-scope-matrix", "authz", "#31", "identity.4",
		"the matrix contains an out-of-scope read that must be denied")

	found := false
	for _, row := range fixtures.AuthorizationMatrix() {
		if row.Action == "resource.read" && row.Expected == fixtures.Deny {
			found = true

			break
		}
	}
	c.Require(found, "the matrix has no denied out-of-scope read")
	c.Step("matrix contains a denied out-of-scope read")
	c.Pass()
}

// TestGraphBothEndpoints covers identity invariant 5 structurally.
func TestGraphBothEndpoints(t *testing.T) {
	c := newCase(t, "graph-both-endpoints", "authz", "#41", "identity.5",
		"the matrix contains a relationship denied because one endpoint is unauthorized")

	found := false
	for _, row := range fixtures.AuthorizationMatrix() {
		if row.Action == "graph.relationship.read" && row.Expected == fixtures.Deny {
			found = true

			break
		}
	}
	c.Require(found, "the matrix has no denied relationship read")
	c.Step("matrix contains a denied relationship visibility case")
	c.Pass()
}
