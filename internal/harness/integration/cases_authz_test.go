package integration

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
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

// TestApprovalFingerprintChangeInvalidatesApproval covers execution invariant 5.
func TestApprovalFingerprintChangeInvalidatesApproval(t *testing.T) {
	c := newCase(t, "fingerprint-change-invalidates-approval", "e2e", "#42", "execution.5",
		"a material plan change invalidates the existing approval")

	exerciseApprovalDrift(t, c)
	c.Pass()
}

// TestUnknownExecutionResultIsReconciled covers execution invariant 8.
func TestUnknownExecutionResultIsReconciled(t *testing.T) {
	c := newCase(t, "unknown-result-reconciled", "e2e", "#43", "execution.8",
		"an uncertain result becomes Unknown and is reconciled, never blindly retried")

	exerciseUnknownRecovery(t, c)
	c.Pass()
}

// TestRevocationCancelsPendingTasks covers identity invariant 8.
//
// Revoke the Agent through its application service with both a live claim
// and a backlog larger than one page. Account changes have a separate entry point.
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
	if err := store.Auth().SetRole(ctx, userID, domain.RoleOperator, userID, instant); err != nil {
		c.Fail("set owner role: %v", err)
		return
	}
	if err := store.Auth().SetScopes(ctx, userID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		c.Fail("set owner scopes: %v", err)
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

	submitted, err := engine.SubmitTask(ctx, operator, planID, "", "revocation-case-key")
	c.NoError(err, "submit the task")
	if err != nil {
		return
	}
	taskID := submitted.Value.ID
	claim, err := engine.ClaimTask(ctx, agentActor, app.ClaimInput{
		AgentID:               agentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	})
	c.NoError(err, "claim the task")
	c.Require(claim.Task != nil, "the Agent must be able to claim the task before the revocation")
	if claim.Task == nil {
		return
	}
	c.Step("task %s is leased to the Agent", taskID)

	const pending = persistence.MaxPageLimit + 1
	err = store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		for i := range pending {
			id := fmt.Sprintf("aaaa0000-0000-4000-8000-%012d", i)
			task, err := domain.HydrateTask(id, contract.TaskStatusApproved, plan.TaskType, plan.Risk, operator.Principal)
			if err != nil {
				return err
			}
			expires := instant.Add(time.Hour)
			task.CreatedAt, task.UpdatedAt, task.ExpiresAt = instant, instant, &expires
			task.Targets = planTargets
			if err := repos.Tasks().CreateTask(ctx, *task); err != nil {
				return err
			}
		}
		return nil
	})
	c.NoError(err, "seed pending tasks at the same instant")
	identities, err := agents.New(agents.Config{Store: store, TaskRevoker: engine})
	c.NoError(err, "build Agent service")
	revoked, err := identities.RevokeAgent(ctx, operator, agentID, "permission_revoked", "")
	c.NoError(err, "revoke Agent")
	c.Require(revoked.Value.Status() == contract.AgentIdentityStatusRevoked, "identity must be revoked")
	var stopped int
	err = store.Database().Reader().QueryRowContext(ctx,
		`SELECT count(*) FROM tasks WHERE status = 'cancelled' AND cancellation_requested_at IS NOT NULL`).Scan(&stopped)
	c.NoError(err, "count committed cancellations")
	c.Require(stopped == pending+1, "expected one claim and %d approvals to stop, got %d", pending, stopped)
	c.Step("Agent revocation cancelled one held task and all %d pending tasks", pending)

	stored, err := engine.GetTask(ctx, operator, taskID)
	c.NoError(err, "read the task back")
	c.Require(stored.Status() == contract.TaskStatusCancelled,
		"a claimed task must be cancelled immediately, got %q", stored.Status())
	c.Require(stored.CancellationRequested != nil,
		"a revocation must record when the stop was requested")
	c.Step("revoked work stopped at %s", stored.Status())

	// A second pass must find no remaining eligible work.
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

	exerciseMCPRecheck(t, c)
	c.Pass()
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

// Fault and revocation fixtures need a real, narrowly authorized lease before
// injecting the fault. The signed product case uses the management API.
func seedUnitWriteGrants(ctx context.Context, c *caseRecorder, store *sqlitestore.Store, user, agent string, now time.Time) {
	const roleID = "28900000-0000-4000-8000-000000000001"
	writes := []domain.Permission{domain.PermissionSystemdUnitWrite}
	c.NoError(store.RBAC().CreateCustomRole(ctx, domain.CustomRole{
		ID: roleID, Name: "unit-writer", Permissions: writes, CreatedBy: user, CreatedAt: now, UpdatedAt: now,
	}), "create unit writer role")
	c.NoError(store.RBAC().SetUserCustomRoles(ctx, user, []domain.CustomRoleID{roleID}, user, now), "authorize unit operator")
	c.NoError(store.RBAC().SetAgentPermissionGrants(ctx, agent, writes, user, now), "authorize unit executor")
}
