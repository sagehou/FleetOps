package httpapi_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

const (
	grantRevokeNodeID      = "29000000-0000-4000-8000-000000000102"
	grantRevokeOtherUserID = "29000000-0000-4000-8000-000000000202"
)

// TestGrantRouteRevokesAcrossPages drives the real administrator PATCH route over
// SQLite: a mixed out-of-bounds scope write is refused, clearing the target account
// cancels 201 tasks by ID across page boundaries, another account's tasks stay live,
// the same key replays after a restart without duplicate audit, and a manager demoted
// before the retry is refused without task or audit side effects.
func TestGrantRouteRevokesAcrossPages(t *testing.T) {
	t.Parallel()
	f := newGrantRouteFixture(t)
	ctx := context.Background()
	cookies := map[string]string{"fleetops_session": f.owner.sessionCookie}
	now := f.clock.Now()
	node := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: grantRouteNodeID}
	otherNode := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: grantRevokeNodeID}

	session := decodeResponse[generated.AuthSession](t,
		doRequest(t, f.server, http.MethodGet, "/api/v1/auth/session", nil, cookies, "", ""))
	ownerID := string(session.User.ID)

	want := make(map[string]domain.TaskStatus, persistence.MaxPageLimit+3)
	err := f.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		outside, err := domain.NewNode(grantRevokeNodeID, "grant-revoke-other-node", now)
		if err != nil {
			return err
		}
		if err := outside.ApplyTrigger("enrollment_completed", now); err != nil {
			return err
		}
		if err := repos.Nodes().CreateNode(ctx, *outside); err != nil {
			return err
		}
		if err := repos.Users().CreateUser(ctx, persistence.UserAccount{
			ID: grantRevokeOtherUserID, Username: "grant-revoke-other",
			DisplayName: "Grant Revoke Other", Status: persistence.UserStatusActive,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		if err := repos.Auth().SetRole(ctx, grantRouteUserID, domain.RoleAdmin, ownerID, now); err != nil {
			return err
		}
		if err := repos.Auth().SetScopes(ctx, grantRouteUserID, []domain.ResourceScope{node}); err != nil {
			return err
		}
		if err := repos.Auth().SetRole(ctx, grantRevokeOtherUserID, domain.RoleAdmin, ownerID, now); err != nil {
			return err
		}
		if err := repos.Auth().SetScopes(ctx, grantRevokeOtherUserID,
			[]domain.ResourceScope{domain.InstanceScope()}); err != nil {
			return err
		}
		seed := func(id, creator string, status domain.TaskStatus) error {
			task, err := domain.HydrateTask(id, contract.TaskStatusApproved, domain.OperationSystemdRestart,
				contract.RiskLevelHigh, domain.Principal{Kind: contract.PrincipalKindUser, ID: creator})
			if err != nil {
				return err
			}
			step, err := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial,
				domain.OperationSystemdRestart)
			if err != nil {
				return err
			}
			step.FailurePolicy = contract.TaskStepFailurePolicyStopDependents
			step.ParametersHash = "sha256:params"
			task.Steps = []domain.TaskStep{*step}
			task.CreatedAt, task.UpdatedAt = now, now
			expires := now.Add(time.Hour)
			task.ExpiresAt = &expires
			task.Targets = []domain.ResourceScope{node}
			want[id] = status
			return repos.Tasks().CreateTask(ctx, *task)
		}
		for i := range persistence.MaxPageLimit + 1 {
			if err := seed(fmt.Sprintf("c2900000-0000-4000-8000-%012d", i),
				grantRouteUserID, contract.TaskStatusCancelled); err != nil {
				return err
			}
		}
		for i := 1; i <= 2; i++ {
			if err := seed(fmt.Sprintf("d2900000-0000-4000-8000-%012d", i),
				grantRevokeOtherUserID, contract.TaskStatusApproved); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed revocation tasks: %v", err)
	}

	path := "/api/v1/users/" + grantRouteUserID + "/scopes"
	initial := decodeGrantUserScopes(t, doRequest(t, f.server, http.MethodGet, path, nil, cookies, "", ""))
	assertGrantScopes(t, initial.Scopes, node)

	// Scope the real Owner session to node A, then offer a mixed A+B assignment.
	if err := f.store.Auth().SetScopes(ctx, ownerID, []domain.ResourceScope{node}); err != nil {
		t.Fatal(err)
	}
	auditBeforeMixed := grantMutationAudits(t, f)
	mixed := doRequestWithKey(t, f.server, http.MethodPatch, path, generated.UserScopesPatch{
		ExpectedVersion: initial.Version,
		Scopes: []generated.ResourceScope{
			{ScopeType: generated.ScopeTypeNode, ScopeID: stringPointer(node.ID)},
			{ScopeType: generated.ScopeTypeNode, ScopeID: stringPointer(otherNode.ID)},
		},
	}, cookies, testOrigin, f.owner.csrf, "grant-route-mixed-out-of-bounds")
	assertGrantProblem(t, mixed, http.StatusForbidden, app.AuthCodePermissionDenied)
	if got := grantMutationAudits(t, f); got != auditBeforeMixed {
		t.Fatalf("mixed out-of-bounds refusal appended audits: %d -> %d", auditBeforeMixed, got)
	}
	afterMixed := decodeGrantUserScopes(t, doRequest(t, f.server, http.MethodGet, path, nil, cookies, "", ""))
	if afterMixed.Version != initial.Version {
		t.Fatalf("mixed refusal changed scope version: %d -> %d", initial.Version, afterMixed.Version)
	}
	assertGrantScopes(t, afterMixed.Scopes, node)
	unchanged := make(map[string]domain.TaskStatus, len(want))
	for id := range want {
		unchanged[id] = contract.TaskStatusApproved
	}
	assertGrantRevocationState(t, f, unchanged)

	if err := f.store.Auth().SetScopes(ctx, ownerID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		t.Fatal(err)
	}
	managerID, manager := loginGrantRouteManager(t, f, "grant-revoke-owner")
	managerCookies := map[string]string{"fleetops_session": manager.sessionCookie}
	patch := generated.UserScopesPatch{ExpectedVersion: initial.Version, Scopes: []generated.ResourceScope{}}
	const key = "grant-route-clear-across-pages"
	clearedResult := doRequestWithKey(t, f.server, http.MethodPatch, path, patch,
		managerCookies, testOrigin, manager.csrf, key)
	if clearedResult.status != http.StatusOK || clearedResult.headers.Get("Idempotency-Replayed") == "true" {
		t.Fatalf("PATCH clear = %d replay=%q (body %s)", clearedResult.status,
			clearedResult.headers.Get("Idempotency-Replayed"), clearedResult.body)
	}
	cleared := decodeGrantUserScopes(t, clearedResult)
	if cleared.UserID != grantRouteUserID || cleared.Version <= initial.Version {
		t.Fatalf("cleared scopes = %+v, want a newer revision", cleared)
	}
	assertGrantScopes(t, cleared.Scopes)
	assertGrantRevocationState(t, f, want)
	auditAfterClear := grantMutationAudits(t, f)
	if auditAfterClear-auditBeforeMixed != persistence.MaxPageLimit+2 {
		t.Fatalf("expected one account audit and one per cancelled task, got %d", auditAfterClear-auditBeforeMixed)
	}
	totalAfterClear := grantTotalAudits(t, f)

	f.restart(t)
	if got := grantMutationAudits(t, f); got != auditAfterClear {
		t.Fatalf("restart changed grant audits: %d -> %d", auditAfterClear, got)
	}
	if got := grantTotalAudits(t, f); got != totalAfterClear {
		t.Fatalf("restart changed audit events: %d -> %d", totalAfterClear, got)
	}

	replayResult := doRequestWithKey(t, f.server, http.MethodPatch, path, patch,
		managerCookies, testOrigin, manager.csrf, key)
	if replayResult.status != http.StatusOK || replayResult.headers.Get("Idempotency-Replayed") != "true" {
		t.Fatalf("replay = %d replay=%q (body %s)", replayResult.status,
			replayResult.headers.Get("Idempotency-Replayed"), replayResult.body)
	}
	replayed := decodeGrantUserScopes(t, replayResult)
	if replayed.Version != cleared.Version {
		t.Fatalf("replayed version = %d, want %d", replayed.Version, cleared.Version)
	}
	assertGrantScopes(t, replayed.Scopes)
	if got := grantMutationAudits(t, f); got != auditAfterClear {
		t.Fatalf("replay appended audits: %d -> %d", auditAfterClear, got)
	}
	if got := grantTotalAudits(t, f); got != totalAfterClear {
		t.Fatalf("replay appended audit events: %d -> %d", totalAfterClear, got)
	}
	assertGrantRevocationState(t, f, want)

	demoteGrantRouteManager(t, f, managerID)
	f.restart(t)
	auditAfterDemote := grantMutationAudits(t, f)
	denialAfterDemote := grantDenialAudits(t, f)
	deniedReplay := doRequestWithKey(t, f.server, http.MethodPatch, path, patch,
		managerCookies, testOrigin, manager.csrf, key)
	assertGrantProblem(t, deniedReplay, http.StatusForbidden, app.AuthCodePermissionDenied)
	if got := deniedReplay.headers.Get("Idempotency-Replayed"); got != "" {
		t.Fatalf("denied replay header = %q, want empty", got)
	}
	if got := grantMutationAudits(t, f); got != auditAfterDemote {
		t.Fatalf("denied replay appended audits: %d -> %d", auditAfterDemote, got)
	}
	if got := grantDenialAudits(t, f); got != denialAfterDemote+1 {
		t.Fatalf("denied replay recorded %d denial audits, want %d", got, denialAfterDemote+1)
	}
	assertGrantRevocationState(t, f, want)
	exerciseAgentImpactRevocation(t, f, want)
}

func grantMutationAudits(t *testing.T, f *grantRouteFixture) int {
	t.Helper()
	var count int
	if err := f.store.Database().Reader().QueryRowContext(context.Background(),
		`SELECT count(*) FROM audit_events WHERE action IN (?, ?, ?)`,
		domain.AuditActionUserUpdated, domain.AuditActionTaskTransitioned, domain.AuditActionAgentGrantsChanged).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func assertGrantRevocationState(t *testing.T, f *grantRouteFixture, want map[string]domain.TaskStatus) {
	t.Helper()
	rows, err := f.store.Database().Reader().QueryContext(context.Background(), `
		SELECT t.id, t.status, t.cancellation_requested_at IS NOT NULL,
		       (SELECT count(*) FROM audit_events a
		         WHERE a.task_id = t.id AND a.action = ?
		           AND json_extract(a.detail, '$.trigger') = 'permission_revoked')
		  FROM tasks t`, domain.AuditActionTaskTransitioned)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	seen, changes := 0, 0
	for rows.Next() {
		var id, status string
		var requested, audits int
		if err := rows.Scan(&id, &status, &requested, &audits); err != nil {
			t.Fatal(err)
		}
		expected, ok := want[id]
		if !ok {
			t.Fatalf("unexpected task %s", id)
		}
		wantRequested, wantAudits := 0, 0
		if expected == contract.TaskStatusCancelled {
			wantRequested, wantAudits = 1, 1
			changes++
		}
		if status != string(expected) || requested != wantRequested || audits != wantAudits {
			t.Fatalf("task %s: status=%s requested=%d audits=%d, want %s and %d",
				id, status, requested, audits, expected, wantAudits)
		}
		seen++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if f.probe.published != changes || f.probe.observed != changes {
		t.Fatalf("expected %d notifications per sink, got %d and %d", changes, f.probe.published, f.probe.observed)
	}
	if seen != len(want) {
		t.Fatalf("checked %d tasks, want %d", seen, len(want))
	}
}

// Keep the direct node and operation grant. Only the frozen dependency on
// the second node is lost. The two direct-only controls must remain approved.
func exerciseAgentImpactRevocation(t *testing.T, f *grantRouteFixture, want map[string]domain.TaskStatus) {
	t.Helper()
	ctx := t.Context()
	now := f.clock.Now()
	managerID, manager := loginGrantRouteManager(t, f, "grant-revoke-agent-owner")
	cookies := map[string]string{"fleetops_session": manager.sessionCookie}
	const path = "/api/v1/agents/" + grantRouteAgentID + "/grants"
	const unit = "grant-route-local.service"
	const dependent = "grant-route-dependent.service"
	// SQLite resource timestamps have fixed nanosecond precision even at
	// whole seconds. Read through the same repository used by scope checks.
	observed := now.UTC().Format("2006-01-02T15:04:05.000000000Z")
	for resource, node := range map[string]string{unit: grantRouteNodeID, dependent: grantRevokeNodeID} {
		if _, err := f.store.Database().Writer().ExecContext(ctx, `INSERT INTO resources
			(id, kind, node_id, display_name, visibility, provenance_source, provenance_observed_at, updated_at)
			VALUES (?, 'systemd_unit', ?, ?, 'active', 'agent_discovery', ?, ?)`,
			resource, node, resource, observed, observed); err != nil {
			t.Fatal(err)
		}
		stored, err := f.store.Telemetry().GetResource(ctx, resource)
		if err != nil || stored.NodeID == nil || *stored.NodeID != node {
			t.Fatalf("read fixture resource %s on node %s: %v", resource, node, err)
		}
	}
	if err := f.store.Agents().SetAgentCapabilities(ctx, grantRouteAgentID, []domain.AgentCapability{
		{Kind: contract.AgentCapabilityKindSystemdLifecycle},
	}, grantRevokeOtherUserID, now); err != nil {
		t.Fatal(err)
	}
	initial := decodeGrantAgentGrants(t, doRequest(t, f.server, http.MethodGet, path, nil, cookies, "", ""))
	local := generated.ResourceScope{ScopeType: generated.ScopeTypeNode, ScopeID: stringPointer(grantRouteNodeID)}
	patch := generated.AgentGrantsPatch{
		ExpectedVersion: initial.Version,
		Permissions:     []string{"graph.read", "resources.read", string(domain.PermissionSystemdUnitWrite)},
		Scopes: []generated.ResourceScope{
			local, {ScopeType: generated.ScopeTypeNode, ScopeID: stringPointer(grantRevokeNodeID)},
		},
	}
	replace := func(key string) httpResult {
		return doRequestWithKey(t, f.server, http.MethodPatch, path, patch, cookies, testOrigin, manager.csrf, key)
	}
	full := decodeGrantAgentGrants(t, replace("grant-both-nodes"))
	err := f.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		for i := range persistence.MaxPageLimit + 1 {
			taskID := fmt.Sprintf("e2900000-0000-4000-8000-%012d", i)
			planID := fmt.Sprintf("f2900000-0000-4000-8000-%012d", i)
			task, err := domain.HydrateTask(taskID, contract.TaskStatusApproved, domain.OperationSystemdRestart,
				contract.RiskLevelHigh, domain.Principal{Kind: contract.PrincipalKindUser, ID: grantRevokeOtherUserID})
			if err != nil {
				return err
			}
			plan, err := domain.HydratePlan(planID, contract.PlanStatusApproved, task.Type, task.Risk, "pending")
			if err != nil {
				return err
			}
			step, err := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial, task.Type)
			if err != nil {
				return err
			}
			step.FailurePolicy = contract.TaskStepFailurePolicyStopDependents
			step.Parameters = []string{domain.OperationParameterResourceID}
			step.ParametersHash, err = domain.HashParameters(map[string]any{domain.OperationParameterResourceID: unit})
			if err != nil {
				return err
			}
			plan.Steps = []domain.PlanStep{{
				StepID: step.StepID, Operation: task.Type, FailurePolicy: step.FailurePolicy,
				ParametersHash: step.ParametersHash, ParameterNames: step.Parameters,
			}}
			plan.Targets = []domain.ResourceScope{
				{Type: contract.ScopeTypeNode, ID: grantRouteNodeID},
				{Type: contract.ScopeTypeResource, ID: unit},
			}
			plan.TargetKey = domain.PlanTargetsDigest(plan.Targets)
			plan.CreatedAt, plan.ExpiresAt, plan.CreatedBy = now, now.Add(time.Hour), task.CreatedBy
			plan.Impact = domain.ImpactSnapshot{CapturedAt: now, IndirectlyAffected: []domain.ImpactedResource{{
				ResourceID: dependent, Kind: contract.ResourceKindSystemdUnit, Confidence: contract.ImpactConfidenceActive,
				Path: []domain.ResourceID{unit, dependent},
			}}}
			plan.ImpactProvenance = domain.PlanImpactProvenance{
				Source: domain.PlanImpactSourceCaller, GraphVersion: domain.ImpactSnapshotDigest(plan.Impact),
			}
			plan.Fingerprint, err = domain.PlanFingerprint(plan)
			if err != nil {
				return err
			}
			if err := repos.Plans().CreatePlan(ctx, *plan, ""); err != nil {
				return err
			}
			task.PlanID, task.PlanFingerprint = &plan.ID, plan.Fingerprint
			task.CreatedAt, task.UpdatedAt, task.ExpiresAt = now, now, &plan.ExpiresAt
			task.Steps, task.Targets = []domain.TaskStep{*step}, plan.Targets
			if err := repos.Tasks().CreateTask(ctx, *task); err != nil {
				return err
			}
			want[taskID] = contract.TaskStatusCancelled
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	patch = generated.AgentGrantsPatch{ExpectedVersion: full.Version, Scopes: []generated.ResourceScope{local}}
	const key = "grant-drop-indirect-node"
	// Fail the first audit on page two. Retry the same HTTP request only
	// after checking the entire pre-change state and both notification sinks.
	baseline := grantMutationAudits(t, f)
	f.probe.failAfter = persistence.MaxPageLimit + 1
	failed := replace(key)
	if failed.status < 400 || f.probe.failAfter != 0 || grantMutationAudits(t, f) != baseline {
		t.Fatalf("second-page rollback status=%d remaining=%d", failed.status, f.probe.failAfter)
	}
	unchanged := decodeGrantAgentGrants(t, doRequest(t, f.server, http.MethodGet, path, nil, cookies, "", ""))
	if unchanged.Version != full.Version || len(unchanged.Scopes) != 2 {
		t.Fatal("scope reduction survived rollback")
	}
	before := make(map[string]domain.TaskStatus, len(want))
	for id, status := range want {
		if id[0] == 'e' {
			status = contract.TaskStatusApproved
		}
		before[id] = status
	}
	assertGrantRevocationState(t, f, before)
	narrowed := decodeGrantAgentGrants(t, replace(key))
	assertGrantScopes(t, narrowed.Scopes, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: grantRouteNodeID})
	assertGrantRevocationState(t, f, want)
	var linked int
	if err := f.store.Database().Reader().QueryRowContext(ctx, `SELECT count(DISTINCT t.task_id)
		FROM audit_events t JOIN audit_events g
		ON json_extract(t.detail,'$.grant_change_id') = json_extract(g.detail,'$.grant_change_id')
		WHERE g.action = ? AND t.action = ? AND json_extract(g.detail,'$.version_after') = ?
		AND json_extract(t.detail,'$.trigger') = 'permission_revoked'`,
		domain.AuditActionAgentGrantsChanged, domain.AuditActionTaskTransitioned, narrowed.Version).Scan(&linked); err != nil || linked != persistence.MaxPageLimit+1 {
		t.Fatalf("linked revocation audits = %d, error %v", linked, err)
	}
	count := grantMutationAudits(t, f)
	totalCount := grantTotalAudits(t, f)
	f.restart(t)
	if got := grantMutationAudits(t, f); got != count {
		t.Fatalf("restart changed grant audits: %d -> %d", count, got)
	}
	if got := grantTotalAudits(t, f); got != totalCount {
		t.Fatalf("restart changed audit events: %d -> %d", totalCount, got)
	}
	replay := replace(key)
	if decodeGrantAgentGrants(t, replay).Version != narrowed.Version || replay.headers.Get("Idempotency-Replayed") != "true" ||
		grantMutationAudits(t, f) != count || grantTotalAudits(t, f) != totalCount {
		t.Fatal("replaying Agent scope reduction changed the receipt or audit")
	}
	assertGrantRevocationState(t, f, want)

	demoteGrantRouteManager(t, f, managerID)
	f.restart(t)
	auditAfterDemote := grantMutationAudits(t, f)
	denialAfterDemote := grantDenialAudits(t, f)
	denied := replace(key)
	assertGrantProblem(t, denied, http.StatusForbidden, app.AuthCodePermissionDenied)
	if got := denied.headers.Get("Idempotency-Replayed"); got != "" {
		t.Fatalf("denied Agent replay header = %q, want empty", got)
	}
	if got := grantMutationAudits(t, f); got != auditAfterDemote {
		t.Fatalf("denied Agent replay appended audits: %d -> %d", auditAfterDemote, got)
	}
	if got := grantDenialAudits(t, f); got != denialAfterDemote+1 {
		t.Fatalf("denied Agent replay recorded %d denial audits, want %d", got, denialAfterDemote+1)
	}
	assertGrantRevocationState(t, f, want)
}

// The HTTP fixture invokes the task hooks synchronously on the request goroutine.
type grantRouteProbe struct {
	tasks.AuditTxRecorder
	failAfter int
	published int
	observed  int
}

func (p *grantRouteProbe) RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error) {
	if p.failAfter > 0 {
		p.failAfter--
		if p.failAfter == 0 {
			return domain.AuditEvent{}, errors.New("injected task audit failure")
		}
	}
	return p.AuditTxRecorder.RecordTx(ctx, repos, event)
}

func (p *grantRouteProbe) Publish(tasks.TaskEvent) {
	p.published++
}

func (p *grantRouteProbe) TaskTransitioned(context.Context, domain.TaskTransition) {
	p.observed++
}
