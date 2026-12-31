package httpapi_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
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
// and replaying the same idempotency key appends no duplicate audit.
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
	patch := generated.UserScopesPatch{ExpectedVersion: initial.Version, Scopes: []generated.ResourceScope{}}
	const key = "grant-route-clear-across-pages"
	clearedResult := doRequestWithKey(t, f.server, http.MethodPatch, path, patch,
		cookies, testOrigin, f.owner.csrf, key)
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

	replayResult := doRequestWithKey(t, f.server, http.MethodPatch, path, patch,
		cookies, testOrigin, f.owner.csrf, key)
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
	assertGrantRevocationState(t, f, want)
}

func grantMutationAudits(t *testing.T, f *grantRouteFixture) int {
	t.Helper()
	var count int
	if err := f.store.Database().Reader().QueryRowContext(context.Background(),
		`SELECT count(*) FROM audit_events WHERE action IN (?, ?)`,
		domain.AuditActionUserUpdated, domain.AuditActionTaskTransitioned).Scan(&count); err != nil {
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
	seen := 0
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
	if seen != len(want) {
		t.Fatalf("checked %d tasks, want %d", seen, len(want))
	}
}
