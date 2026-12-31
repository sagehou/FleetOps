package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

type claimCaptureService struct {
	app.TaskService
	mu     sync.Mutex
	inputs []app.ClaimInput
	before func(context.Context) error
}

func (c *claimCaptureService) ClaimTask(ctx context.Context, actor app.Actor, input app.ClaimInput) (app.TaskClaim, error) {
	c.mu.Lock()
	c.inputs = append(c.inputs, input)
	before := c.before
	c.before = nil
	c.mu.Unlock()
	if before != nil {
		if err := before(ctx); err != nil {
			return app.TaskClaim{}, err
		}
	}
	return c.TaskService.ClaimTask(ctx, actor, input)
}

func (c *claimCaptureService) captured() []app.ClaimInput {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]app.ClaimInput(nil), c.inputs...)
}

func newClaimMatrixServer(t *testing.T, configure ...func(*httpapi.Config)) (*taskRouteServer, *sqlitestore.Store, app.Actor, *claimCaptureService) {
	t.Helper()
	capture := &claimCaptureService{}
	configurers := append([]func(*httpapi.Config){}, configure...)
	configurers = append(configurers, func(cfg *httpapi.Config) {
		capture.TaskService = cfg.Tasks
		cfg.Tasks = capture
	})
	server, store, operator := newTaskRouteServer(t, configurers...)
	return server, store, operator, capture
}

func submitRouteTask(t *testing.T, store *sqlitestore.Store, operator app.Actor, key string) domain.Task {
	t.Helper()
	result, err := tasksEngine(t, store).SubmitTask(context.Background(), operator, routePlanID, "", key)
	if err != nil {
		t.Fatalf("submit route task: %v", err)
	}
	return result.Value
}

func seedClaimCapabilityTasks(t *testing.T, store *sqlitestore.Store, taskType string, count int) []domain.TaskID {
	t.Helper()
	ctx := context.Background()
	principal := domain.Principal{Kind: contract.PrincipalKindUser, ID: routeUserID}
	ids := make([]domain.TaskID, 0, count)
	err := store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		for index := 0; index < count; index++ {
			id := fmt.Sprintf("19700000-0000-4000-8000-%012d", index)
			created := routeNow.Add(-time.Duration(count-index) * time.Minute)
			task, buildErr := domain.NewTask(id, taskType, contract.RiskLevelHigh, principal, created)
			if buildErr != nil {
				return buildErr
			}
			task.PlanFingerprint = "sha256:claim-capabilities"
			task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: routeNodeID}}
			deadline := routeNow.Add(2 * time.Hour)
			task.ExpiresAt = &deadline
			step, stepErr := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial, taskType)
			if stepErr != nil {
				return stepErr
			}
			step.FailurePolicy = contract.TaskStepFailurePolicyStopDependents
			step.ParametersHash = "sha256:params"
			task.Steps = []domain.TaskStep{*step}
			if triggerErr := task.ApplyTrigger("approval_not_required", created); triggerErr != nil {
				return triggerErr
			}
			if createErr := repos.Tasks().CreateTask(ctx, *task); createErr != nil {
				return fmt.Errorf("seed %s task %s: %w", taskType, id, createErr)
			}
			ids = append(ids, task.ID)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed %s tasks: %v", taskType, err)
	}
	return ids
}

func claimCapsBody(t *testing.T, wait int64, capabilities any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"agent_id":               routeAgentID,
		"wait_seconds":           wait,
		"supported_capabilities": capabilities,
	})
	if err != nil {
		t.Fatalf("encode claim body: %v", err)
	}
	return string(raw)
}

func signedClaimResult(ctx context.Context, t *testing.T, server *taskRouteServer, body string) (int, []byte, error) {
	t.Helper()
	request := signedTaskRequest(ctx, t, server, "/api/v1/agent/tasks/claim", body)
	response, err := server.Client().Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		return response.StatusCode, nil, err
	}
	return response.StatusCode, raw, nil
}

func assertValidationFailed(t *testing.T, status int, body []byte) {
	t.Helper()
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422 (body %s)", status, body)
	}
	var problem struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("decode validation problem: %v (body %s)", err, body)
	}
	if problem.Code != app.AuthCodeValidationFailed {
		t.Fatalf("problem code = %q, want %q (body %s)", problem.Code, app.AuthCodeValidationFailed, body)
	}
}

func assertPermissionDenied(t *testing.T, status int, body []byte) {
	t.Helper()
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %s)", status, body)
	}
	var problem struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("decode permission problem: %v (body %s)", err, body)
	}
	if problem.Code != app.AuthCodePermissionDenied {
		t.Fatalf("problem code = %q, want %q (body %s)", problem.Code, app.AuthCodePermissionDenied, body)
	}
}

func assertNoTaskDetails(t *testing.T, body []byte, taskID domain.TaskID) {
	t.Helper()
	for _, private := range []string{taskID, routePlanID, routeNodeID, "systemd.unit.restart", "sha256:params", "lease_expires_at"} {
		if strings.Contains(string(body), private) {
			t.Fatalf("response exposed task detail %q: %s", private, body)
		}
	}
}

func assertTaskUntouched(t *testing.T, store *sqlitestore.Store, taskID domain.TaskID) {
	t.Helper()
	ctx := context.Background()
	task, err := store.Tasks().GetTask(ctx, taskID)
	if err != nil {
		t.Fatalf("read task %s: %v", taskID, err)
	}
	if task.Status() != contract.TaskStatusApproved || task.ClaimedByAgentID != nil || task.LeaseExpiresAt != nil {
		t.Fatalf("task %s changed: status=%s claimed_by=%v lease=%v",
			taskID, task.Status(), task.ClaimedByAgentID, task.LeaseExpiresAt)
	}
	attempts, err := store.Tasks().ListTaskAttempts(ctx, taskID)
	if err != nil {
		t.Fatalf("list attempts for task %s: %v", taskID, err)
	}
	if len(attempts) != 0 {
		t.Fatalf("task %s has %d attempts, want 0", taskID, len(attempts))
	}
}

func assertNoHeldLease(t *testing.T, store *sqlitestore.Store) {
	t.Helper()
	if _, err := store.Tasks().TaskForAgent(context.Background(), routeAgentID, routeNow); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("expected no held lease, got error %v", err)
	}
}

func assertEmptyClaimResponse(t *testing.T, raw []byte) {
	t.Helper()
	var response struct {
		Tasks []json.RawMessage `json:"tasks"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		t.Fatalf("decode claim response: %v (body %s)", err, raw)
	}
	if response.Tasks == nil || len(response.Tasks) != 0 {
		t.Fatalf("claim returned %d tasks, want empty (body %s)", len(response.Tasks), raw)
	}
}

func assertClaimedRouteTask(t *testing.T, store *sqlitestore.Store, raw []byte, taskID domain.TaskID) {
	t.Helper()
	var response struct {
		Tasks []struct {
			ID string `json:"id"`
		} `json:"tasks"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		t.Fatalf("decode claim response: %v (body %s)", err, raw)
	}
	if len(response.Tasks) != 1 || response.Tasks[0].ID != taskID {
		t.Fatalf("claim tasks = %+v, want %s (body %s)", response.Tasks, taskID, raw)
	}
	ctx := context.Background()
	task, err := store.Tasks().GetTask(ctx, taskID)
	if err != nil {
		t.Fatalf("read claimed task %s: %v", taskID, err)
	}
	if task.Status() != contract.TaskStatusClaimed || task.ClaimedByAgentID == nil ||
		*task.ClaimedByAgentID != routeAgentID || task.LeaseExpiresAt == nil {
		t.Fatalf("claimed task = %+v, want claimed by %s with a lease", task, routeAgentID)
	}
	attempts, err := store.Tasks().ListTaskAttempts(ctx, taskID)
	if err != nil {
		t.Fatalf("list attempts for task %s: %v", taskID, err)
	}
	if len(attempts) != 1 || attempts[0].Attempt != 1 || attempts[0].AgentID != routeAgentID {
		t.Fatalf("attempts = %+v, want one attempt held by the Agent", attempts)
	}
}

func TestSignedClaimCapabilityValidationMatrix(t *testing.T) {
	t.Parallel()
	invalidCases := []struct {
		name string
		body func(*testing.T) string
	}{
		{
			name: "missing",
			body: func(*testing.T) string {
				return `{"agent_id":"` + routeAgentID + `","wait_seconds":0}`
			},
		},
		{
			name: "null",
			body: func(t *testing.T) string {
				return claimCapsBody(t, 0, nil)
			},
		},
		{
			name: "unknown_enum",
			body: func(t *testing.T) string {
				return claimCapsBody(t, 0, []string{"invented"})
			},
		},
		{
			name: "case_alias",
			body: func(t *testing.T) string {
				return claimCapsBody(t, 0, []string{"Systemd_Lifecycle"})
			},
		},
		{
			name: "over_128_raw_before_dedup",
			body: func(t *testing.T) string {
				capabilities := make([]string, 129)
				for index := range capabilities {
					capabilities[index] = "systemd_lifecycle"
				}
				return claimCapsBody(t, 0, capabilities)
			},
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			server, store, operator, capture := newClaimMatrixServer(t)
			task := submitRouteTask(t, store, operator, "validation-"+tc.name)
			status, body, err := signedClaimResult(t.Context(), t, server, tc.body(t))
			if err != nil {
				t.Fatalf("claim request: %v", err)
			}
			assertValidationFailed(t, status, body)
			if got := capture.captured(); len(got) != 0 {
				t.Fatalf("rejected claim reached the service %d times", len(got))
			}
			assertTaskUntouched(t, store, task.ID)
			assertNoHeldLease(t, store)
			assertNoTaskDetails(t, body, task.ID)
		})
	}

	t.Run("duplicates_deduplicated", func(t *testing.T) {
		server, store, operator, capture := newClaimMatrixServer(t)
		task := submitRouteTask(t, store, operator, "validation-duplicates")
		body := claimCapsBody(t, 0, []string{"inventory", "systemd_lifecycle", "inventory", "systemd_lifecycle", "metrics"})
		status, raw, err := signedClaimResult(t.Context(), t, server, body)
		if err != nil {
			t.Fatalf("claim request: %v", err)
		}
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body %s)", status, raw)
		}
		assertClaimedRouteTask(t, store, raw, task.ID)
		inputs := capture.captured()
		if len(inputs) != 1 {
			t.Fatalf("ClaimTask calls = %d, want 1", len(inputs))
		}
		capabilities := inputs[0].SupportedCapabilities
		if capabilities == nil {
			t.Fatal("service received nil capabilities")
		}
		if len(capabilities) != 3 {
			t.Fatalf("deduplicated capabilities = %v, want 3 entries", capabilities)
		}
		seen := make(map[domain.AgentCapabilityKind]bool, len(capabilities))
		for _, capability := range capabilities {
			if seen[capability] {
				t.Fatalf("duplicate capability survived validation: %v", capabilities)
			}
			seen[capability] = true
		}
		for _, want := range []domain.AgentCapabilityKind{
			contract.AgentCapabilityKindInventory,
			contract.AgentCapabilityKindSystemdLifecycle,
			contract.AgentCapabilityKindMetrics,
		} {
			if !seen[want] {
				t.Fatalf("deduplicated capabilities = %v, missing %s", capabilities, want)
			}
		}
	})

	t.Run("empty_array_immediate_empty_without_long_poll", func(t *testing.T) {
		var refreshCalls atomic.Int32
		server, store, operator, capture := newClaimMatrixServer(t, func(cfg *httpapi.Config) {
			refresh := cfg.AgentRefresh
			cfg.AgentRefresh = func(ctx context.Context, id string) (app.Actor, error) {
				refreshCalls.Add(1)
				return refresh(ctx, id)
			}
		})
		task := submitRouteTask(t, store, operator, "validation-empty")
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		status, raw, err := signedClaimResult(ctx, t, server, claimCapsBody(t, 25, []string{}))
		if err != nil {
			t.Fatalf("claim request: %v", err)
		}
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body %s)", status, raw)
		}
		assertEmptyClaimResponse(t, raw)
		if refreshCalls.Load() != 0 {
			t.Fatalf("AgentRefresh calls = %d, want 0", refreshCalls.Load())
		}
		inputs := capture.captured()
		if len(inputs) != 1 {
			t.Fatalf("ClaimTask calls = %d, want 1", len(inputs))
		}
		if inputs[0].SupportedCapabilities == nil || len(inputs[0].SupportedCapabilities) != 0 {
			t.Fatalf("service capabilities = %#v, want non-nil empty", inputs[0].SupportedCapabilities)
		}
		if inputs[0].WaitSeconds != 0 {
			t.Fatalf("service wait_seconds = %d, want 0", inputs[0].WaitSeconds)
		}
		assertTaskUntouched(t, store, task.ID)
		assertNoHeldLease(t, store)
		assertNoTaskDetails(t, raw, task.ID)
	})
}

func TestSignedClaimCapabilityAuthorizationMatrix(t *testing.T) {
	t.Parallel()

	t.Run("grant_expansion_after_authentication_requires_new_signature", func(t *testing.T) {
		server, store, operator, capture := newClaimMatrixServer(t)
		task := submitRouteTask(t, store, operator, "expanded-after-auth")
		ctx := t.Context()
		if err := store.Agents().SetAgentCapabilities(ctx, routeAgentID, []domain.AgentCapability{
			{Kind: contract.AgentCapabilityKindPackageUpgrade},
		}, routeUserID, routeNow); err != nil {
			t.Fatal(err)
		}
		capture.mu.Lock()
		capture.before = func(ctx context.Context) error {
			return store.Agents().SetAgentCapabilities(ctx, routeAgentID, []domain.AgentCapability{
				{Kind: contract.AgentCapabilityKindPackageUpgrade},
				{Kind: contract.AgentCapabilityKindSystemdLifecycle},
			}, routeUserID, routeNow)
		}
		capture.mu.Unlock()
		body := claimCapsBody(t, 0, []string{"systemd_lifecycle"})
		status, raw, err := signedClaimResult(ctx, t, server, body)
		if err != nil {
			t.Fatal(err)
		}
		assertPermissionDenied(t, status, raw)
		assertNoTaskDetails(t, raw, task.ID)
		assertTaskUntouched(t, store, task.ID)
		assertNoHeldLease(t, store)
		status, raw, err = signedClaimResult(ctx, t, server, body)
		if err != nil || status != http.StatusOK {
			t.Fatalf("fresh claim: status=%d err=%v body=%s", status, err, raw)
		}
		assertClaimedRouteTask(t, store, raw, task.ID)
	})

	t.Run("held_unsupported_ends_long_poll", func(t *testing.T) {
		server, store, operator, capture := newClaimMatrixServer(t)
		task := submitRouteTask(t, store, operator, "held-unsupported")
		claim := func(ctx context.Context, wait int64, capability string) []byte {
			t.Helper()
			status, raw, err := signedClaimResult(ctx, t, server, claimCapsBody(t, wait, []string{capability}))
			if err != nil || status != http.StatusOK {
				t.Fatalf("claim %s: status=%d err=%v body=%s", capability, status, err, raw)
			}
			return raw
		}
		assertClaimedRouteTask(t, store, claim(t.Context(), 0, "systemd_lifecycle"), task.ID)
		before, err := store.Tasks().LatestAttempt(t.Context(), task.ID)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		raw := claim(ctx, 25, "inventory")
		assertEmptyClaimResponse(t, raw)
		assertNoTaskDetails(t, raw, task.ID)
		if calls := len(capture.captured()); calls != 2 {
			t.Fatalf("ClaimTask calls = %d, want 2", calls)
		}
		status, raw, err := signedClaimResult(t.Context(), t, server, claimCapsBody(t, 25, []string{}))
		if err != nil || status != http.StatusOK {
			t.Fatalf("empty claim: status=%d err=%v body=%s", status, err, raw)
		}
		assertEmptyClaimResponse(t, raw)
		assertNoTaskDetails(t, raw, task.ID)
		assertClaimedRouteTask(t, store, claim(t.Context(), 0, "systemd_lifecycle"), task.ID)
		after, err := store.Tasks().LatestAttempt(t.Context(), task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if after.Attempt != before.Attempt || !after.LeaseExpiresAt.Equal(before.LeaseExpiresAt) {
			t.Fatal("recovery replaced or extended the held attempt")
		}
		if err := store.Agents().SetAgentCapabilities(t.Context(), routeAgentID, nil, routeUserID, routeNow); err != nil {
			t.Fatal(err)
		}
		status, raw, err = signedClaimResult(t.Context(), t, server, claimCapsBody(t, 25, []string{}))
		if err != nil {
			t.Fatal(err)
		}
		assertPermissionDenied(t, status, raw)
		assertNoTaskDetails(t, raw, task.ID)
	})

	t.Run("capability_without_write_cannot_claim", func(t *testing.T) {
		server, store, operator, _ := newClaimMatrixServer(t)
		if err := store.RBAC().SetAgentPermissionGrants(t.Context(), routeAgentID,
			[]domain.Permission{domain.PermissionResourcesRead}, routeUserID, routeNow); err != nil {
			t.Fatal(err)
		}
		task := submitRouteTask(t, store, operator, "missing-unit-write")
		status, raw, err := signedClaimResult(t.Context(), t, server, claimCapsBody(t, 0, []string{"systemd_lifecycle"}))
		if err != nil {
			t.Fatal(err)
		}
		assertPermissionDenied(t, status, raw)
		assertTaskUntouched(t, store, task.ID)
		assertNoHeldLease(t, store)
		assertNoTaskDetails(t, raw, task.ID)
	})

	t.Run("authorized_server_but_not_declared_returns_empty", func(t *testing.T) {
		server, store, operator, capture := newClaimMatrixServer(t)
		task := submitRouteTask(t, store, operator, "auth-server-only")
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		status, raw, err := signedClaimResult(ctx, t, server, claimCapsBody(t, 25, []string{"inventory"}))
		if err != nil {
			t.Fatalf("claim request: %v", err)
		}
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body %s)", status, raw)
		}
		assertEmptyClaimResponse(t, raw)
		inputs := capture.captured()
		if len(inputs) != 1 || len(inputs[0].SupportedCapabilities) != 1 ||
			inputs[0].SupportedCapabilities[0] != contract.AgentCapabilityKindInventory {
			t.Fatalf("service inputs = %+v, want declared inventory", inputs)
		}
		assertTaskUntouched(t, store, task.ID)
		assertNoHeldLease(t, store)
		assertNoTaskDetails(t, raw, task.ID)
	})

	t.Run("declared_locally_but_not_authorized_returns_empty", func(t *testing.T) {
		server, store, _, capture := newClaimMatrixServer(t)
		taskID := seedClaimCapabilityTasks(t, store, "docker.container.restart", 1)[0]
		status, raw, err := signedClaimResult(t.Context(), t, server, claimCapsBody(t, 0, []string{"docker_lifecycle"}))
		if err != nil {
			t.Fatalf("claim request: %v", err)
		}
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body %s)", status, raw)
		}
		assertEmptyClaimResponse(t, raw)
		inputs := capture.captured()
		if len(inputs) != 1 || len(inputs[0].SupportedCapabilities) != 1 ||
			inputs[0].SupportedCapabilities[0] != contract.AgentCapabilityKindDockerLifecycle {
			t.Fatalf("service inputs = %+v, want declared docker_lifecycle", inputs)
		}
		assertTaskUntouched(t, store, taskID)
		assertNoHeldLease(t, store)
		assertNoTaskDetails(t, raw, taskID)
	})

	t.Run("authorized_and_declared_claims", func(t *testing.T) {
		server, store, operator, capture := newClaimMatrixServer(t)
		task := submitRouteTask(t, store, operator, "auth-both")
		status, raw, err := signedClaimResult(t.Context(), t, server, claimCapsBody(t, 0, []string{"systemd_lifecycle"}))
		if err != nil {
			t.Fatalf("claim request: %v", err)
		}
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body %s)", status, raw)
		}
		assertClaimedRouteTask(t, store, raw, task.ID)
		inputs := capture.captured()
		if len(inputs) != 1 || len(inputs[0].SupportedCapabilities) != 1 ||
			inputs[0].SupportedCapabilities[0] != contract.AgentCapabilityKindSystemdLifecycle {
			t.Fatalf("service inputs = %+v, want declared systemd_lifecycle", inputs)
		}
	})

	t.Run("empty_declaration_requires_authorization", func(t *testing.T) {
		const remoteNodeID = "66666666-7777-4888-8999-aaaaaaaaaaaa"
		remote := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: remoteNodeID}
		var refreshCalls atomic.Int32
		server, store, operator, capture := newClaimMatrixServer(t, func(cfg *httpapi.Config) {
			refresh := cfg.AgentRefresh
			cfg.AgentRefresh = func(ctx context.Context, id string) (app.Actor, error) {
				refreshCalls.Add(1)
				return refresh(ctx, id)
			}
		})
		ctx := context.Background()
		other, err := domain.NewNode(remoteNodeID, "remote-node", routeNow)
		if err != nil {
			t.Fatalf("build remote node: %v", err)
		}
		if err := other.ApplyTrigger("enrollment_completed", routeNow); err != nil {
			t.Fatalf("activate remote node: %v", err)
		}
		if err := store.Nodes().CreateNode(ctx, *other); err != nil {
			t.Fatalf("create remote node: %v", err)
		}
		if err := setWaitGrants(ctx, server, operator, remote); err != nil {
			t.Fatalf("narrow Agent grants: %v", err)
		}
		// Submit after narrowing. Revoking the last executor of pre-existing
		// work would itself cancel that work before this poll.
		task := submitRouteTask(t, store, operator, "auth-empty-denied")
		status, raw, err := signedClaimResult(ctx, t, server, claimCapsBody(t, 25, []string{}))
		if err != nil {
			t.Fatalf("claim request: %v", err)
		}
		assertPermissionDenied(t, status, raw)
		if refreshCalls.Load() != 0 {
			t.Fatalf("AgentRefresh calls = %d, want 0", refreshCalls.Load())
		}
		inputs := capture.captured()
		if len(inputs) != 1 || inputs[0].SupportedCapabilities == nil || len(inputs[0].SupportedCapabilities) != 0 {
			t.Fatalf("service inputs = %+v, want one non-nil empty declaration", inputs)
		}
		assertTaskUntouched(t, store, task.ID)
		assertNoHeldLease(t, store)
		assertNoTaskDetails(t, raw, task.ID)
	})

	t.Run("33_local_unsupported_backlog_does_not_block_later", func(t *testing.T) {
		server, store, operator, capture := newClaimMatrixServer(t)
		ctx := context.Background()
		owner := operator
		owner.Role = domain.RoleOwner
		if _, err := server.agents.SetCapabilities(ctx, owner, routeAgentID, []domain.AgentCapability{
			{Kind: contract.AgentCapabilityKindSystemdLifecycle},
			{Kind: contract.AgentCapabilityKindPackageUpgrade},
		}); err != nil {
			t.Fatalf("grant Agent capabilities: %v", err)
		}
		backlog := seedClaimCapabilityTasks(t, store, "package.upgrade", 33)
		task := submitRouteTask(t, store, operator, "auth-backlog-33")
		status, raw, err := signedClaimResult(ctx, t, server, claimCapsBody(t, 0, []string{"systemd_lifecycle"}))
		if err != nil {
			t.Fatalf("claim request: %v", err)
		}
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body %s)", status, raw)
		}
		assertClaimedRouteTask(t, store, raw, task.ID)
		inputs := capture.captured()
		if len(inputs) != 1 || len(inputs[0].SupportedCapabilities) != 1 ||
			inputs[0].SupportedCapabilities[0] != contract.AgentCapabilityKindSystemdLifecycle {
			t.Fatalf("service inputs = %+v, want declared systemd_lifecycle", inputs)
		}
		for _, id := range backlog {
			assertTaskUntouched(t, store, id)
		}
	})
}
