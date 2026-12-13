package mcp

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// In-package Tasks/MRTR tests.
//
// The view mapping and the signed MRTR state are internal decisions: a black-box test would
// have to duplicate the mapping to check it, which is exactly the drift these tests exist to
// prevent.

func viewTask(t *testing.T, triggers ...string) domain.Task {
	t.Helper()
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	task, err := domain.NewTask("task-1", "systemd.restart", contract.RiskLevelLow,
		domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-1"}, now)
	if err != nil {
		t.Fatalf("new task: %v", err)
	}
	for _, trigger := range triggers {
		if err := task.ApplyTrigger(trigger, now.Add(time.Minute)); err != nil {
			t.Fatalf("apply %s: %v", trigger, err)
		}
	}
	if task.IsTerminal() {
		task.Result = &domain.TaskResult{Outcome: viewOutcome(task.Status())}
	}
	return *task
}

// viewOutcome maps a terminal engine state to the result outcome the engine would store.
func viewOutcome(status contract.TaskStatus) domain.TaskOutcome {
	switch status {
	case contract.TaskStatusSucceeded:
		return domain.TaskOutcomeSucceeded
	case contract.TaskStatusPartiallySucceeded:
		return domain.TaskOutcomePartiallySucceeded
	case contract.TaskStatusFailed:
		return domain.TaskOutcomeFailed
	case contract.TaskStatusCancelled, contract.TaskStatusExpired:
		return domain.TaskOutcomeCancelled
	default:
		return domain.TaskOutcomeUnknown
	}
}

// TestTasksGetMapsEveryEngineState covers the three acceptance classes: a non-terminal state,
// every terminal state, and unknown.
func TestTasksGetMapsEveryEngineState(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		task           domain.Task
		status         string
		needsApproval  bool
		needsReconcile bool
	}{
		{name: "queued", task: viewTask(t), status: taskStatusWorking},
		{name: "awaiting approval", task: viewTask(t, "approval_required"), status: taskStatusWorking, needsApproval: true},
		{name: "approved", task: viewTask(t, "approval_not_required"), status: taskStatusWorking},
		{name: "claimed", task: viewTask(t, "approval_not_required", "agent_claimed"), status: taskStatusWorking},
		{name: "running", task: viewTask(t, "approval_not_required", "agent_claimed", "execution_started"), status: taskStatusWorking},
		{name: "cancelling", task: viewTask(t, "approval_not_required", "agent_claimed", "execution_started", "cancel_requested"), status: taskStatusWorking},
		{name: "succeeded", task: viewTask(t, "approval_not_required", "agent_claimed", "execution_started", "completed"), status: taskStatusCompleted},
		{name: "partially succeeded", task: viewTask(t, "approval_not_required", "agent_claimed", "execution_started", "completed_with_partial_application"), status: taskStatusCompleted},
		{name: "failed", task: viewTask(t, "approval_not_required", "agent_claimed", "execution_started", "failed"), status: taskStatusCompleted},
		{name: "cancelled", task: viewTask(t, "cancelled_before_start"), status: taskStatusCancelled},
		{name: "expired", task: viewTask(t, "ttl_elapsed"), status: taskStatusCancelled},
		{name: "unknown", task: viewTask(t, "approval_not_required", "agent_claimed", "execution_started", "outcome_uncertain"), status: taskStatusWorking, needsReconcile: true},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			view := taskViewFor(testCase.task)
			if view.Status != testCase.status {
				t.Errorf("status = %q, want %q (engine %q)", view.Status, testCase.status, testCase.task.Status())
			}
			if view.FleetOpsStatus != string(testCase.task.Status()) {
				t.Errorf("fleetopsStatus = %q, want %q", view.FleetOpsStatus, testCase.task.Status())
			}
			if view.NeedsApproval != testCase.needsApproval {
				t.Errorf("needsApproval = %t, want %t", view.NeedsApproval, testCase.needsApproval)
			}
			if view.NeedsReconciliation != testCase.needsReconcile {
				t.Errorf("needsReconciliation = %t, want %t", view.NeedsReconciliation, testCase.needsReconcile)
			}
			if testCase.status == taskStatusCompleted {
				// SEP-2663 reserves `failed` for JSON-RPC errors. An operation failure is a
				// completed task whose result carries isError; only succeeded is isError=false.
				wantError := testCase.task.Status() != contract.TaskStatusSucceeded
				if view.Result == nil {
					t.Errorf("completed view for %q has no result", testCase.task.Status())
				} else if view.Result.IsError != wantError {
					t.Errorf("completed view for %q has isError=%t, want %t",
						testCase.task.Status(), view.Result.IsError, wantError)
				}
			}
		})
	}
}

// TestUnknownTaskIsNotReportedAsFailed is the safety rule behind the mapping: an uncertain side
// effect must never be presented as a failure, because a client would retry it.
func TestUnknownTaskIsNotReportedAsFailed(t *testing.T) {
	t.Parallel()

	task := viewTask(t, "approval_not_required", "agent_claimed", "execution_started", "outcome_uncertain")
	view := taskViewFor(task)
	if view.Status == "failed" {
		t.Fatal("unknown outcome was reported as failed")
	}
	if !view.NeedsReconciliation {
		t.Fatal("unknown outcome did not ask for reconciliation")
	}
	if view.StatusMessage == "" {
		t.Fatal("unknown outcome carried no operator message")
	}
}

// TestAwaitingApprovalIsNotMRTR pins the MFA boundary in the status mapping.
func TestAwaitingApprovalIsNotMRTR(t *testing.T) {
	t.Parallel()

	task := viewTask(t, "approval_required")
	view := taskViewFor(task)
	if view.Status == taskStatusInputRequired {
		t.Fatal("awaiting approval was mapped to input_required, which tasks/update could satisfy")
	}
	if !view.NeedsApproval {
		t.Fatal("awaiting approval did not advertise needsApproval")
	}
}

// TestTasksExtensionNeverAdvertisesAnUnservedMethod pins the advertised extension set to the
// three methods the dispatcher implements.
func TestTasksExtensionNeverAdvertisesAnUnservedMethod(t *testing.T) {
	t.Parallel()

	capability := tasksCapability()
	if !capability.Supported {
		t.Fatal("tasks capability is not marked supported")
	}
	want := map[string]bool{
		string(MethodTasksGet):    true,
		string(MethodTasksCancel): true,
		string(MethodTasksUpdate): true,
	}
	if len(capability.Methods) != len(want) {
		t.Fatalf("methods = %v, want exactly the three extension methods", capability.Methods)
	}
	for _, method := range capability.Methods {
		if !want[method] {
			t.Errorf("advertised method %q is not served", method)
		}
	}
}

// TestMRTRApprovalBoundary proves MRTR never becomes an approval path.
func TestMRTRApprovalBoundary(t *testing.T) {
	t.Parallel()

	result := approvalRequiredResult()
	if !result.IsError || result.Problem == nil {
		t.Fatal("approval refusal is not an error result")
	}
	if result.Problem.Code != "approval_required" {
		t.Errorf("problem code = %q, want approval_required", result.Problem.Code)
	}
	if result.ResultType == taskStatusInputRequired {
		t.Fatal("approval refusal was returned as input_required")
	}
	for _, name := range []string{"mfa_code", "approval", "password", "access_token", "private_key"} {
		if elicitableArgument(name) {
			t.Errorf("%q was declared elicitable", name)
		}
	}
	if !elicitableArgument(mrtrArgumentNodeID) {
		t.Errorf("%q is not elicitable", mrtrArgumentNodeID)
	}
}

// TestMRTRInputRequestCannotNameASecret guards future elicitation additions.
func TestMRTRInputRequestCannotNameASecret(t *testing.T) {
	t.Parallel()

	good := inputRequiredResult{
		InputRequests: map[string]inputRequest{mrtrArgumentNodeID: nodeIDInputRequest()},
	}
	if !inputRequiredResultHasNoSecrets(good) {
		t.Fatal("the node_id request was rejected as sensitive")
	}
	bad := inputRequiredResult{
		InputRequests: map[string]inputRequest{
			"token": {
				Method: "elicitation/create",
				Params: inputRequestParams{
					Message:         "give me a token",
					RequestedSchema: map[string]any{"properties": map[string]any{"token": map[string]any{"type": "string"}}},
				},
			},
		},
	}
	if inputRequiredResultHasNoSecrets(bad) {
		t.Fatal("a token elicitation passed the secret guard")
	}
}

// TestMRTRStateIsSignedAndBound covers tampering, caller binding, argument binding and expiry.
func TestMRTRStateIsSignedAndBound(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	server := &Server{now: func() time.Time { return now }}
	if _, err := rand.Read(server.stateKey[:]); err != nil {
		t.Fatalf("generate state key: %v", err)
	}
	actor := testActorForState(contract.PrincipalKindUser, "user-1")
	arguments := map[string]any{}

	state, err := server.issueMRTRState(actor, ToolGetNodeStatus, arguments)
	if err != nil {
		t.Fatalf("issue state: %v", err)
	}
	if err := server.verifyMRTRState(actor, ToolGetNodeStatus, arguments, state); err != nil {
		t.Fatalf("verify state: %v", err)
	}
	if err := server.verifyMRTRState(actor, ToolGetNodeMetrics, arguments, state); err == nil {
		t.Fatal("state was accepted for another tool")
	}
	other := testActorForState(contract.PrincipalKindUser, "user-2")
	if err := server.verifyMRTRState(other, ToolGetNodeStatus, arguments, state); err == nil {
		t.Fatal("state was accepted for another caller")
	}
	if err := server.verifyMRTRState(actor, ToolGetNodeStatus, map[string]any{"node_id": "n1"}, state); err == nil {
		t.Fatal("state was accepted for different arguments")
	}
	// Appending to the signature changes the decoded MAC bytes; changing only the final
	// base64 character can leave the decoded bytes identical because of padding bits.
	tampered := state + "A"
	if err := server.verifyMRTRState(actor, ToolGetNodeStatus, arguments, tampered); err == nil {
		t.Fatal("tampered state was accepted")
	}
	expired := &Server{stateKey: server.stateKey, now: func() time.Time { return now.Add(mrtrStateTTL + time.Second) }}
	if err := expired.verifyMRTRState(actor, ToolGetNodeStatus, arguments, state); err == nil {
		t.Fatal("expired state was accepted")
	}
}

func testActorForState(kind contract.PrincipalKind, id string) (actor app.Actor) {
	actor.Principal.Kind = kind
	actor.Principal.ID = id
	return actor
}
