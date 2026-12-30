package telemetry_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
)

// taskProblemServer answers every task report with one problem body.
//
// The point of these tests is the classification, so the server returns the exact shape the
// Control Plane's `problem()` writer produces: an RFC 9457 body whose `code` is the stable machine
// value. Returning only a status would let a broken classifier pass.
func taskProblemServer(t *testing.T, status int, code, detail string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/problem+json")
		writer.WriteHeader(status)
		_, _ = writer.Write([]byte(`{"type":"about:blank","title":"refused","status":` +
			itoa(status) + `,"code":"` + code + `","detail":"` + detail + `"}`))
	}))
}

// itoa renders a small int without importing strconv into the test.
func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	digits := make([]byte, 0, 4)
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	return string(digits)
}

// newTaskReportClient builds a client pointed at one server.
func newTaskReportClient(t *testing.T, url string) *agenttelemetry.HTTPClient {
	t.Helper()
	client, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
		BaseURL:           url,
		Signer:            &testSigner{},
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}
	return client
}

// TestTaskReportClassifiesTheStableProblemCode proves the Agent reacts to the Control Plane's
// machine code rather than to prose or to a bare status.
//
// These sentinels used to have no producer anywhere in the repository: `classifyTaskError` returned
// its input unchanged and the response body was discarded before it could be read, so every branch
// in the task loop that waits for them was dead. This test is what keeps them alive - it drives a
// real HTTP response through the real client and asserts the sentinel it produces.
func TestTaskReportClassifiesTheStableProblemCode(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		status int
		code   string
		want   error
	}{
		{
			// The task moved on: this attempt no longer owns the lease. Retrying the report would
			// apply it to whatever attempt holds the task now.
			name:   "stale attempt is a lost lease",
			status: http.StatusConflict,
			code:   "state_transition_rejected",
			want:   agenttelemetry.ErrTaskLeaseLost,
		},
		{
			// The task is leased to a different Agent, which is the same situation as a stale
			// attempt from this Agent's point of view: stop, do not retry.
			name:   "not leased to this Agent is a lost lease",
			status: http.StatusForbidden,
			code:   "permission_denied",
			want:   agenttelemetry.ErrTaskLeaseLost,
		},
		{
			// An uncertain outcome may only be resolved by reconciliation (#43); another plain
			// report would be refused forever.
			name:   "unknown outcome needs reconciliation",
			status: http.StatusConflict,
			code:   "task_unknown_outcome",
			want:   agenttelemetry.ErrTaskUnknownOutcome,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			server := taskProblemServer(t, testCase.status, testCase.code, "refused")
			defer server.Close()
			client := newTaskReportClient(t, server.URL)

			_, err := client.ReportTaskResult(context.Background(), "task-1", generated.TaskResultReport{
				TaskID:  "task-1",
				AgentID: "agent-1",
				Attempt: 1,
				Result:  generated.TaskResult{Outcome: "succeeded"},
			})
			if !errors.Is(err, testCase.want) {
				t.Fatalf("err = %v, want %v", err, testCase.want)
			}
			// The underlying delivery failure is preserved, so a caller can still tell a
			// permanent refusal from a retryable outage.
			if !errors.Is(err, agenttelemetry.ErrPermanent) {
				t.Fatalf("classification must still wrap ErrPermanent, got %v", err)
			}
		})
	}
}

// TestTaskReportUnknownCodeDegradesToTheDeliveryTaxonomy proves an unrecognized code is not
// misread as one of the task decisions.
//
// A future Control Plane code must not make an Agent stop work it should have retried; it degrades
// to the ordinary permanent/retryable classification.
func TestTaskReportUnknownCodeDegradesToTheDeliveryTaxonomy(t *testing.T) {
	t.Parallel()
	server := taskProblemServer(t, http.StatusConflict, "some_future_code", "refused")
	defer server.Close()
	client := newTaskReportClient(t, server.URL)

	_, err := client.ReportTaskResult(context.Background(), "task-1", generated.TaskResultReport{
		TaskID:  "task-1",
		AgentID: "agent-1",
		Attempt: 1,
		Result:  generated.TaskResult{Outcome: "succeeded"},
	})
	if err == nil {
		t.Fatalf("a refused report must return an error")
	}
	for _, notWanted := range []error{
		agenttelemetry.ErrTaskLeaseLost,
		agenttelemetry.ErrTaskUnknownOutcome,
	} {
		if errors.Is(err, notWanted) {
			t.Fatalf("an unknown code must not be classified as %v", notWanted)
		}
	}
	if !errors.Is(err, agenttelemetry.ErrPermanent) {
		t.Fatalf("an unknown 409 is still a permanent refusal, got %v", err)
	}
}

// TestClaimTreatsAConflictAsAlreadyHoldingWork proves a 409 on a claim is not an error.
func TestClaimTreatsAConflictAsAlreadyHoldingWork(t *testing.T) {
	t.Parallel()
	server := taskProblemServer(t, http.StatusConflict, "conflict", "already leased")
	defer server.Close()
	client := newTaskReportClient(t, server.URL)

	response, err := client.ClaimTask(context.Background(), agenttelemetry.TaskClaimRequest{
		AgentID:     "agent-1",
		WaitSeconds: 0,
	})
	if err != nil {
		t.Fatalf("a claim conflict must be a no-op, got %v", err)
	}
	if len(response.Tasks) != 0 {
		t.Fatalf("a conflicted claim returned %d tasks", len(response.Tasks))
	}
}

func TestProgressStopsOnAccessRefusal(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status int
		body   string
		stop   bool
		want   error
	}{
		{"revoked", 401, `{"code":"unauthenticated"}`, true, agenttelemetry.ErrPermanent},
		{"empty", 401, "", true, agenttelemetry.ErrPermanent},
		{"malformed", 403, "<html>", true, agenttelemetry.ErrPermanent},
		{"forbidden", 403, `{"code":"permission_denied"}`, true, agenttelemetry.ErrPermanent},
		{"validation", 400, `{"code":"validation_failed"}`, false, agenttelemetry.ErrPermanent},
		{"unavailable", 503, "", false, agenttelemetry.ErrRetryable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			client := newTaskReportClient(t, server.URL)
			ctx := context.Background()
			_, err := client.ReportTaskProgress(ctx, "task-1", generated.TaskProgressReport{TaskID: "task-1"})
			if !errors.Is(err, tc.want) || errors.Is(err, agenttelemetry.ErrTaskLeaseLost) != tc.stop {
				t.Fatalf("progress classification: %v", err)
			}
			_, err = client.ReportTaskResult(ctx, "task-1", generated.TaskResultReport{TaskID: "task-1"})
			if !errors.Is(err, tc.want) || errors.Is(err, agenttelemetry.ErrTaskLeaseLost) != (tc.status == http.StatusForbidden && tc.body == `{"code":"permission_denied"}`) {
				t.Fatalf("result classification changed: %v", err)
			}
		})
	}
}
