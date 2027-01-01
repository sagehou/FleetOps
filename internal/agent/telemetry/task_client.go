package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
)

// Agent task routes, frozen by the #3 OpenAPI contract.
//
// They share the signed-Agent authentication with the telemetry routes, so the same transport
// that reports a heartbeat claims and reports task work. That is deliberate: two transports would
// mean two signature paths, and only one of them would have the revocation checks.
const (
	pathTaskClaim    = "/api/v1/agent/tasks/claim"
	pathTaskProgress = "/api/v1/agent/tasks/%s/progress"
	pathTaskResult   = "/api/v1/agent/tasks/%s/result"
	pathTaskConfirm  = "/api/v1/agent/tasks/%s/steps/%s/confirm"
)

// Task delivery errors. They mirror the telemetry taxonomy so a caller can make one decision about
// retrying without knowing which surface failed.
var (
	// ErrTaskLeaseLost means this Agent must stop using the lease. A progress
	// refusal can also mean that the identity itself is no longer accepted.
	ErrTaskLeaseLost = errors.New("the task lease is no longer held by this attempt")
	// ErrTaskUnknownOutcome signals a progress or result report against an unknown outcome that must be
	// reconciled instead.
	ErrTaskUnknownOutcome = errors.New("the task outcome is unknown and requires reconciliation")
	// ErrTaskConfirmationRefused reports that the Control Plane refused a single-use write permit.
	ErrTaskConfirmationRefused = errors.New("the Control Plane refused the write confirmation")
)

// TaskClaimRequest is one polling attempt from the Agent.
//
// The signed declaration can only narrow the server grant. An empty array means
// the Agent cannot execute work on this poll.
type TaskClaimRequest struct {
	AgentID        string
	WaitSeconds    int64
	Capabilities   []generated.AgentCapabilityKind
	ConfigRevision *int64
}

// TaskClaimResponse is the claim outcome.
//
// An empty Tasks list means the long poll elapsed. The Agent backs off by its configured poll
// interval and asks again; it never treats an empty answer as an error.
type TaskClaimResponse struct {
	Tasks      []generated.Task
	ServerTime generated.Timestamp
}

// ClaimTask is the Agent long poll.
//
// The request is bounded and signed exactly like a heartbeat. A 409 on the claim is not an error
// the Agent should surface: it means another task the same Agent is running still holds the lease,
// and the next poll will return that task.
func (c *HTTPClient) ClaimTask(ctx context.Context, request TaskClaimRequest) (TaskClaimResponse, error) {
	var response TaskClaimResponse
	if strings.TrimSpace(request.AgentID) == "" {
		return response, fmt.Errorf("%w: agent id is required", ErrPermanent)
	}
	if request.WaitSeconds < 0 || request.WaitSeconds > 60 {
		return response, fmt.Errorf("%w: wait_seconds must be between 0 and 60", ErrPermanent)
	}
	payload := generated.AgentTaskClaimRequest{
		AgentID:               generated.AgentIdentityID(request.AgentID),
		WaitSeconds:           request.WaitSeconds,
		SupportedCapabilities: append([]generated.AgentCapabilityKind{}, request.Capabilities...),
		ConfigRevision:        request.ConfigRevision,
	}
	var claimed generated.AgentTaskClaimResponse
	// Use a request-local view so concurrent telemetry retains its original deadlines.
	sender := *c
	if request.WaitSeconds > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(request.WaitSeconds)*time.Second+DefaultRequestTimeout)
		defer cancel()
		sender.client = c.pollClient
	}
	if err := sender.post(ctx, pathTaskClaim, payload, &claimed); err != nil {
		if isConflict(err) {
			// The Agent already holds a lease. Not an error: the caller keeps its current task
			// and polls again after it.
			return TaskClaimResponse{}, nil
		}
		return response, err
	}
	if len(claimed.Tasks) > 1 {
		return response, fmt.Errorf("%w: a claim returned %d tasks, the contract allows one", ErrPermanent, len(claimed.Tasks))
	}
	return TaskClaimResponse{Tasks: claimed.Tasks, ServerTime: claimed.ServerTime}, nil
}

// ReportTaskProgress sends one progress report.
//
// A 401 or 403 at a checkpoint forbids further work under this lease even if
// the response has no usable Problem body. This does not change result delivery.
// A 409 with `state_transition_rejected` is reported as ErrTaskLeaseLost: the only way a progress
// report is refused for a state reason is that this attempt no longer owns the lease, and the
// Agent must stop rather than keep reporting against work it lost.
func (c *HTTPClient) ReportTaskProgress(ctx context.Context, taskID string, report generated.TaskProgressReport) (generated.Task, error) {
	var task generated.Task
	if strings.TrimSpace(taskID) == "" {
		return task, fmt.Errorf("%w: task id is required", ErrPermanent)
	}
	path := fmt.Sprintf(pathTaskProgress, url.PathEscape(taskID))
	if err := c.post(ctx, path, report, &task); err != nil {
		var status *statusError
		if errors.As(err, &status) && (status.status == http.StatusUnauthorized || status.status == http.StatusForbidden) {
			return task, fmt.Errorf("%w: %w", ErrTaskLeaseLost, err)
		}
		return task, classifyTaskError(err)
	}
	return task, nil
}

// ConfirmTaskStep requests the short-lived single-use permit for one fixed host write.
//
// Every refusal is fail-closed: an authorization or lease refusal also wraps ErrTaskLeaseLost,
// and any other 4xx refusal wraps ErrTaskConfirmationRefused so the caller records a refused
// local write and makes zero helper calls.
func (c *HTTPClient) ConfirmTaskStep(ctx context.Context, taskID, stepID string, request generated.TaskStepConfirmationRequest) (generated.TaskStepConfirmation, error) {
	var confirmation generated.TaskStepConfirmation
	if strings.TrimSpace(taskID) == "" || strings.TrimSpace(stepID) == "" {
		return confirmation, fmt.Errorf("%w: task id and step id are required", ErrPermanent)
	}
	path := fmt.Sprintf(pathTaskConfirm, url.PathEscape(taskID), url.PathEscape(stepID))
	if err := c.post(ctx, path, request, &confirmation); err != nil {
		var statusErr *statusError
		status := 0
		if errors.As(err, &statusErr) {
			status = statusErr.status
		}
		code := taskProblemCode(err)
		switch {
		case code == "permission_denied" || code == "state_transition_rejected" ||
			status == http.StatusUnauthorized || status == http.StatusForbidden:
			return confirmation, fmt.Errorf("%w: %w", ErrTaskLeaseLost,
				fmt.Errorf("%w: %w", ErrTaskConfirmationRefused, err))
		case status >= 400 && status < 500:
			return confirmation, fmt.Errorf("%w: %w", ErrTaskConfirmationRefused, err)
		default:
			return confirmation, err
		}
	}
	return confirmation, nil
}

// ReportTaskResult sends one result report.
//
// The attempt in the report is what makes the report idempotent: the Control Plane acknowledges a
// duplicate without rewriting the outcome, and refuses a report from a superseded attempt.
func (c *HTTPClient) ReportTaskResult(ctx context.Context, taskID string, report generated.TaskResultReport) (generated.Task, error) {
	var task generated.Task
	if strings.TrimSpace(taskID) == "" {
		return task, fmt.Errorf("%w: task id is required", ErrPermanent)
	}
	path := fmt.Sprintf(pathTaskResult, url.PathEscape(taskID))
	if err := c.post(ctx, path, report, &task); err != nil {
		return task, classifyTaskError(err)
	}
	return task, nil
}

// isConflict reports whether a delivery error is a 409.
//
// The transport's taxonomy classifies a 409 as permanent, which is right for a report but wrong for
// a claim: a claim conflict means "you already hold work", not "this request will never succeed".
//
// It reads the preserved status rather than the message text: every non-2xx response is turned into
// a statusError by classifyStatus, so matching on prose would be both fragile and unnecessary.
func isConflict(err error) bool {
	var statusErr *statusError
	if errors.As(err, &statusErr) {
		return statusErr.status == 409
	}
	return false
}

// classifyTaskError refines a generic delivery error with the task-specific meaning.
//
// The classification reads the stable problem code from the response body rather than the status
// alone, because one status covers several situations the Agent must react to differently:
//
//   - `state_transition_rejected` means this attempt no longer owns the lease, so the Agent must
//     stop instead of retrying a report against whatever attempt owns the task now;
//   - `task_unknown_outcome` means the task is already uncertain, and only reconciliation may
//     resolve it, so reporting again would be refused forever;
//   - `permission_denied` on a progress or result report means the task is not leased to this
//     Agent, which is the same situation as a stale attempt: stop, do not retry.
//
// A code this package does not recognize is passed through unchanged, so a new Control Plane code
// degrades to the underlying delivery taxonomy instead of being silently misread as one of these.
func classifyTaskError(err error) error {
	if err == nil {
		return nil
	}
	code := taskProblemCode(err)
	switch code {
	case "state_transition_rejected", "permission_denied":
		return fmt.Errorf("%w: %w", ErrTaskLeaseLost, err)
	case "task_unknown_outcome":
		return fmt.Errorf("%w: %w", ErrTaskUnknownOutcome, err)
	default:
		return err
	}
}

// taskProblemCode reads the stable problem code carried by a delivery error, or "".
func taskProblemCode(err error) string {
	var statusErr *statusError
	if errors.As(err, &statusErr) {
		return statusErr.problemCode()
	}
	return ""
}

// ProblemCode extracts the stable `code` from an RFC 9457 problem body.
//
// It exists so a caller can map a refusal onto a task decision without parsing prose, and it never
// returns untrusted detail text.
func ProblemCode(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var problem struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		return ""
	}
	return problem.Code
}

// TaskClient is the transport contract a task loop depends on.
//
// It is separate from Uploader so a test can exercise the task loop without a telemetry manager,
// and so a future MCP-driven task surface (#36) can reuse the loop against the same interface.
type TaskClient interface {
	ClaimTask(ctx context.Context, request TaskClaimRequest) (TaskClaimResponse, error)
	ReportTaskProgress(ctx context.Context, taskID string, report generated.TaskProgressReport) (generated.Task, error)
	ReportTaskResult(ctx context.Context, taskID string, report generated.TaskResultReport) (generated.Task, error)
	ConfirmTaskStep(ctx context.Context, taskID, stepID string, request generated.TaskStepConfirmationRequest) (generated.TaskStepConfirmation, error)
}

var _ TaskClient = (*HTTPClient)(nil)
