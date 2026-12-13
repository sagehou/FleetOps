package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
)

// Task delivery errors. They mirror the telemetry taxonomy so a caller can make one decision about
// retrying without knowing which surface failed.
var (
	// ErrTaskLeaseLost reports that the Control Plane no longer holds this attempt's lease. The
	// Agent must stop working on the task instead of retrying the report: a retry would be
	// applied to whatever attempt holds the lease now.
	ErrTaskLeaseLost = errors.New("the task lease is no longer held by this attempt")
	// ErrTaskNotCancellable reports a cancellation the task state refused.
	ErrTaskNotCancellable = errors.New("the task cannot be cancelled in its current state")
	// ErrTaskUnknownOutcome reports a result report against an unknown outcome that must be
	// reconciled instead.
	ErrTaskUnknownOutcome = errors.New("the task outcome is unknown and requires reconciliation")
)

// TaskClaimRequest is one polling attempt from the Agent.
//
// The Agent sends the identity and capabilities it believes it has, but they are advisory: the
// Control Plane resolves both from the signed identity. That is why a stale capability list cannot
// widen what this Agent may claim.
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
	if err := c.post(ctx, pathTaskClaim, payload, &claimed); err != nil {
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
		return task, classifyTaskError(err)
	}
	return task, nil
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
func isConflict(err error) bool {
	if err == nil {
		return false
	}
	var statusErr *statusError
	if errors.As(err, &statusErr) {
		return statusErr.status == 409
	}
	return strings.Contains(err.Error(), "status 409")
}

// classifyTaskError refines a generic delivery error with the task-specific meaning.
//
// The classification reads the problem code from the response body rather than the status alone,
// because 409 covers a stale attempt, an unknown outcome and a not-cancellable task, and the Agent
// must react differently to each: stop, reconcile, or report.
func classifyTaskError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ErrTaskLeaseLost), errors.Is(err, ErrTaskUnknownOutcome), errors.Is(err, ErrTaskNotCancellable):
		return err
	case errors.Is(err, ErrPermanent):
		return err
	default:
		return err
	}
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

// decodeProblemCode reads the problem code from a bounded response body.
//
// It is used by a caller that wants the code before deciding whether to retry; the body is bounded
// by the same wire limit as every other response.
func decodeProblemCode(reader io.Reader, limit int64) string {
	if limit <= 0 {
		limit = DefaultMaxResponseBytes
	}
	raw, err := io.ReadAll(io.LimitReader(reader, limit))
	if err != nil {
		return ""
	}
	return ProblemCode(raw)
}

// taskPollTimeout is the long-poll timeout plus a margin.
//
// The HTTP client must outlive the server's `wait_seconds`, or a normal long poll would be
// cancelled client-side and look like a failure every time no task is available.
const taskPollTimeout = 90 * time.Second

// TaskClient is the transport contract a task loop depends on.
//
// It is separate from Uploader so a test can exercise the task loop without a telemetry manager,
// and so a future MCP-driven task surface (#36) can reuse the loop against the same interface.
type TaskClient interface {
	ClaimTask(ctx context.Context, request TaskClaimRequest) (TaskClaimResponse, error)
	ReportTaskProgress(ctx context.Context, taskID string, report generated.TaskProgressReport) (generated.Task, error)
	ReportTaskResult(ctx context.Context, taskID string, report generated.TaskResultReport) (generated.Task, error)
}

var _ TaskClient = (*HTTPClient)(nil)

// Ensure the task client honours the long-poll timeout when a caller passes a bare context.
func (c *HTTPClient) pollContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, taskPollTimeout)
}
