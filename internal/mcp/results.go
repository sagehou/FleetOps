package mcp

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Tool results and the mapping from an application-service failure to a stable result.
//
// Two rules shape this file:
//
//  1. A failure inside an authorized call is a *tool result* with `isError` set, not a
//     protocol error. The MCP contract requires it, and the product reason is that a model
//     can read the stable code and adjust instead of the whole turn failing.
//  2. The result always carries the same `Problem` document REST returns, so one client
//     error table covers both interfaces and no adapter parses English prose.

// Field-level failure codes from the `InvalidParam` schema in
// api/openapi/components/common.yaml.
//
// Only the codes this surface actually emits are declared: a constant nothing produces is a
// claim about behaviour that does not exist. Each is a wire value, so it is named once here
// rather than spelled inline at every rejection.
const (
	invalidParamMissing          = "missing"
	invalidParamFormat           = "invalid_format"
	invalidParamUnsupportedValue = "unsupported_value"
)

// toolResult is a `tools/call` result that reports a failure.
type toolResult struct {
	ResultType string             `json:"resultType"`
	Content    []textContent      `json:"content"`
	IsError    bool               `json:"isError,omitempty"`
	Problem    *generated.Problem `json:"fleetops_problem,omitempty"`
	// Reason is the stable machine reason for a domain refusal, when the Problem's code is too
	// coarse to distinguish variants (for example preauthorization_required versus
	// scope_not_covered). It is a fixed vocabulary, never formatted prose.
	Reason string `json:"fleetops_reason,omitempty"`
}

// textContent is one MCP text content block.
//
// Text is the model-readable summary. Machine consumers read `fleetops_problem` instead,
// because text is a rendering and must never be the source of a decision.
type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// structuredResult is the success envelope for a read tool.
//
// The payload travels in `structuredContent`, as the MCP contract intends, with a short
// objective text block beside it so a client that only renders text still reports the facts.
type structuredResult struct {
	ResultType        string        `json:"resultType"`
	Content           []textContent `json:"content"`
	StructuredContent any           `json:"structuredContent"`
}

// successResult wraps a payload plus its objective one-line summary.
func successResult(payload any, summary string) structuredResult {
	return structuredResult{
		ResultType:        resultTypeComplete,
		Content:           []textContent{{Type: "text", Text: summary}},
		StructuredContent: payload,
	}
}

// boundedResult wraps a payload and refuses to emit an oversized document.
//
// The check measures the exact bytes that will be sent, so a limit that depended on field
// counts could not be defeated by long display names. An oversized page becomes a stable
// `payload_too_large` result that says how to narrow the request; a truncated document is
// never returned, because a short list is indistinguishable from a complete one.
func boundedResult(payload any) any {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return failureResult(contract.ErrorCodeInternalError, "the result could not be encoded", "contact_owner")
	}
	if len(encoded) > maxResultBytes {
		return failureResult(
			contract.ErrorCodePayloadTooLarge,
			fmt.Sprintf("the result would be %d bytes and the limit is %d; narrow the filter or the time range", len(encoded), maxResultBytes),
			"fix_request",
		)
	}
	return successResult(payload, summarize(payload))
}

// summarize renders an objective one-line description of a payload.
//
// It counts what was returned and never judges it: no "healthy", no "concerning". A read
// tool reports observations, and an opinionated summary would be a second, unversioned
// interpretation of the data.
func summarize(payload any) string {
	switch value := payload.(type) {
	case NodeListView:
		return fmt.Sprintf("%d node(s) returned; has_more=%t", len(value.Items), value.Page.HasMore)
	case NodeStatusView:
		return fmt.Sprintf("node %s is %s", value.ID, value.Status)
	case NodeMetrics:
		completeness := "complete"
		if value.Truncated {
			completeness = "truncated"
		}
		window := value.From.UTC().Format("2006-01-02T15:04:05Z") + "/" + value.To.UTC().Format("2006-01-02T15:04:05Z")
		return fmt.Sprintf("%d metric point(s) for node %s; window %s; %s", len(value.Points), value.NodeID, window, completeness)
	case taskView:
		return fmt.Sprintf("task %s is %s (%s)", value.TaskID, value.Status, value.FleetOpsStatus)
	case taskListView:
		return fmt.Sprintf("%d task(s) returned; has_more=%t", len(value.Items), value.Page.HasMore)
	case resourceListView:
		return fmt.Sprintf("%d collected resource(s) returned; has_more=%t", len(value.Items), value.Page.HasMore)
	case relationshipListView:
		return fmt.Sprintf("%d relationship(s) returned; has_more=%t", len(value.Items), value.Page.HasMore)
	case driftListView:
		return fmt.Sprintf("%d drift record(s) returned; has_more=%t", len(value.Items), value.Page.HasMore)
	case policyListView:
		return fmt.Sprintf("%d policy revision(s) returned; has_more=%t", len(value.Items), value.Page.HasMore)
	case policyView:
		return fmt.Sprintf("collection policy %s revision %d (%s)", value.ID, value.Revision, value.Scope)
	case planView:
		return fmt.Sprintf("plan %s is %s at risk %s", value.ID, value.Status, value.Risk)
	case logQueryView:
		return fmt.Sprintf("%d log line(s) for node %s; truncated=%t", len(value.Lines), value.NodeID, value.Truncated)
	case operationPlanView:
		return fmt.Sprintf("plan %s is %s (%s); approval required=%t", value.PlanID, value.Status, value.Risk, value.RequiresApproval)
	case operationTaskView:
		return fmt.Sprintf("task %s is %s for plan %s", value.TaskID, value.Status, optionalPlanID(value.PlanID))
	case skillListView:
		return fmt.Sprintf("%d Skill(s) returned; has_more=%t", len(value.Items), value.Page.HasMore)
	case skillInvocationView:
		return fmt.Sprintf("Skill %s version %s rendered; untrusted_context=%t", value.Name, value.Version, value.Untrusted)
	case exportPreauthorizationView:
		return fmt.Sprintf("export preauthorization %s for agent %s is %s", value.ID, value.AgentID, value.Status)
	case exportPreauthorizationListView:
		return fmt.Sprintf("%d export preauthorization(s) returned; has_more=%t", len(value.Items), value.Page.HasMore)
	case exportJobView:
		return fmt.Sprintf("export %s is %s at %.0f%%", value.ExportID, value.Status, value.ProgressPercent)
	case exportDownloadView:
		return fmt.Sprintf("export %s is delivered by %s with sha256 %s", value.ExportID, value.Delivery, value.SHA256)
	default:
		return "ok"
	}
}

// withRequestID attaches the request correlation identifier to a problem carried by a tool
// result, so a client can quote one value when reporting a failure and an operator can find
// the matching server record.
//
// The problem document is the only carrier: a tool result with a successful payload is
// returned unchanged, because a successful read needs no correlation field to be actionable.
func withRequestID(result any, id generated.RequestID) any {
	payload, ok := result.(toolResult)
	if !ok || payload.Problem == nil {
		return result
	}
	if payload.Problem.RequestID == "" {
		payload.Problem.RequestID = id
	}
	return payload
}

// failureResult builds a stable error result for a contract error code.
func failureResult(code contract.ErrorCode, detail string, recovery string) toolResult {
	problem := newProblem(code, statusForCode(code), detail)
	problem.Recovery = ptr(recovery)
	return toolResult{
		ResultType: resultTypeComplete,
		Content:    []textContent{{Type: "text", Text: detail}},
		IsError:    true,
		Problem:    problem,
	}
}

// deniedResult builds the result for a call this surface refuses.
//
// The text and detail are identical for every refusal, because distinguishing "does not
// exist" from "not permitted" would let a caller enumerate identifiers it may not see. The
// authorization layer's own reason code is not echoed for the same reason: it is recorded
// for audit, not published to the caller.
func deniedResult() toolResult {
	problem := newProblem(contract.ErrorCodePermissionDenied, 403, "")
	problem.Detail = ptr("this caller is not permitted to perform the requested action")
	problem.Recovery = ptr("request_permission")
	return toolResult{
		ResultType: resultTypeComplete,
		Content: []textContent{{
			Type: "text",
			Text: "permission denied: the requested object is not visible to this caller",
		}},
		IsError: true,
		Problem: problem,
	}
}

// codedError is an error that names the contract error code it maps to.
//
// This interface is the integration point, not a new vocabulary: it accepts any error whose
// code is the contract's own `ErrorCode`, so internal/app can adopt it without #14
// declaring a competing error shape. An error that does not implement it is treated as an
// internal failure, which is the fail-closed direction.
type codedError interface {
	Error() string
	Code() contract.ErrorCode
}

// serviceFailure maps an application-service error to a stable tool result.
//
// Mapping is by contract code or by a domain sentinel, never by matching message text: an
// adapter that pattern-matched English would break the moment a message improved, and it
// would leak internal wording to a client.
func serviceFailure(err error) any {
	var coded codedError
	var authErr *app.AuthError
	switch {
	case errors.As(err, &authErr):
		// The application service already decided with a stable contract code. Mapping it
		// here is what keeps an authorization denial from being reported as a server
		// failure: REST and MCP must tell one client error table the same thing.
		code := contract.ErrorCode(authErr.Code)
		if code == contract.ErrorCodeValidationFailed && authErr.Field == "cursor" {
			result := failureResult(code, safeDetail(code), "refresh_cursor")
			result.Problem.InvalidParams = []generated.InvalidParam{{Name: "cursor", Code: invalidParamFormat}}
			return result
		}
		return failureResult(code, safeDetail(code), recoveryForCode(code))
	case errors.As(err, &coded):
		code := coded.Code()
		return failureResult(code, safeDetail(code), recoveryForCode(code))
	case errors.Is(err, domain.ErrStateTransition):
		return failureResult(contract.ErrorCodeStateTransitionRejected,
			"the requested transition is not declared for the current state", "fix_request")
	default:
		// An unrecognized failure is reported as internal and carries no detail: the
		// underlying text could describe storage layout or a query, which is operator
		// information, not client information. The transport's request correlation is what
		// ties the client report to the server log.
		return failureResult(contract.ErrorCodeInternalError,
			"the read failed, and the failure was recorded against this request", "contact_owner")
	}
}

// safeDetail returns the fixed English detail for a contract error code.
//
// Details are a fixed vocabulary rather than formatted sentences: two surfaces describing
// the same failure cannot drift into two different wordings, and no internal error text
// reaches a client.
func safeDetail(code contract.ErrorCode) string {
	switch code {
	case contract.ErrorCodePermissionDenied:
		return "this caller is not permitted to perform the requested action"
	case contract.ErrorCodeNotFound:
		return "the requested object does not exist or is not visible to this caller"
	case contract.ErrorCodeValidationFailed:
		return "the request was rejected by contract validation"
	case contract.ErrorCodeRateLimited:
		return "the caller is over its request quota"
	case contract.ErrorCodeDependencyUnavailable:
		return "a required dependency is unavailable"
	case contract.ErrorCodePayloadTooLarge:
		return "the requested response exceeds the documented size limit"
	case contract.ErrorCodeUnauthenticated:
		return "the credential is missing, expired or revoked"
	default:
		return problemTitle(code)
	}
}

// statusForCode maps a problem code to the HTTP status the same failure uses on REST.
func statusForCode(code contract.ErrorCode) int {
	switch code {
	case contract.ErrorCodeValidationFailed:
		return 422
	case contract.ErrorCodeUnauthenticated:
		return 401
	case contract.ErrorCodePermissionDenied:
		return 403
	case contract.ErrorCodeNotFound:
		return 404
	case contract.ErrorCodePayloadTooLarge:
		return 413
	case contract.ErrorCodeRateLimited:
		return 429
	case contract.ErrorCodeDependencyUnavailable:
		return 503
	case contract.ErrorCodeConflict, contract.ErrorCodeTaskNotCancellable:
		return 409
	default:
		return 500
	}
}

// recoveryForCode maps a problem code to the documented stable recovery hint.
func recoveryForCode(code contract.ErrorCode) string {
	switch code {
	case contract.ErrorCodePermissionDenied:
		return "request_permission"
	case contract.ErrorCodeUnauthenticated:
		return "reauthenticate"
	case contract.ErrorCodeRateLimited:
		return "retry_later"
	case contract.ErrorCodeDependencyUnavailable:
		return "contact_owner"
	case contract.ErrorCodeInternalError:
		return "contact_owner"
	default:
		return "fix_request"
	}
}

// optionalPlanID renders a plan identifier for a summary line.
func optionalPlanID(planID *string) string {
	if planID == nil {
		return "(unknown)"
	}
	return *planID
}
