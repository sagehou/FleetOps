package mcp

import (
	"crypto/rand"
	"encoding/hex"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// newProblem builds the shared Problem document the contract defines for every non-2xx
// outcome, so an MCP client reads the same stable `code`, `recovery` and `invalid_params`
// values a REST client reads.
//
// `detail` is a safe English operator hint, never a localization source: clients localize
// from `code`. It is omitted when empty so a response never carries an empty sentence.
func newProblem(code contract.ErrorCode, status int, detail string) *generated.Problem {
	problem := &generated.Problem{
		Type:   "/problems/" + string(code),
		Title:  problemTitle(code),
		Status: int64(status),
		Code:   generated.ErrorCode(code),
	}
	if detail != "" {
		problem.Detail = ptr(detail)
	}
	return problem
}

// problemTitle returns the stable English summary of a problem class.
//
// Titles are a fixed vocabulary rather than formatted sentences: a client that falls back to
// `title` still sees a stable phrase, and two surfaces describing the same failure cannot
// drift into two different wordings.
func problemTitle(code contract.ErrorCode) string {
	switch code {
	case contract.ErrorCodeValidationFailed:
		return "Validation failed"
	case contract.ErrorCodeUnauthenticated:
		return "Unauthenticated"
	case contract.ErrorCodePermissionDenied:
		return "Permission denied"
	case contract.ErrorCodeNotFound:
		return "Not found"
	case contract.ErrorCodeRateLimited:
		return "Rate limited"
	case contract.ErrorCodeVersionUnsupported:
		return "Protocol version unsupported"
	case contract.ErrorCodeDependencyUnavailable:
		return "Dependency unavailable"
	case contract.ErrorCodeInternalError:
		return "Internal error"
	case contract.ErrorCodePayloadTooLarge:
		return "Payload too large"
	case contract.ErrorCodeConflict:
		return "Conflict"
	case contract.ErrorCodeStateTransitionRejected:
		return "State transition rejected"
	case contract.ErrorCodeApprovalRequired:
		return "Approval required"
	case contract.ErrorCodeApprovalExpired:
		return "Approval expired"
	case contract.ErrorCodePlanFingerprintMismatch:
		return "Plan fingerprint mismatch"
	case contract.ErrorCodePlanNotExecutable:
		return "Plan not executable"
	case contract.ErrorCodeTaskNotCancellable:
		return "Task not cancellable"
	case contract.ErrorCodeTaskUnknownOutcome:
		return "Task outcome unknown"
	case contract.ErrorCodePreconditionFailed:
		return "Precondition failed"
	case contract.ErrorCodeIdempotencyConflict:
		return "Idempotency conflict"
	case contract.ErrorCodeIdempotencyKeyRequired:
		return "Idempotency key required"
	case contract.ErrorCodeUnsupportedMediaType:
		return "Unsupported media type"
	default:
		// An additive `ErrorCode` value reaches this default until its title exists.
		// Returning the code keeps the summary stable instead of inventing prose.
		return string(code)
	}
}

// newID returns a random identifier.
//
// Identifiers here are transport-level correlation and lease identities, not domain
// identifiers: domain IDs arrive from the application service, which owns their format.
func newID() string {
	var buffer [16]byte
	if _, err := rand.Read(buffer[:]); err != nil {
		// crypto/rand never fails on a supported platform. A panic here is preferable to
		// returning a predictable identifier, which would let a caller collide with
		// another request's correlation ID.
		panic("mcp: crypto/rand is unavailable: " + err.Error())
	}
	return hex.EncodeToString(buffer[:])
}
