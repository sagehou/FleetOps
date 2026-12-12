// Package output renders fleetopsctl results and maps failures to stable exit codes.
//
// Two renderers exist and they never share text:
//
//   - JSON is byte-stable and language-neutral. It emits the contract DTO from
//     internal/api/generated unchanged, so the machine shape is the published schema rather
//     than a second, drifting copy of it. No locale, environment or terminal setting can
//     change a byte of it.
//   - Human output is localized through the i18n catalog. It is for eyes only; scripts must
//     use `--output json`.
//
// Exit codes are part of the CLI's public contract: they are documented in docs/CLI.md, and
// a test asserts the mapping is total over the contract's error codes.
package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/cli/apiclient"
)

// Format is the output mode.
type Format string

const (
	// FormatJSON emits the contract DTO and nothing else.
	FormatJSON Format = "json"
	// FormatHuman emits localized, human-readable text.
	FormatHuman Format = "human"
)

// ParseFormat validates a `--output` value.
func ParseFormat(value string) (Format, error) {
	switch Format(value) {
	case FormatJSON:
		return FormatJSON, nil
	case FormatHuman, "":
		return FormatHuman, nil
	default:
		return "", fmt.Errorf("unsupported output format %q: use %q or %q", value, FormatHuman, FormatJSON)
	}
}

// Exit codes. They are stable across releases; a new condition gets a new number rather than
// reusing an existing one.
const (
	// ExitOK reports success.
	ExitOK = 0
	// ExitFailure is an unexpected local failure the CLI could not classify.
	ExitFailure = 1
	// ExitUsage is a rejected command line: unknown command, bad flag, bad value.
	ExitUsage = 2
	// ExitConfig is a rejected local configuration: no server, unreadable file, unsafe
	// credential permissions, unsupported language.
	ExitConfig = 3
	// ExitUnauthenticated means the request carried no usable credential, or the server
	// rejected it.
	ExitUnauthenticated = 4
	// ExitPermissionDenied means the caller is authenticated but not allowed.
	ExitPermissionDenied = 5
	// ExitNotFound means the object does not exist or is not visible.
	ExitNotFound = 6
	// ExitRateLimited means a quota or overload condition asked for a later retry.
	ExitRateLimited = 7
	// ExitVersionUnsupported means the server does not speak a version this client supports,
	// including an operation the current contract does not define at all.
	ExitVersionUnsupported = 8
	// ExitRequestRejected means the server refused a syntactically valid request: validation,
	// conflict, state-transition, approval or plan rules.
	ExitRequestRejected = 9
	// ExitUnavailable means no usable response was received.
	ExitUnavailable = 10
)

// WriteJSON writes one JSON document followed by a newline.
//
// The encoder is configured for byte stability: no HTML escaping (so `<`, `>`, `&` are
// literal) and no indentation. Key order comes from the struct definition, so the same input
// always produces the same bytes.
func WriteJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return fmt.Errorf("encode JSON output: %w", err)
	}

	return nil
}

// JSONError is the machine-readable failure document.
//
// `error` reuses the contract's `Problem` shape so a script parses one error model for both
// the API and the CLI. `exit_code` is the CLI's own addition, and both fields are stable.
type JSONError struct {
	Error    Problem `json:"error"`
	ExitCode int     `json:"exit_code"`
}

// Problem is the contract `Problem` shape plus the transport flag.
//
// It mirrors generated.Problem field for field and adds `transport`, which distinguishes
// "the server said no" from "the server was never reached". Nothing is localized here.
type Problem struct {
	Type              string                   `json:"type"`
	Title             string                   `json:"title"`
	Status            int                      `json:"status"`
	Detail            string                   `json:"detail,omitempty"`
	Code              generated.ErrorCode      `json:"code"`
	RequestID         string                   `json:"request_id,omitempty"`
	Retryable         bool                     `json:"retryable"`
	RetryAfterSeconds int64                    `json:"retry_after_seconds,omitempty"`
	Recovery          string                   `json:"recovery,omitempty"`
	InvalidParams     []generated.InvalidParam `json:"invalid_params,omitempty"`
	Transport         bool                     `json:"transport"`
}

// ProblemFor converts any error into the machine document.
//
// An error that is not an *apiclient.Error is still reported with the contract's
// `internal_error` code rather than an invented one, so a script never has to handle a CLI
// code the API does not define.
func ProblemFor(err error) Problem {
	var apiErr *apiclient.Error
	if errors.As(err, &apiErr) {
		problem := Problem{
			Type:              "/problems/" + string(apiErr.Code),
			Title:             apiErr.Title,
			Status:            apiErr.Status,
			Detail:            apiErr.Detail,
			Code:              apiErr.Code,
			RequestID:         apiErr.RequestID,
			Retryable:         apiErr.Retryable,
			RetryAfterSeconds: apiErr.RetryAfterSeconds,
			Recovery:          apiErr.Recovery,
			InvalidParams:     apiErr.InvalidParams,
			Transport:         apiErr.IsTransport(),
		}
		if problem.Title == "" {
			problem.Title = string(apiErr.Code)
		}

		return problem
	}

	return Problem{
		Type:   "/problems/internal_error",
		Title:  "internal_error",
		Status: 0,
		Code:   generated.ErrorCodeInternalError,
		Detail: "the client could not complete the request",
	}
}

// ExitCode maps an error to the documented exit code.
//
// The mapping is total: an unmapped contract code falls back to ExitRequestRejected only when
// it is a rejection the server produced, and to ExitFailure otherwise, so a new code can never
// silently look like success.
func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}

	var usageErr *UsageError
	if errors.As(err, &usageErr) {
		return ExitUsage
	}
	var configErr *ConfigError
	if errors.As(err, &configErr) {
		return ExitConfig
	}

	var apiErr *apiclient.Error
	if errors.As(err, &apiErr) {
		return exitCodeFor(apiErr.Code, apiErr.IsTransport())
	}

	return ExitFailure
}

// exitCodeFor maps one contract error code.
func exitCodeFor(code generated.ErrorCode, transport bool) int {
	if transport {
		return ExitUnavailable
	}

	switch code {
	case generated.ErrorCodeUnauthenticated:
		return ExitUnauthenticated
	case generated.ErrorCodePermissionDenied:
		return ExitPermissionDenied
	case generated.ErrorCodeNotFound:
		return ExitNotFound
	case generated.ErrorCodeRateLimited:
		return ExitRateLimited
	case generated.ErrorCodeVersionUnsupported:
		return ExitVersionUnsupported
	case generated.ErrorCodeDependencyUnavailable:
		return ExitUnavailable
	case generated.ErrorCodeValidationFailed,
		generated.ErrorCodeConflict,
		generated.ErrorCodeIdempotencyConflict,
		generated.ErrorCodeIdempotencyKeyRequired,
		generated.ErrorCodePayloadTooLarge,
		generated.ErrorCodeUnsupportedMediaType,
		generated.ErrorCodeStateTransitionRejected,
		generated.ErrorCodeApprovalRequired,
		generated.ErrorCodeApprovalExpired,
		generated.ErrorCodePlanFingerprintMismatch,
		generated.ErrorCodePlanNotExecutable,
		generated.ErrorCodeTaskNotCancellable,
		generated.ErrorCodeTaskUnknownOutcome,
		generated.ErrorCodePreconditionFailed:
		return ExitRequestRejected
	case generated.ErrorCodeInternalError:
		return ExitFailure
	default:
		// An unknown code is a contract addition this build does not know. Reporting it as a
		// generic failure keeps it distinguishable from success and from a known rejection.
		return ExitFailure
	}
}

// UsageError reports a rejected command line.
type UsageError struct {
	// Message is a machine-safe English explanation; human output renders it through the
	// catalog where a stable key exists.
	Message string
	// Key and Args let human output localize the reason.
	Key  string
	Args map[string]string
	// Cause is the underlying failure, when one exists. It is exported so callers in other
	// packages can build these errors; it is never printed.
	Cause error
}

// Error implements error.
func (e *UsageError) Error() string { return e.Message }

// Unwrap exposes the cause.
func (e *UsageError) Unwrap() error { return e.Cause }

// ConfigError reports a rejected local configuration.
type ConfigError struct {
	// Message is a machine-safe English explanation.
	Message string
	// Key and Args localize the reason in human output.
	Key  string
	Args map[string]string
	// Cause is the underlying failure, when one exists. It is exported so callers in other
	// packages can build these errors; it is never printed.
	Cause error
}

// Error implements error.
func (e *ConfigError) Error() string { return e.Message }

// Unwrap exposes the cause.
func (e *ConfigError) Unwrap() error { return e.Cause }

// MarshalJSON encodes one value exactly as WriteJSON would, without the trailing newline.
//
// It exists so a command that must embed a document inside another one uses the same encoder
// settings as the top-level writer and cannot accidentally enable HTML escaping.
func MarshalJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	if err := WriteJSON(&buffer, value); err != nil {
		return nil, err
	}

	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}
