package output_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/cli/apiclient"
	"github.com/sagehou/FleetOps/internal/cli/output"
	"github.com/sagehou/FleetOps/internal/i18n"
)

func TestParseFormatAcceptsOnlyDeclaredValues(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"json", "human", ""} {
		if _, err := output.ParseFormat(value); err != nil {
			t.Errorf("ParseFormat(%q): %v", value, err)
		}
	}
	for _, value := range []string{"yaml", "JSON", "table"} {
		if _, err := output.ParseFormat(value); err == nil {
			t.Errorf("ParseFormat(%q) accepted an undeclared format", value)
		}
	}
}

// JSON output must be byte-stable for the same input, and must not HTML-escape.
//
// The writer lives in `internal/i18n` (Issue #57) rather than here, which is the point: machine
// output has one implementation and it takes no locale.
func TestWriteJSONIsByteStable(t *testing.T) {
	t.Parallel()

	node := generated.Node{
		ID:          "11111111-1111-1111-1111-111111111111",
		DisplayName: "web-1 <prod> & staging",
		Status:      generated.NodeStatusActive,
		Tags:        []string{"a", "b"},
	}

	first := encode(t, node)
	second := encode(t, node)

	if !bytes.Equal(first, second) {
		t.Fatalf("output is not byte-stable:\n%s\n%s", first, second)
	}
	if bytes.Contains(first, []byte(`\u003c`)) {
		t.Errorf("output HTML-escapes: %s", first)
	}
	if !bytes.Contains(first, []byte("<prod>")) {
		t.Errorf("output lost the literal characters: %s", first)
	}
	if !bytes.HasSuffix(first, []byte("\n")) {
		t.Error("output must end with exactly one newline")
	}
}

// The JSON document for a node must use the contract's field names, not a local convention.
func TestJSONUsesContractFieldNames(t *testing.T) {
	t.Parallel()

	node := generated.Node{
		ID:              "11111111-1111-1111-1111-111111111111",
		DisplayName:     "web-1",
		Status:          generated.NodeStatusActive,
		AgentRegistered: true,
		Tags:            []string{},
	}
	payload := encode(t, node)

	for _, field := range []string{`"id"`, `"display_name"`, `"status"`, `"agent_registered"`, `"tags"`} {
		if !bytes.Contains(payload, []byte(field)) {
			t.Errorf("payload is missing %s: %s", field, payload)
		}
	}
	// A snake_case contract field must never appear as camelCase.
	if bytes.Contains(payload, []byte(`"displayName"`)) {
		t.Errorf("payload used a non-contract field name: %s", payload)
	}
}

func encode(t *testing.T, value any) []byte {
	t.Helper()

	var buffer bytes.Buffer
	if err := i18n.WriteJSON(&buffer, value); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	return buffer.Bytes()
}

// A local failure must still explain itself in the JSON document: `internal_error` alone gives a
// script nothing to act on.
func TestProblemForCarriesTheLocalFailureMessage(t *testing.T) {
	t.Parallel()

	usage := output.ProblemFor(&output.UsageError{Message: `unknown command "teleport"`})
	if usage.Code != generated.ErrorCodeInternalError {
		t.Errorf("code = %q, want the documented fallback", usage.Code)
	}
	if !strings.Contains(usage.Detail, "teleport") {
		t.Errorf("detail = %q, want the rejected command", usage.Detail)
	}

	configuration := output.ProblemFor(&output.ConfigError{Message: "no server configured"})
	if !strings.Contains(configuration.Detail, "no server configured") {
		t.Errorf("detail = %q, want the configuration failure", configuration.Detail)
	}
}

func TestProblemForPreservesContractFields(t *testing.T) {
	t.Parallel()

	// Errors are built through the exported type so the test does not depend on internals.
	apiErr := apiError(generated.ErrorCodeValidationFailed, 422)
	problem := output.ProblemFor(apiErr)

	if problem.Code != generated.ErrorCodeValidationFailed {
		t.Errorf("code = %q", problem.Code)
	}
	if problem.Status != 422 {
		t.Errorf("status = %d", problem.Status)
	}
	if problem.Type != "/problems/validation_failed" {
		t.Errorf("type = %q", problem.Type)
	}
	if problem.Transport {
		t.Error("an API rejection must not be marked as transport")
	}
}

// A local error still reports a contract code so a script never sees a CLI-only code.
func TestProblemForLocalErrorUsesContractVocabulary(t *testing.T) {
	t.Parallel()

	problem := output.ProblemFor(errors.New("local failure"))
	if problem.Code != generated.ErrorCodeInternalError {
		t.Errorf("code = %q, want internal_error", problem.Code)
	}
	if problem.Transport {
		t.Error("a local failure is not a transport failure")
	}
}

func TestJSONErrorDocumentHasStableShape(t *testing.T) {
	t.Parallel()

	document := output.JSONError{
		Error:    output.ProblemFor(apiError(generated.ErrorCodePermissionDenied, 403)),
		ExitCode: output.ExitPermissionDenied,
	}
	payload := encode(t, document)

	for _, field := range []string{`"error"`, `"exit_code"`, `"code"`, `"request_id"`, `"retryable"`, `"transport"`} {
		if !bytes.Contains(payload, []byte(field)) {
			t.Errorf("document is missing %s: %s", field, payload)
		}
	}

	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if decoded["exit_code"] != float64(output.ExitPermissionDenied) {
		t.Errorf("exit_code = %v", decoded["exit_code"])
	}
}

// Every contract error code must map to a documented, non-zero exit code.
func TestExitCodeMappingIsTotalOverContractCodes(t *testing.T) {
	t.Parallel()

	codes := []generated.ErrorCode{
		generated.ErrorCodeValidationFailed,
		generated.ErrorCodeUnauthenticated,
		generated.ErrorCodePermissionDenied,
		generated.ErrorCodeNotFound,
		generated.ErrorCodeConflict,
		generated.ErrorCodeIdempotencyConflict,
		generated.ErrorCodeIdempotencyKeyRequired,
		generated.ErrorCodeRateLimited,
		generated.ErrorCodePayloadTooLarge,
		generated.ErrorCodeUnsupportedMediaType,
		generated.ErrorCodeVersionUnsupported,
		generated.ErrorCodeStateTransitionRejected,
		generated.ErrorCodeApprovalRequired,
		generated.ErrorCodeApprovalExpired,
		generated.ErrorCodePlanFingerprintMismatch,
		generated.ErrorCodePlanNotExecutable,
		generated.ErrorCodeTaskNotCancellable,
		generated.ErrorCodeTaskUnknownOutcome,
		generated.ErrorCodePreconditionFailed,
		generated.ErrorCodeDependencyUnavailable,
		generated.ErrorCodeInternalError,
	}

	for _, code := range codes {
		got := output.ExitCode(apiError(code, 400))
		if got == output.ExitOK {
			t.Errorf("code %q maps to success", code)
		}
	}

	// The stable ones are pinned so a refactor cannot silently change a documented contract.
	pinned := map[generated.ErrorCode]int{
		generated.ErrorCodeUnauthenticated:       output.ExitUnauthenticated,
		generated.ErrorCodePermissionDenied:      output.ExitPermissionDenied,
		generated.ErrorCodeNotFound:              output.ExitNotFound,
		generated.ErrorCodeRateLimited:           output.ExitRateLimited,
		generated.ErrorCodeVersionUnsupported:    output.ExitVersionUnsupported,
		generated.ErrorCodeValidationFailed:      output.ExitRequestRejected,
		generated.ErrorCodeInternalError:         output.ExitFailure,
		generated.ErrorCodeDependencyUnavailable: output.ExitUnavailable,
	}
	for code, want := range pinned {
		if got := output.ExitCode(apiError(code, 400)); got != want {
			t.Errorf("%q exit code = %d, want %d", code, got, want)
		}
	}
}

func TestExitCodeForNilIsSuccess(t *testing.T) {
	t.Parallel()

	if got := output.ExitCode(nil); got != output.ExitOK {
		t.Errorf("exit code = %d, want 0", got)
	}
}

// An unknown code from a newer server must not be read as success.
func TestUnknownCodeFailsRatherThanSucceeding(t *testing.T) {
	t.Parallel()

	if got := output.ExitCode(apiError(generated.ErrorCode("some_future_code"), 400)); got == output.ExitOK {
		t.Error("an unknown code must not map to success")
	}
}

func TestUsageAndConfigErrorsHaveDistinctExitCodes(t *testing.T) {
	t.Parallel()

	if got := output.ExitCode(&output.UsageError{Message: "bad flag"}); got != output.ExitUsage {
		t.Errorf("usage exit code = %d", got)
	}
	if got := output.ExitCode(&output.ConfigError{Message: "no server"}); got != output.ExitConfig {
		t.Errorf("config exit code = %d", got)
	}
}

func TestExitCodesAreDistinct(t *testing.T) {
	t.Parallel()

	codes := map[string]int{
		"ok":                output.ExitOK,
		"failure":           output.ExitFailure,
		"usage":             output.ExitUsage,
		"config":            output.ExitConfig,
		"unauthenticated":   output.ExitUnauthenticated,
		"permission_denied": output.ExitPermissionDenied,
		"not_found":         output.ExitNotFound,
		"rate_limited":      output.ExitRateLimited,
		"version":           output.ExitVersionUnsupported,
		"request_rejected":  output.ExitRequestRejected,
		"unavailable":       output.ExitUnavailable,
	}
	seen := map[int]string{}
	for name, code := range codes {
		if other, exists := seen[code]; exists {
			t.Errorf("%s and %s share exit code %d", name, other, code)
		}
		seen[code] = name
	}
}

func TestProblemDetailNeverContainsTheCredential(t *testing.T) {
	t.Parallel()

	// A detail supplied by the server is echoed, so the test asserts the client does not add
	// anything of its own that could carry a credential.
	problem := output.ProblemFor(apiError(generated.ErrorCodeUnauthenticated, 401))
	if strings.Contains(strings.ToLower(problem.Detail), "bearer") {
		t.Errorf("detail %q mentions the credential scheme", problem.Detail)
	}
}

// apiError builds the exported error type the CLI uses, without depending on client internals.
func apiError(code generated.ErrorCode, status int) *apiclient.Error {
	return &apiclient.Error{
		Kind:      apiclient.KindAPI,
		Code:      code,
		Status:    status,
		RequestID: "req-test",
		Recovery:  "none",
	}
}
