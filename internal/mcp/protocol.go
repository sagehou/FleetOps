package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// This file holds the wire layer of the read-only surface: the JSON-RPC envelope, the
// method set, the request-metadata headers and the protocol-level rejections.
//
// The 2026-07-28 profile is stateless at the protocol layer, so nothing here is remembered
// between calls. Version, method and name travel with every request and are validated
// before the body is trusted, which is what stops a proxy that routes on `Mcp-Method` and a
// server that executes on `body.method` from disagreeing.

const (
	// jsonRPCVersion is the only JSON-RPC version MCP uses.
	jsonRPCVersion = "2.0"

	// Revision20260728 is the stateless core this package serves.
	//
	// It is a single revision on purpose: the 2025-11-25 compatibility adapter is a
	// separate component owned by #34 and must stay isolated from the stateless core, so
	// this core neither negotiates down nor carries old session assumptions.
	Revision20260728 contract.MCPProtocolRevision = contract.MCPProtocolRevisionX2026X07X28

	// resultTypeComplete is the only result type this surface returns. No result needs
	// further client input, because MRTR belongs to #36.
	resultTypeComplete = "complete"

	// cacheScopePrivate marks every result as caller-scoped. Tool and resource lists are
	// permission-filtered per Agent, so a shared cache must never reuse one across
	// authorization contexts.
	cacheScopePrivate = "private"

	// listTTLMillis is 0 because a permission reduction must be visible on the next request
	// (security invariant 8): a cached filtered list would keep a revoked capability on
	// screen and in a client's tool picker.
	listTTLMillis = 0

	// base64SentinelPrefix and base64SentinelSuffix delimit a header value that cannot be
	// represented as plain ASCII, per the 2026-07-28 value-encoding rules.
	base64SentinelPrefix = "=?base64?"
	base64SentinelSuffix = "?="
)

// The method set of the read-only surface.
//
// `McpMethod` is a patterned string rather than an enum in the contract — MCP may add
// methods at any revision — so it arrives as the generated transport DTO
// `generated.MCPMethod`. These constants are protocol identifiers, never localized text.
const (
	MethodDiscover      = generated.MCPMethod("server/discover")
	MethodToolsList     = generated.MCPMethod("tools/list")
	MethodToolsCall     = generated.MCPMethod("tools/call")
	MethodResourcesList = generated.MCPMethod("resources/list")
	MethodResourcesRead = generated.MCPMethod("resources/read")
	// MethodResourcesTemplates lists the URI templates this caller may use.
	MethodResourcesTemplates = generated.MCPMethod("resources/templates/list")
	// MethodPromptsList lists the built-in diagnostic prompts visible to this caller.
	MethodPromptsList = generated.MCPMethod("prompts/list")
	// MethodPromptsGet renders one prompt with permission-filtered resource context.
	MethodPromptsGet = generated.MCPMethod("prompts/get")
	// MethodCompletionComplete returns bounded completion candidates for a prompt or resource
	// reference. Every candidate is re-checked on the formal call; completion never authorizes.
	MethodCompletionComplete = generated.MCPMethod("completion/complete")
	// MethodSubscriptionsListen opens the 2026-07-28 long-lived notification stream. The
	// core validates and authorizes the filter; the transport writes the stream.
	MethodSubscriptionsListen = generated.MCPMethod("subscriptions/listen")
	// MethodTasksGet reads one durable task. The 2026-07-28 Tasks extension replaces the
	// pre-2026 `tasks/result` and `tasks/list` methods with `tasks/get`, `tasks/cancel` and
	// `tasks/update`; the FleetOps Task Engine remains the source of truth.
	MethodTasksGet = generated.MCPMethod("tasks/get")
	// MethodTasksCancel requests a cooperative cancel through the same Task Engine the REST
	// surface uses.
	MethodTasksCancel = generated.MCPMethod("tasks/cancel")
	// MethodTasksUpdate acknowledges MRTR input for a task. FleetOps never maps an approval
	// to this method: approval requires independent MFA outside MCP.
	MethodTasksUpdate = generated.MCPMethod("tasks/update")
)

// supportedMethods is the complete set this server implements. A method outside it is
// rejected with Method not found before any handler runs, so an unimplemented capability is
// never silently answered with an empty result.
var supportedMethods = []generated.MCPMethod{
	MethodDiscover,
	MethodToolsList,
	MethodToolsCall,
	MethodResourcesList,
	MethodResourcesRead,
	MethodResourcesTemplates,
	MethodPromptsList,
	MethodPromptsGet,
	MethodCompletionComplete,
	MethodSubscriptionsListen,
	MethodTasksGet,
	MethodTasksCancel,
	MethodTasksUpdate,
}

// namedMethods require the Mcp-Name routing header, because they address one named
// capability. The remaining methods address no single name and carry an empty header.
//
// On the 2026-07-28 Streamable HTTP profile the Tasks methods carry the task id in Mcp-Name,
// so an intermediary can route a task request to the instance holding that task.
var namedMethods = []generated.MCPMethod{
	MethodToolsCall,
	MethodResourcesRead,
	MethodPromptsGet,
	MethodTasksGet,
	MethodTasksCancel,
	MethodTasksUpdate,
}

// taskMethods are the Tasks-extension methods. They share the taskId/Mcp-Name agreement rule
// and the per-request extension capability gate.
var taskMethods = []generated.MCPMethod{
	MethodTasksGet,
	MethodTasksCancel,
	MethodTasksUpdate,
}

// Call is one MCP request as the transport received it.
//
// The header values are deliberately separate from the body: the 2026-07-28 profile
// requires them to be validated against each other, and this package treats the pair as
// untrusted input in both directions.
type Call struct {
	// Actor is the principal the transport authenticated. An empty principal is rejected:
	// this package performs no authentication and never invents an identity.
	Actor app.Actor
	// ProtocolVersion is the `MCP-Protocol-Version` header.
	ProtocolVersion string
	// Method is the `Mcp-Method` header.
	Method string
	// Name is the `Mcp-Name` header, possibly in the `=?base64?...?=` sentinel form.
	Name string
	// Body is the raw JSON-RPC request.
	Body []byte
	// SkipRateLimit is set by an adapter that already spent the request's quota before
	// translating it onto this core. It prevents one compatibility request from consuming two
	// buckets while keeping every other caller on the normal path.
	SkipRateLimit bool
}

// Reply is what the transport must send back.
//
// The transport owns HTTP. This type carries the status and the JSON-RPC body so the
// stateless adapter (#34) can write either a single JSON object or an SSE stream without
// this package importing net/http or knowing how the endpoint is mounted.
type Reply struct {
	// Status is the HTTP status the transport must use.
	Status int
	// Body is the JSON-RPC response, or nil for an accepted notification (202).
	Body *ResponseBody
	// Stream, when non-nil, tells the transport to keep the response open as an SSE stream.
	// The core writes no HTTP and keeps no connection state; the transport owns keep-alives,
	// lease bounds and the graceful close.
	Stream *Stream
}

// ResponseBody is a JSON-RPC 2.0 response object.
type ResponseBody struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError is a JSON-RPC error object.
//
// Data carries the same stable problem document REST returns, so one client error table
// covers both interfaces and no adapter has to parse an English sentence.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	// Data is the stable problem document REST returns for an ordinary rejection. A
	// protocol-level extension rejection may carry its own shape, for example the
	// `requiredCapabilities` object of a missing client capability (-32021).
	Data any `json:"data,omitempty"`
}

// JSON-RPC and MCP error codes used by this surface.
// Routing header names from the 2026-07-28 transport profile.
const (
	routingHeaderVersion = "MCP-Protocol-Version"
	routingHeaderMethod  = "Mcp-Method"
	routingHeaderName    = "Mcp-Name"
)

const (
	codeParseError                 = -32700
	codeInvalidRequest             = -32600
	codeMethodNotFound             = -32601
	codeInvalidParams              = -32602
	codeInternalError              = -32603
	codeRateLimited                = -32000 // implementation-defined; #37 installs the policy
	codeHeaderMismatch             = -32020
	codeMissingClientCapability    = -32021
	codeUnsupportedProtocolVersion = -32022
)

// envelope is a JSON-RPC request as it appears on the wire.
type envelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// nameParams reads the single name a named method addresses.
type nameParams struct {
	Name string `json:"name"`
	URI  string `json:"uri"`
}

// protocolFailure is a protocol-level rejection carrying the HTTP status the transport must
// use.
//
// Tool and resource failures are not represented here: a permission denial or a rejected
// argument inside an authorized call travels in the result with `isError` set, which is what
// lets a model see the failure and correct itself instead of losing the conversation.
type protocolFailure struct {
	status int
	err    RPCError
}

// withRequestID attaches the request correlation identifier to the problem document.
//
// It runs once, in the single place that renders a rejection, so every problem a client
// receives is correlatable with the server's record of the same request.
func (f *protocolFailure) withRequestID(id generated.RequestID) *protocolFailure {
	if problem := f.problem(); problem != nil && problem.RequestID == "" {
		problem.RequestID = id
	}
	return f
}

// problem returns the shared Problem document carried by an ordinary rejection, or nil for a
// protocol-level extension rejection with its own data shape.
func (f *protocolFailure) problem() *generated.Problem {
	if f == nil || f.err.Data == nil {
		return nil
	}
	problem, _ := f.err.Data.(*generated.Problem)
	return problem
}

// reply renders the failure as a transport reply.
func (f *protocolFailure) reply(id json.RawMessage) Reply {
	return Reply{
		Status: f.status,
		Body: &ResponseBody{
			JSONRPC: jsonRPCVersion,
			ID:      id,
			Error:   &f.err,
		},
	}
}

// negotiateRevision validates the `MCP-Protocol-Version` header.
//
// A missing header is a header mismatch rather than an assumed default: guessing would let
// an intermediary and the server disagree about which protocol is in force. A known but
// unsupported revision is `version_unsupported`, because the 2025-11-25 compatibility
// adapter routes those requests before they reach this core.
func negotiateRevision(header string) *protocolFailure {
	value := strings.TrimSpace(header)
	if value == "" {
		return headerMismatch(routingHeaderVersion, "MCP-Protocol-Version header is required")
	}
	revision, err := contract.ParseMCPProtocolRevision(value)
	if err != nil {
		return unsupportedVersion(value)
	}
	if revision != Revision20260728 {
		return unsupportedVersion(value)
	}
	return nil
}

// unsupportedVersion reports the revisions this core serves.
func unsupportedVersion(requested string) *protocolFailure {
	problem := newProblem(contract.ErrorCodeVersionUnsupported, 400, "")
	problem.Detail = ptr(fmt.Sprintf("protocol revision %q is not served by the stateless core", requested))
	problem.InvalidParams = []generated.InvalidParam{{
		Name:     "MCP-Protocol-Version",
		Code:     invalidParamUnsupportedValue,
		Expected: ptr(string(Revision20260728)),
	}}
	problem.Recovery = ptr("fix_request")
	return &protocolFailure{
		status: 400,
		err: RPCError{
			Code:    codeUnsupportedProtocolVersion,
			Message: fmt.Sprintf("unsupported protocol version %q", requested),
			Data:    problem,
		},
	}
}

// isSupportedMethod reports whether the method belongs to the read-only surface.
func isSupportedMethod(method generated.MCPMethod) bool {
	for _, candidate := range supportedMethods {
		if candidate == method {
			return true
		}
	}
	return false
}

// methodRequiresName reports whether the method addresses one named capability.
func methodRequiresName(method generated.MCPMethod) bool {
	for _, candidate := range namedMethods {
		if candidate == method {
			return true
		}
	}
	return false
}

// isTaskMethod reports whether the method belongs to the Tasks extension.
func isTaskMethod(method generated.MCPMethod) bool {
	for _, candidate := range taskMethods {
		if candidate == method {
			return true
		}
	}
	return false
}

// parseEnvelope decodes the JSON-RPC request body.
//
// Unknown top-level fields are rejected: a JSON-RPC request has exactly four, and silently
// ignoring an extra one is how a client ends up believing it set something it did not.
func parseEnvelope(body []byte) (envelope, *protocolFailure) {
	if len(bytes.TrimSpace(body)) == 0 {
		return envelope{}, parseError("request body is empty")
	}
	var request envelope
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return envelope{}, parseError(err.Error())
	}
	if err := ensureNoTrailingData(decoder); err != nil {
		return request, parseError(err.Error())
	}
	if request.JSONRPC != jsonRPCVersion {
		return request, invalidRequest(`jsonrpc must be "2.0"`)
	}
	if request.Method == "" {
		return request, invalidRequest("method is required")
	}
	return request, nil
}

// ensureNoTrailingData rejects a body that carries more than one JSON value, which would
// otherwise let a client smuggle a second request past the routing headers.
func ensureNoTrailingData(decoder *json.Decoder) error {
	var extra json.RawMessage
	err := decoder.Decode(&extra)
	if err == nil {
		return errors.New("body must contain exactly one JSON-RPC message")
	}
	if !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// resolveName validates the `Mcp-Name` header against the body value.
//
// The comparison happens after decoding the Base64 sentinel, so an encoded name and its
// plain form are the same name and neither can be used to route a request differently from
// the one that executes.
func resolveName(call Call, request envelope, method generated.MCPMethod) (string, *protocolFailure) {
	decoded, err := decodeHeaderValue(call.Name)
	if err != nil {
		return "", headerMismatch(routingHeaderName, "Mcp-Name header is not valid: "+err.Error())
	}
	if !methodRequiresName(method) {
		return decoded, nil
	}
	if decoded == "" {
		return "", headerMismatch(routingHeaderName, "Mcp-Name header is required for "+string(method))
	}
	bodyName := ""
	if isTaskMethod(method) {
		// The Tasks extension routes on the task id: the header must equal params.taskId,
		// so a proxy cannot route a request to one task while the body names another.
		taskID, idErr := taskIDFromParams(request.Params)
		if idErr != nil {
			return "", invalidParams(idErr.Error())
		}
		bodyName = taskID
	} else {
		bodyName, err = nameFromParams(request.Params)
		if err != nil {
			return "", invalidParams(err.Error())
		}
	}
	if bodyName != decoded {
		return "", headerMismatch(routingHeaderName, fmt.Sprintf("Mcp-Name header value %q does not match body value %q", decoded, bodyName))
	}
	return decoded, nil
}

// nameFromParams reads the name or URI a named method addresses.
func nameFromParams(params json.RawMessage) (string, error) {
	if len(params) == 0 {
		return "", errors.New("params are required")
	}
	var values nameParams
	if err := json.Unmarshal(params, &values); err != nil {
		return "", fmt.Errorf("params are not an object: %w", err)
	}
	if values.Name != "" {
		return values.Name, nil
	}
	if values.URI != "" {
		return values.URI, nil
	}
	return "", errors.New("params.name or params.uri is required")
}

// decodeHeaderValue expands the `=?base64?...?=` sentinel form.
//
// A plain value is returned unchanged. A value that matches the sentinel but does not decode
// is an error rather than a literal, because accepting it would make the header ambiguous.
func decodeHeaderValue(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", nil
	}
	if !strings.HasPrefix(trimmed, base64SentinelPrefix) || !strings.HasSuffix(trimmed, base64SentinelSuffix) {
		return trimmed, nil
	}
	encoded := strings.TrimSuffix(strings.TrimPrefix(trimmed, base64SentinelPrefix), base64SentinelSuffix)
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("base64 sentinel value is not valid base64: %w", err)
	}
	return string(decoded), nil
}

// parseError builds a JSON-RPC parse error.
func parseError(detail string) *protocolFailure {
	return &protocolFailure{
		status: 400,
		err: RPCError{
			Code:    codeParseError,
			Message: "request body is not a valid JSON-RPC request",
			Data:    newProblem(contract.ErrorCodeValidationFailed, 400, detail),
		},
	}
}

// invalidRequest builds a JSON-RPC invalid-request error.
func invalidRequest(detail string) *protocolFailure {
	return &protocolFailure{
		status: 400,
		err: RPCError{
			Code:    codeInvalidRequest,
			Message: "request is not a valid JSON-RPC request object",
			Data:    newProblem(contract.ErrorCodeValidationFailed, 400, detail),
		},
	}
}

// invalidParams builds a JSON-RPC invalid-params error.
func invalidParams(detail string) *protocolFailure {
	return &protocolFailure{
		status: 400,
		err: RPCError{
			Code:    codeInvalidParams,
			Message: "request parameters are invalid",
			Data:    newProblem(contract.ErrorCodeValidationFailed, 400, detail),
		},
	}
}

// methodNotFound builds the rejection for a method this server does not implement.
func methodNotFound(method generated.MCPMethod) *protocolFailure {
	problem := newProblem(contract.ErrorCodeValidationFailed, 404, "")
	problem.Detail = ptr(fmt.Sprintf("method %q is not implemented by the MCP surface", method))
	problem.InvalidParams = []generated.InvalidParam{{
		Name: "Mcp-Method",
		Code: invalidParamUnsupportedValue,
	}}
	problem.Recovery = ptr("fix_request")
	return &protocolFailure{
		status: 404,
		err: RPCError{
			Code:    codeMethodNotFound,
			Message: fmt.Sprintf("method %q not found", method),
			Data:    problem,
		},
	}
}

// headerMismatch builds the rejection the 2026-07-28 transport profile requires when a
// routing header is missing, malformed or disagrees with the body.
//
// The field-level entry names the offending header so a client can fix the right one
// without parsing the message.
func headerMismatch(header, detail string) *protocolFailure {
	problem := newProblem(contract.ErrorCodeValidationFailed, 400, detail)
	problem.InvalidParams = []generated.InvalidParam{{
		Name: header,
		Code: "missing",
	}}
	problem.Recovery = ptr("fix_request")
	return &protocolFailure{
		status: 400,
		err: RPCError{
			Code:    codeHeaderMismatch,
			Message: detail,
			Data:    problem,
		},
	}
}

// unauthenticated builds the rejection for a call that arrived without a principal.
func unauthenticated() *protocolFailure {
	return &protocolFailure{
		status: 401,
		err: RPCError{
			Code:    codeInvalidRequest,
			Message: "request is not authenticated",
			Data:    newProblem(contract.ErrorCodeUnauthenticated, 401, ""),
		},
	}
}

// rateLimited builds the rejection for a caller over its quota.
//
// -32000 is the implementation-defined range the JSON-RPC specification reserves, and #37
// replaces this decision with the real global and per-Agent policy.
func rateLimited(decision LimitDecision) *protocolFailure {
	problem := newProblem(contract.ErrorCodeRateLimited, 429, "")
	problem.Retryable = ptr(true)
	problem.RetryAfterSeconds = ptr(int64(decision.RetryAfterSeconds))
	problem.Recovery = ptr("retry_later")
	return &protocolFailure{
		status: 429,
		err: RPCError{
			Code:    codeRateLimited,
			Message: "rate limit exceeded",
			Data:    problem,
		},
	}
}

// internalFailure builds the rejection for an unexpected server-side failure.
func internalFailure() *protocolFailure {
	problem := newProblem(contract.ErrorCodeInternalError, 500, "")
	problem.Recovery = ptr("contact_owner")
	return &protocolFailure{
		status: 500,
		err: RPCError{
			Code:    codeInternalError,
			Message: "internal error",
			Data:    problem,
		},
	}
}

// ptr returns a pointer to value, for the optional fields of a generated DTO.
func ptr[T any](value T) *T {
	return &value
}

// requestIDFor renders the caller's request identifier for a problem document.
//
// A missing identifier is replaced by a generated one so a Problem is always correlatable;
// the transport's own correlation identifier is preferred when it has one.
func requestIDFor(actor app.Actor) generated.RequestID {
	if actor.RequestID != "" {
		return generated.RequestID(actor.RequestID)
	}
	return generated.RequestID(newID())
}
