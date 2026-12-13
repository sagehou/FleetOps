package mcp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Multi Round-Trip Requests (MRTR).
//
// The 2026-07-28 revision represents "I need one more non-sensitive input" as an
// input_required result with an elicitation input request and an opaque requestState. The
// client retries the original request with `inputResponses` and the same `requestState`; the
// server validates the state and continues. There is no server-initiated request and no
// protocol session.
//
// Three rules keep MRTR from becoming an authorization bypass:
//
//   - only declared, non-sensitive tool arguments may be elicited (`node_id` today);
//   - requestState is signed and bound to the tool, the caller and the original arguments,
//     and it expires; a tampered or expired state is rejected;
//   - an approval-required tool never enters MRTR. Approval needs an independent human
//     identity and fresh MFA, so a client answer is not approval authority.
const (
	// mrtrStateTTL bounds how long a client may take to answer one input request.
	mrtrStateTTL = 10 * time.Minute
	// mrtrArgumentNodeID is the only argument this build asks for.
	mrtrArgumentNodeID = "node_id"
)

// inputRequest is one server request carried in an InputRequiredResult.
type inputRequest struct {
	Method string             `json:"method"`
	Params inputRequestParams `json:"params"`
}

// inputRequestParams is the form-mode elicitation shape.
type inputRequestParams struct {
	Message         string         `json:"message"`
	RequestedSchema map[string]any `json:"requestedSchema"`
}

// inputRequiredResult is the MRTR result of a tools/call.
type inputRequiredResult struct {
	ResultType    string                  `json:"resultType"`
	InputRequests map[string]inputRequest `json:"inputRequests"`
	RequestState  string                  `json:"requestState"`
}

// elicitResponse is the client's ElicitResult inside inputResponses.
type elicitResponse struct {
	Action  string         `json:"action"`
	Content map[string]any `json:"content"`
}

// mrtrState is the signed content of requestState. It never carries a secret; the arguments
// themselves stay on the client and are re-checked by hash.
type mrtrState struct {
	Tool            string `json:"tool"`
	PrincipalKind   string `json:"principal_kind"`
	PrincipalID     string `json:"principal_id"`
	ArgumentsSHA256 string `json:"arguments_sha256"`
	Nonce           string `json:"nonce"`
	IssuedAt        int64  `json:"issued_at"`
}

// resolveToolInput applies the MRTR continuation or asks for one missing input.
//
// The returned arguments are the ones the tool executes with. A non-nil result is returned to
// the client as-is (input_required, or a decline/cancel tool result). A nil result and
// arguments means "execute normally".
func (s *Server) resolveToolInput(_ context.Context, actor app.Actor, descriptor toolDescriptor, call toolCallParams) (map[string]any, *toolResult, *protocolFailure) {
	if descriptor.RequiresApproval {
		result := approvalRequiredResult()
		return nil, &result, nil
	}
	arguments := call.Arguments
	if arguments == nil {
		arguments = map[string]any{}
	}
	meta := parseMetaObject(call.Meta)

	if strings.TrimSpace(call.RequestState) != "" {
		if !meta.supportsElicitation() {
			return nil, nil, invalidParams("this request must declare the elicitation capability when it answers an input request")
		}
		next, result, failure := s.continueMRTR(actor, descriptor, arguments, call)
		if failure != nil {
			return nil, nil, failure
		}
		if result != nil {
			return nil, result, nil
		}
		return next, nil, nil
	}

	missing := missingElicitableArgument(descriptor, arguments)
	if missing == "" {
		return arguments, nil, nil
	}
	if !meta.supportsElicitation() {
		// The client cannot display an interaction. The tool's own required-argument
		// validation will produce the stable invalid-params result, which is the documented
		// fallback to the FleetOps console rather than a request the client cannot answer.
		return arguments, nil, nil
	}
	state, err := s.issueMRTRState(actor, descriptor.Name, arguments)
	if err != nil {
		return nil, nil, internalFailure()
	}
	result := inputRequiredResult{
		ResultType:    taskStatusInputRequired,
		InputRequests: map[string]inputRequest{mrtrArgumentNodeID: nodeIDInputRequest()},
		RequestState:  state,
	}
	if !inputRequiredResultHasNoSecrets(result) {
		return nil, nil, internalFailure()
	}
	return nil, &result, nil
}

// continueMRTR validates one answer and merges it into the original arguments.
func (s *Server) continueMRTR(actor app.Actor, descriptor toolDescriptor, arguments map[string]any, call toolCallParams) (map[string]any, *toolResult, *protocolFailure) {
	if _, err := s.verifyMRTRState(actor, descriptor.Name, arguments, call.RequestState); err != nil {
		return nil, nil, invalidParams("requestState is invalid or expired; retry the original call")
	}
	raw, ok := call.InputResponses[mrtrArgumentNodeID]
	if !ok {
		return nil, nil, invalidParams("inputResponses.node_id is required")
	}
	var response elicitResponse
	if err := json.Unmarshal(raw, &response); err != nil {
		return nil, nil, invalidParams("inputResponses.node_id is not a valid input response")
	}
	switch response.Action {
	case "accept":
	case "decline", "cancel":
		result := failureResult(contract.ErrorCodeValidationFailed,
			"the required input was declined; the tool call was not executed", "fix_request")
		return nil, &result, nil
	default:
		return nil, nil, invalidParams("inputResponses.node_id.action must be accept, decline or cancel")
	}
	value, ok := response.Content[mrtrArgumentNodeID]
	if !ok {
		return nil, nil, invalidParams("the accepted input response has no node_id")
	}
	text, ok := value.(string)
	if !ok || strings.TrimSpace(text) == "" || len(text) > 128 {
		return nil, nil, invalidParams("the accepted node_id must be a non-empty string of at most 128 characters")
	}
	if existing, present := arguments[mrtrArgumentNodeID]; present {
		existingText, _ := existing.(string)
		if existingText != "" && existingText != text {
			return nil, nil, invalidParams("the accepted node_id conflicts with the original arguments")
		}
	}
	next := make(map[string]any, len(arguments)+1)
	for name, value := range arguments {
		next[name] = value
	}
	next[mrtrArgumentNodeID] = text
	return next, nil, nil
}

// issueMRTRState signs a state bound to the caller, tool and original arguments.
func (s *Server) issueMRTRState(actor app.Actor, tool string, arguments map[string]any) (string, error) {
	argumentsHash, err := hashArguments(arguments)
	if err != nil {
		return "", err
	}
	state := mrtrState{
		Tool:            tool,
		PrincipalKind:   string(actor.Principal.Kind),
		PrincipalID:     actor.Principal.ID,
		ArgumentsSHA256: argumentsHash,
		Nonce:           newID(),
		IssuedAt:        s.now().UTC().Unix(),
	}
	payload, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	return encoded + "." + base64.RawURLEncoding.EncodeToString(s.signState(encoded)), nil
}

// verifyMRTRState checks the signature, age and binding of one requestState.
func (s *Server) verifyMRTRState(actor app.Actor, tool string, arguments map[string]any, raw string) (*mrtrState, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 2 {
		return nil, errors.New("malformed state")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("malformed state payload")
	}
	mac, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("malformed state signature")
	}
	expected := s.signState(parts[0])
	if subtle.ConstantTimeCompare(mac, expected) != 1 {
		return nil, errors.New("state signature mismatch")
	}
	var state mrtrState
	if err := json.Unmarshal(payload, &state); err != nil {
		return nil, errors.New("state payload is not valid")
	}
	if state.Tool != tool {
		return nil, errors.New("state belongs to another tool")
	}
	if state.PrincipalKind != string(actor.Principal.Kind) || state.PrincipalID != actor.Principal.ID {
		return nil, errors.New("state belongs to another caller")
	}
	issued := time.Unix(state.IssuedAt, 0).UTC()
	now := s.now().UTC()
	if issued.After(now.Add(time.Minute)) || now.Sub(issued) > mrtrStateTTL {
		return nil, errors.New("state has expired")
	}
	argumentsHash, err := hashArguments(arguments)
	if err != nil || argumentsHash != state.ArgumentsSHA256 {
		return nil, errors.New("state does not match the original arguments")
	}
	return &state, nil
}

// signState computes the HMAC-SHA256 signature over the encoded payload.
func (s *Server) signState(encoded string) []byte {
	mac := hmac.New(sha256.New, s.stateKey[:])
	mac.Write([]byte(encoded))
	return mac.Sum(nil)
}

// hashArguments renders a stable hash of the original tool arguments.
func hashArguments(arguments map[string]any) (string, error) {
	if arguments == nil {
		arguments = map[string]any{}
	}
	encoded, err := json.Marshal(arguments)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// missingElicitableArgument returns the one missing required argument this build may ask for.
//
// A required argument outside the narrow allowlist is not elicited: the tool's own validation
// reports invalid params, which is safer than inventing a question for a field that might be
// sensitive or that this adapter does not understand.
func missingElicitableArgument(descriptor toolDescriptor, arguments map[string]any) string {
	required, _ := descriptor.InputSchema["required"].([]string)
	for _, name := range required {
		if _, present := arguments[name]; present {
			continue
		}
		if name == mrtrArgumentNodeID {
			return name
		}
		return ""
	}
	return ""
}

// nodeIDInputRequest is the only elicitation this build issues.
func nodeIDInputRequest() inputRequest {
	return inputRequest{
		Method: "elicitation/create",
		Params: inputRequestParams{
			Message: "Which FleetOps node should this call read?",
			RequestedSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					mrtrArgumentNodeID: map[string]any{
						"type":      "string",
						"title":     "Node ID",
						"minLength": 1,
						"maxLength": 128,
					},
				},
				"required": []string{mrtrArgumentNodeID},
			},
		},
	}
}

// approvalRequiredResult is the fixed refusal for a tool that needs independent approval.
//
// MRTR never collects it: no input response is approval authority, and a tool with this marker
// is refused before any elicitation is built.
func approvalRequiredResult() toolResult {
	problem := newProblem(contract.ErrorCodeApprovalRequired, 403, "this tool requires an independent approval with fresh MFA in the FleetOps console")
	problem.Recovery = ptr("request_approval")
	return toolResult{
		ResultType: resultTypeComplete,
		Content: []textContent{{
			Type: "text",
			Text: "approval required: this action cannot be authorized by MCP input; approve it in the FleetOps console with fresh MFA",
		}},
		IsError: true,
		Problem: problem,
	}
}

// inputRequiredResultHasNoSecrets is a guard for future elicitation additions: the requested
// schema must not name a credential, token, password, MFA code or approval field.
func inputRequiredResultHasNoSecrets(result inputRequiredResult) bool {
	for _, request := range result.InputRequests {
		properties, _ := request.Params.RequestedSchema["properties"].(map[string]any)
		for name := range properties {
			if !elicitableArgument(name) {
				return false
			}
		}
	}
	return true
}

// elicitableArgument reports whether an argument may be collected through MRTR.
func elicitableArgument(name string) bool {
	normalized := strings.ToLower(name)
	for _, forbidden := range []string{"password", "passwd", "secret", "token", "private_key", "privatekey", "mfa", "otp", "totp", "approval", "signature", "credential"} {
		if strings.Contains(normalized, forbidden) {
			return false
		}
	}
	return normalized == mrtrArgumentNodeID
}
