package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Server is the MCP core for revision 2026-07-28.
//
// It holds no per-caller state and no session: every Handle call re-authenticates through the
// actor the transport supplied, re-authorizes through the Authorizer and the application
// service, and reads current data. The bounded resource cache added by Issue #35 is keyed by
// the caller's grants fingerprint and re-authorized on every hit, so a permission reduction
// misses the cache on the next request. That is what makes "revocation takes effect
// immediately" a structural property instead of a promise.
type Server struct {
	services   app.Services
	authorizer Authorizer
	limiter    RateLimiter
	metrics    NodeMetricsReader
	denials    app.DenialRecorder
	now        func() time.Time
	stateKey   [32]byte
	info       ServerInfo
	cache      *resourceCache
}

// ServerInfo is the server identity advertised by discovery.
//
// The version is the build version, not the protocol version: a client compares protocol
// revisions separately and must never infer capability from a product version.
type ServerInfo struct {
	Name    string
	Version string
}

// Config wires a Server.
//
// Services and Authorizer are required. A nil Authorizer is rejected rather than defaulted,
// because a default would either deny everything (a silent outage) or allow everything (a
// silent breach); failing at construction makes the omission a startup error.
type Config struct {
	Services   app.Services
	Authorizer Authorizer
	// RateLimiter defaults to Unlimited when nil; the production binary supplies the #37 policy.
	RateLimiter RateLimiter
	// Metrics is the node metric read port. When nil the metric tool stays advertised but
	// reports a stable `dependency_unavailable` result instead of inventing a data source.
	Metrics NodeMetricsReader
	// Denials records a redacted audit event when a task-scoped service refusal is converted
	// into an MCP error. The catalogue authorizer records its own refusals; this recorder is
	// for the per-task scope decision the Task Engine makes.
	Denials app.DenialRecorder
	// Now overrides the clock used for task TTL and status views. Production leaves it nil.
	Now func() time.Time
	// Info is the server identity. Empty fields fall back to documented defaults.
	Info ServerInfo
}

// NewServer validates and builds an MCP server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Authorizer == nil {
		return nil, errors.New("mcp: an Authorizer is required; there is no default decision")
	}
	if cfg.Services.Nodes == nil {
		return nil, errors.New("mcp: NodeService is required for the node tools and resources")
	}
	limiter := cfg.RateLimiter
	if limiter == nil {
		limiter = Unlimited{}
	}
	info := cfg.Info
	if info.Name == "" {
		info.Name = "fleetops"
	}
	if info.Version == "" {
		info.Version = "dev"
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	var stateKey [32]byte
	if _, err := rand.Read(stateKey[:]); err != nil {
		return nil, fmt.Errorf("mcp: generate MRTR state key: %w", err)
	}
	return &Server{
		services:   cfg.Services,
		authorizer: cfg.Authorizer,
		limiter:    limiter,
		metrics:    cfg.Metrics,
		denials:    cfg.Denials,
		now:        now,
		stateKey:   stateKey,
		info:       info,
		cache:      newResourceCache(now),
	}, nil
}

// Handle validates and dispatches one MCP request.
//
// The validation order is deliberate and is the security-relevant part of this file:
//
//  1. principal — an unauthenticated call never reaches a handler.
//  2. protocol revision — an unsupported revision is refused before any work.
//  3. routing method — an unimplemented method is refused before the body is trusted.
//  4. rate limit — the caller pays for the request before expensive work runs.
//  5. body parse — only now is the body decoded.
//  6. header/body agreement — the `Mcp-Method` and `Mcp-Name` headers must match the body,
//     so a proxy that routed on the header and a server that executes the body cannot
//     disagree about what was invoked.
//  7. authorization and the application service, inside the handler.
func (s *Server) Handle(ctx context.Context, call Call) Reply {
	if call.Actor.Principal.ID == "" {
		failure := unauthenticated()
		return failure.withRequestID(requestIDFor(call.Actor)).reply(nil)
	}
	if failure := requireAgentCeiling(call.Actor); failure != nil {
		return failure.withRequestID(requestIDFor(call.Actor)).reply(nil)
	}

	if failure := negotiateRevision(call.ProtocolVersion); failure != nil {
		return failure.withRequestID(requestIDFor(call.Actor)).reply(nil)
	}

	reject := func(failure *protocolFailure, id json.RawMessage) Reply {
		return failure.withRequestID(requestIDFor(call.Actor)).reply(id)
	}

	headerMethod := generated.MCPMethod(strings.TrimSpace(call.Method))
	if headerMethod == "" {
		return reject(headerMismatch(routingHeaderMethod, "Mcp-Method header is required"), nil)
	}
	if !isSupportedMethod(headerMethod) {
		return reject(methodNotFound(headerMethod), nil)
	}

	if !call.SkipRateLimit {
		decision, err := s.limiter.Allow(ctx, call.Actor, rateClassFor(headerMethod, call.Name))
		if err != nil {
			return reject(internalFailure(), nil)
		}
		if !decision.Allowed {
			return reject(rateLimited(decision), nil)
		}
	}

	request, failure := parseEnvelope(call.Body)
	if failure != nil {
		return reject(failure, request.ID)
	}
	if string(headerMethod) != request.Method {
		return reject(headerMismatch(routingHeaderMethod, fmt.Sprintf("Mcp-Method header value %q does not match body value %q", headerMethod, request.Method)), request.ID)
	}
	if failure := requireRequestID(request); failure != nil {
		return reject(failure, request.ID)
	}

	name, failure := resolveName(call, request, headerMethod)
	if failure != nil {
		return reject(failure, request.ID)
	}

	result, failure := s.dispatch(ctx, call.Actor, headerMethod, name, request)
	if failure != nil {
		return reject(failure, request.ID)
	}
	if stream, ok := result.(*Stream); ok {
		// A listen request is answered by a stream, not by one JSON object. The transport
		// writes the acknowledged notification and every later message.
		return Reply{Status: 200, Stream: stream}
	}
	return Reply{
		Status: 200,
		Body: &ResponseBody{
			JSONRPC: jsonRPCVersion,
			ID:      request.ID,
			Result:  withRequestID(result, requestIDFor(call.Actor)),
		},
	}
}

// requireAgentCeiling refuses an Agent actor that does not name its owning user.
//
// Security invariant 3 says an Agent's effective permissions can never exceed its owning
// user's. That ceiling is applied by the application service from the actor, so an actor
// without `OwningUserID` would silently grant the Agent whatever its own grants say. The
// check belongs here because this is the first component that sees the actor: failing at the
// boundary means a mis-wired transport cannot produce an uncapped Agent even once.
func requireAgentCeiling(actor app.Actor) *protocolFailure {
	if actor.Principal.Kind != contract.PrincipalKindAgent {
		return nil
	}
	if actor.OwningUserID == nil || *actor.OwningUserID == "" {
		failure := invalidRequest("an Agent actor must carry its owning user")
		failure.problem().Detail = ptr("the permission ceiling of an Agent is defined by its owning user")
		return failure
	}
	return nil
}

// dispatch routes a validated request to its handler.
func (s *Server) dispatch(ctx context.Context, actor app.Actor, method generated.MCPMethod, name string, request envelope) (any, *protocolFailure) {
	switch method {
	case MethodDiscover:
		return s.discover(request)
	case MethodToolsList:
		return s.listTools(ctx, actor)
	case MethodToolsCall:
		return s.callTool(ctx, actor, name, request.Params)
	case MethodResourcesList:
		return s.listResources(ctx, actor, request.Params)
	case MethodResourcesRead:
		return s.readResource(ctx, actor, name, request.Params)
	case MethodResourcesTemplates:
		return s.listResourceTemplates(ctx, actor, request.Params)
	case MethodPromptsList:
		return s.listPrompts(ctx, actor, request.Params)
	case MethodPromptsGet:
		return s.getPrompt(ctx, actor, name, request.Params)
	case MethodCompletionComplete:
		return s.complete(ctx, actor, request.Params)
	case MethodSubscriptionsListen:
		return s.listen(ctx, actor, request)
	case MethodTasksGet:
		return s.taskGet(ctx, actor, request.Params)
	case MethodTasksCancel:
		return s.taskCancel(ctx, actor, request.Params)
	case MethodTasksUpdate:
		return s.taskUpdate(ctx, actor, request.Params)
	default:
		failure := methodNotFound(method)
		return nil, failure
	}
}

// RateClassFor returns the quota class for a named method.
//
// It is the exported form of the core's classification so the 2025-11-25 compatibility
// adapter charges the same class: the routing name is decoded from the `=?base64?...?=`
// sentinel first, and a name that cannot be decoded is charged as a write.
func RateClassFor(method generated.MCPMethod, rawName string) RateClass {
	return rateClassFor(method, rawName)
}

// rateClassFor selects the quota class before the body is parsed.
//
// The class is derived from the published tool declaration, not from a hardcoded tool name:
// every descriptor must declare whether it mutates system state, and a tool that does spends
// write quota. An unknown tool, an undeclared declaration or a name this layer cannot decode is
// charged as a write, so a new mutation cannot hide in the read budget. #37 owns the actual
// limits; this decision only classifies the request.
func rateClassFor(method generated.MCPMethod, rawName string) RateClass {
	if method == MethodTasksCancel {
		return RateClassWrite
	}
	if method != MethodToolsCall {
		return RateClassRead
	}
	// The routing header may use the `=?base64?...?=` sentinel. Classify the decoded tool
	// name, not the raw header, or an encoded write tool would spend the read budget.
	name, err := decodeHeaderValue(rawName)
	if err != nil || name == "" {
		return RateClassWrite
	}
	descriptor, ok := lookupTool(name)
	if !ok || descriptor.Mutating == nil {
		// Unknown and undeclared tools are charged conservatively. The catalogue conformance
		// test fails an undeclared entry before it can reach production.
		return RateClassWrite
	}
	if *descriptor.Mutating {
		return RateClassWrite
	}
	return RateClassRead
}

// requireRequestID rejects a message without an `id`.
//
// The 2026-07-28 core defines no client-to-server notification over Streamable HTTP —
// cancellation is expressed by closing the response stream — so an id-less message on this
// surface is a malformed request, not a notification to acknowledge.
func requireRequestID(request envelope) *protocolFailure {
	if len(request.ID) == 0 || string(request.ID) == "null" {
		return invalidRequest("request id is required; this surface accepts no client notifications")
	}
	return nil
}

// discoverParams is the `server/discover` request as `McpServerDiscoverRequest` freezes it.
//
// Field names are the contract's, not a house style: `client_info` and `client_capabilities`
// are required, `preferred_protocol_revision` is optional, and unknown fields are refused so a
// client cannot believe it sent a preference the server ignored.
type discoverParams struct {
	ClientInfo struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"client_info"`
	ClientCapabilities json.RawMessage `json:"client_capabilities"`
	PreferredRevision  string          `json:"preferred_protocol_revision"`
}

// tasksAvailable reports whether this deployment wired the Task Engine.
func (s *Server) tasksAvailable() bool {
	return s.services.Tasks != nil || s.services.EvidenceExports != nil
}

// discover answers `server/discover`, the stateless replacement for the removed initialize
// handshake.
//
// It returns capability advertisement only. There is no session identifier, and none is
// created: negotiation is per request, so a second discover changes nothing on the server.
func (s *Server) discover(request envelope) (any, *protocolFailure) {
	params, failure := parseDiscoverParams(request.Params)
	if failure != nil {
		return nil, failure
	}
	// The client's preferred revision is informational: this core serves exactly one
	// revision and never negotiates down to the compatibility adapter, which is a separate
	// component. A client that asks for another revision is told so rather than silently
	// served a different one.
	if params.PreferredRevision != "" && contract.MCPProtocolRevision(params.PreferredRevision) != Revision20260728 {
		return nil, unsupportedVersion(params.PreferredRevision)
	}

	revisions := []contract.MCPProtocolRevision{Revision20260728}
	capabilities := discoverCapabilities{
		Tools:       capabilityEntry{ListChanged: false},
		Resources:   resourceCapability{Subscribe: false, ListChanged: false},
		Prompts:     capabilityEntry{ListChanged: false},
		Completions: completionCapability{},
		Mrtr:        true,
	}
	if s.tasksAvailable() {
		// Advertise both the 2026-07-28 extension map (what a wire client reads) and the
		// FleetOps contract shape (what the REST/CLI adapters read). They describe one
		// capability set and a test asserts they agree.
		tasks := tasksCapability()
		capabilities.Extensions = map[string]any{tasksExtensionID: map[string]any{}}
		capabilities.TasksExtension = &tasks
	}
	return discoverResult{
		ResultType:         resultTypeComplete,
		TTLMillis:          listTTLMillis,
		CacheScope:         cacheScopePrivate,
		ProtocolRevision:   Revision20260728,
		SupportedRevisions: revisions,
		// `supportedVersions` is the MCP wire spelling of the same list. Both are emitted and
		// a test asserts they agree: the contract's field is what FleetOps adapters read, the
		// wire field is what an MCP client reads, and neither may drift.
		SupportedVersions: []string{string(Revision20260728)},
		ServerInfo:        generated.MCPServerInfo{Name: s.info.Name, Version: s.info.Version},
		Capabilities:      capabilities,
		Transports:        []contract.MCPTransport{contract.MCPTransportStreamableHTTP},
		// The contract pins this to `true` (`const: true` in mcp.yaml): FleetOps provides
		// long-lived change notifications through the application-level leases #34 bounds.
		// The lease is not a protocol session: the transport keeps no session state and a
		// reconnect opens a new stream.
		SubscriptionLeasesSupported: true,
		RequestMetadata:             requestMetadata(request, params),
		Instructions: "FleetOps MCP surface. Every call is authorized server-side from the " +
			"calling Agent's effective permissions; tool lists are filtered per caller and " +
			"are not authorization.",
	}, nil
}

// parseDiscoverParams validates the discover params against the frozen request shape.
func parseDiscoverParams(raw json.RawMessage) (discoverParams, *protocolFailure) {
	params := discoverParams{}
	if len(raw) == 0 {
		return params, invalidParams("client_info and client_capabilities are required")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&params); err != nil {
		return discoverParams{}, invalidParams("params are not a valid discover request: " + err.Error())
	}
	var invalid []generated.InvalidParam
	if params.ClientInfo.Name == "" {
		invalid = append(invalid, generated.InvalidParam{Name: "client_info.name", Code: invalidParamMissing})
	}
	if params.ClientInfo.Version == "" {
		invalid = append(invalid, generated.InvalidParam{Name: "client_info.version", Code: invalidParamMissing})
	}
	// `null` is a present JSON value but not an object, so it counts as missing rather than as
	// an empty capability set: a client that sends null has said nothing about its support.
	if len(params.ClientCapabilities) == 0 || string(params.ClientCapabilities) == "null" {
		invalid = append(invalid, generated.InvalidParam{Name: "client_capabilities", Code: invalidParamMissing})
	}
	if len(invalid) > 0 {
		failure := invalidParams("the discover request is missing required members")
		failure.problem().InvalidParams = invalid
		return discoverParams{}, failure
	}
	return params, nil
}

// requestMetadata renders the per-request protocol metadata the contract requires on every
// discovery result.
//
// `rejection_codes` lists what this request could have been rejected with, so a client can
// pre-validate instead of parsing prose. Origin rejection is included because the transport
// in front of this core enforces it (#34); the rest are produced here.
func requestMetadata(request envelope, params discoverParams) generated.MCPRequestMetadata {
	metadata := generated.MCPRequestMetadata{
		// The contract vocabulary and the generated DTOs are distinct named string types on
		// purpose: one is the shared business vocabulary, the other is the wire document.
		// The conversion is the adapter's job and happens only here.
		ProtocolRevision: generated.MCPProtocolRevision(Revision20260728),
		Method:           generated.MCPMethod(request.Method),
		RejectionCodes: []generated.MCPRequestRejectionCode{
			generated.MCPRequestRejectionCode(contract.MCPRequestRejectionCodeMCPMethodMissing),
			generated.MCPRequestRejectionCode(contract.MCPRequestRejectionCodeMCPMethodUnsupported),
			generated.MCPRequestRejectionCode(contract.MCPRequestRejectionCodeMCPNameInvalid),
			generated.MCPRequestRejectionCode(contract.MCPRequestRejectionCodeVersionUnsupported),
			generated.MCPRequestRejectionCode(contract.MCPRequestRejectionCodeOriginRejected),
		},
		ClientInfo: &generated.MCPClientInfo{Name: params.ClientInfo.Name, Version: params.ClientInfo.Version},
	}
	if len(request.ID) > 0 {
		metadata.RequestID = ptr(generated.RequestID(request.ID))
	}
	return metadata
}

// discoverResult is the `server/discover` result.
//
// It carries every member `McpServerDiscoverResult` marks required — including
// `request_metadata` — plus the 2026-07-28 result fields (`resultType`, `ttlMs`,
// `cacheScope`, `supportedVersions`, `instructions`). A session identifier is absent by
// design and must stay absent: the stateless core issues none, so a client that expects one
// cannot silently fall back into session behaviour.
type discoverResult struct {
	ResultType                  string                         `json:"resultType"`
	TTLMillis                   int                            `json:"ttlMs"`
	CacheScope                  string                         `json:"cacheScope"`
	ProtocolRevision            contract.MCPProtocolRevision   `json:"protocol_revision"`
	SupportedRevisions          []contract.MCPProtocolRevision `json:"supported_revisions"`
	SupportedVersions           []string                       `json:"supportedVersions"`
	ServerInfo                  generated.MCPServerInfo        `json:"server_info"`
	Capabilities                discoverCapabilities           `json:"capabilities"`
	Transports                  []contract.MCPTransport        `json:"transports"`
	SubscriptionLeasesSupported bool                           `json:"subscription_leases_supported"`
	RequestMetadata             generated.MCPRequestMetadata   `json:"request_metadata"`
	Instructions                string                         `json:"instructions,omitempty"`
}

// discoverCapabilities advertises only what this surface implements.
//
// Everything unimplemented is absent rather than advertised-then-refused: no logging, sampling
// or roots (removed in 2026-07-28). The Tasks extension is advertised only when the Task Engine
// port is wired, and it carries both the wire `extensions` map and the FleetOps contract shape.
type discoverCapabilities struct {
	Tools          capabilityEntry                     `json:"tools"`
	Resources      resourceCapability                  `json:"resources"`
	Prompts        capabilityEntry                     `json:"prompts"`
	Completions    completionCapability                `json:"completions"`
	Mrtr           bool                                `json:"mrtr"`
	Extensions     map[string]any                      `json:"extensions,omitempty"`
	TasksExtension *generated.MCPTasksExtensionSupport `json:"tasks_extension,omitempty"`
}

// completionCapability advertises dynamic argument and resource-reference completion. The
// object is empty because 2026-07-28 defines no completion sub-flags; presence is the claim.
type completionCapability struct{}

// capabilityEntry is a minimal capability advertisement.
type capabilityEntry struct {
	ListChanged bool `json:"listChanged"`
}

// resourceCapability advertises resource support without promising live subscriptions.
type resourceCapability struct {
	Subscribe   bool `json:"subscribe"`
	ListChanged bool `json:"listChanged"`
}
