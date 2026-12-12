package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Server is the read-only MCP surface for revision 2026-07-28.
//
// It holds no per-caller state, no session and no cache: every Handle call re-authenticates
// through the actor the transport supplied, re-authorizes through the Authorizer and the
// application service, and reads current data. That is what makes "revocation takes effect
// immediately" a structural property instead of a promise.
type Server struct {
	services   app.Services
	authorizer Authorizer
	limiter    RateLimiter
	metrics    NodeMetricsReader
	info       ServerInfo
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
	// RateLimiter defaults to Unlimited when nil. #37 replaces it with the real policy.
	RateLimiter RateLimiter
	// Metrics is the node metric read port. When nil the metric tool stays advertised but
	// reports a stable `dependency_unavailable` result instead of inventing a data source.
	Metrics NodeMetricsReader
	// Info is the server identity. Empty fields fall back to documented defaults.
	Info ServerInfo
}

// NewServer validates and builds a read-only MCP server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Authorizer == nil {
		return nil, errors.New("mcp: an Authorizer is required; there is no default decision")
	}
	if cfg.Services.Nodes == nil {
		return nil, errors.New("mcp: NodeService is required for the read-only surface")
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
	return &Server{
		services:   cfg.Services,
		authorizer: cfg.Authorizer,
		limiter:    limiter,
		metrics:    cfg.Metrics,
		info:       info,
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

	decision, err := s.limiter.Allow(ctx, call.Actor, RateClassRead)
	if err != nil {
		return reject(internalFailure(), nil)
	}
	if !decision.Allowed {
		return reject(rateLimited(decision), nil)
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
		failure.err.Data.Detail = ptr("the permission ceiling of an Agent is defined by its owning user")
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
		return s.readResource(ctx, actor, name)
	case MethodResourcesTemplates:
		return s.listResourceTemplates(ctx, actor, request.Params)
	default:
		failure := methodNotFound(method)
		return nil, failure
	}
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

// discover answers `server/discover`, the stateless replacement for the removed initialize
// handshake.
//
// It returns capability advertisement only. There is no session identifier, and none is
// created: negotiation is per request, so a second discover changes nothing on the server.
func (s *Server) discover(request envelope) (any, *protocolFailure) {
	var params struct {
		ClientInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"clientInfo"`
		Preferences struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"preferences"`
	}
	if len(request.Params) > 0 {
		if err := json.Unmarshal(request.Params, &params); err != nil {
			failure := invalidParams("params are not a valid discover request: " + err.Error())
			return nil, failure
		}
	}
	// The client's preferred revision is informational. This core serves one revision and
	// never negotiates down to the compatibility adapter, which is a separate component.
	if params.Preferences.ProtocolVersion != "" && contract.MCPProtocolRevision(params.Preferences.ProtocolVersion) != Revision20260728 {
		failure := unsupportedVersion(params.Preferences.ProtocolVersion)
		return nil, failure
	}

	return discoverResult{
		ResultType:         resultTypeComplete,
		TTLMillis:          listTTLMillis,
		CacheScope:         cacheScopePrivate,
		ProtocolRevision:   Revision20260728,
		SupportedRevisions: []contract.MCPProtocolRevision{Revision20260728},
		ServerInfo:         generated.MCPServerInfo{Name: s.info.Name, Version: s.info.Version},
		Capabilities: discoverCapabilities{
			Tools:     capabilityEntry{ListChanged: false},
			Resources: resourceCapability{Subscribe: false, ListChanged: false},
		},
		Transports: []contract.MCPTransport{contract.MCPTransportStreamableHTTP},
		// Subscription leases are application state owned by #36. Advertising the flag
		// here would promise a `subscriptions/listen` method this surface does not
		// implement, so it is false until that adapter is wired.
		SubscriptionLeasesSupported: false,
		Instructions: "Read-only FleetOps surface. Every call is authorized server-side from " +
			"the calling Agent's effective permissions; tool lists are filtered per caller and " +
			"are not authorization.",
	}, nil
}

// discoverResult is the `server/discover` result.
//
// It mirrors McpServerDiscoverResult in api/openapi/components/mcp.yaml and carries the
// extra 2026-07-28 result fields (`resultType`, `ttlMs`, `cacheScope`). A session identifier
// is absent by design and must stay absent: the stateless core issues none, so a client that
// expects one cannot silently fall back into session behaviour.
type discoverResult struct {
	ResultType                  string                         `json:"resultType"`
	TTLMillis                   int                            `json:"ttlMs"`
	CacheScope                  string                         `json:"cacheScope"`
	ProtocolRevision            contract.MCPProtocolRevision   `json:"protocol_revision"`
	SupportedRevisions          []contract.MCPProtocolRevision `json:"supported_revisions"`
	ServerInfo                  generated.MCPServerInfo        `json:"server_info"`
	Capabilities                discoverCapabilities           `json:"capabilities"`
	Transports                  []contract.MCPTransport        `json:"transports"`
	SubscriptionLeasesSupported bool                           `json:"subscription_leases_supported"`
	Instructions                string                         `json:"instructions,omitempty"`
}

// discoverCapabilities advertises only what this surface implements.
//
// Everything unimplemented is absent rather than advertised-then-refused: no prompts or
// completion (#35), no tasks extension (#36), no logging, sampling or roots (removed in
// 2026-07-28). A client that reads this document must not be able to believe it can call
// something this server answers with `-32601`.
type discoverCapabilities struct {
	Tools     capabilityEntry    `json:"tools"`
	Resources resourceCapability `json:"resources"`
}

// capabilityEntry is a minimal capability advertisement.
type capabilityEntry struct {
	ListChanged bool `json:"listChanged"`
}

// resourceCapability advertises resource support without promising live subscriptions.
type resourceCapability struct {
	Subscribe   bool `json:"subscribe"`
	ListChanged bool `json:"listChanged"`
}
