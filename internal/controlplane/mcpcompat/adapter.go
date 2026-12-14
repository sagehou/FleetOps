// Package mcpcompat implements the isolated 2025-11-25 Streamable HTTP compatibility
// adapter.
//
// The 2025 revision is the previous Streamable HTTP profile: it has an initialize handshake,
// an Mcp-Session-Id and a session a client must carry on every later request. FleetOps keeps
// that profile at the transport boundary only. The adapter holds one bounded map of
// compatibility sessions, never consults it for authentication or authorization, and
// translates each supported method onto the stateless 2026 core, so the application services
// never learn that a 2025 client exists.
//
// Isolation is structural rather than a naming convention: this package is only reachable
// through the transport's MCP-Protocol-Version switch, it owns its own state, it imports no
// HTTP package, and nothing in the stateless path imports it. The core still refuses the
// 2025 revision on its own, so a missing adapter can never silently degrade into 2026
// behaviour.
package mcpcompat

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// Revision20251125 is the compatibility revision this adapter serves.
const Revision20251125 contract.MCPProtocolRevision = contract.MCPProtocolRevisionX2025X11X25

// Adapter defaults. They bound adapter-owned memory, not protocol behaviour: a compatibility
// session is a compatibility convenience, so an idle or long-lived one is simply dropped and
// the client runs initialize again.
const (
	defaultIdleTimeout = 30 * time.Minute
	defaultMaxLifetime = time.Hour
	defaultMaxSessions = 1024
)

// Stable rejection codes this adapter reports. They come from the contract vocabulary so an
// MCP client and a REST client can share one error table.
const (
	codeMethodUnsupported  = string(contract.MCPRequestRejectionCodeMCPMethodUnsupported)
	codeVersionUnsupported = string(contract.MCPRequestRejectionCodeVersionUnsupported)
	codeRateLimited        = "rate_limited"
	codeNotFound           = "not_found"
)

// JSON-RPC and MCP error codes used by the compatibility adapter.
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
)

// Config wires an Adapter.
//
// Core is required. The timeouts and the session bound are optional and default to the
// documented values.
type Config struct {
	// Core is the stateless 2026 dispatcher every translated method is executed by.
	Core mcp.Handler
	// Info is the server identity reported by initialize.
	Info mcp.ServerInfo
	// IdleTimeout closes a session that has seen no request for this long.
	IdleTimeout time.Duration
	// MaxLifetime bounds one session regardless of activity.
	MaxLifetime time.Duration
	// MaxSessions bounds the adapter's memory.
	MaxSessions int
	// RateLimiter enforces the same global/per-principal quotas as the stateless core. The
	// 2025-11-25 adapter is a second way to reach the application, not a quota bypass.
	RateLimiter mcp.RateLimiter
	// Now overrides the clock in tests. Production leaves it nil.
	Now func() time.Time
}

// Adapter serves the 2025-11-25 Streamable HTTP profile.
//
// It is safe for concurrent use. Every method that reads or mutates the session map holds the
// mutex; authorization never depends on the map, because the transport authenticates each
// request before the adapter is consulted.
type Adapter struct {
	core     mcp.Handler
	info     mcp.ServerInfo
	idle     time.Duration
	lifetime time.Duration
	max      int
	limiter  mcp.RateLimiter
	now      func() time.Time

	mu       sync.Mutex
	sessions map[string]*session
}

// session is one compatibility handshake's state.
//
// It names the principal only so a different authenticated caller cannot reuse another
// client's handshake. It carries no permissions: a permission decision is never remembered,
// so a revoked credential is refused on the next request regardless of the session.
type session struct {
	principalID   string
	principalKind contract.PrincipalKind
	openedAt      time.Time
	lastSeen      time.Time
}

// Result is one compatibility-adapter answer for the HTTP transport to write.
type Result struct {
	// Status is the HTTP status the transport must use.
	Status int
	// Session is the Mcp-Session-Id to return on an initialize response.
	Session string
	// Body is the JSON-RPC response. Nil means the adapter answered without content.
	Body *mcp.ResponseBody
	// Rejection is a stable contract rejection code for a request the adapter refused
	// before dispatch. The transport renders it as a Problem document.
	Rejection string
	// Detail is a safe English explanation that never contains credential material.
	Detail string
	// RetryAfterSeconds is set when the caller should retry later.
	RetryAfterSeconds int
}

// New validates and builds a compatibility adapter.
func New(cfg Config) (*Adapter, error) {
	if cfg.Core == nil {
		return nil, errors.New("mcpcompat: a Core handler is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}
	if cfg.MaxLifetime <= 0 {
		cfg.MaxLifetime = defaultMaxLifetime
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = defaultMaxSessions
	}
	limiter := cfg.RateLimiter
	if limiter == nil {
		limiter = mcp.Unlimited{}
	}
	info := cfg.Info
	if info.Name == "" {
		info.Name = "fleetops"
	}
	if info.Version == "" {
		info.Version = "dev"
	}
	return &Adapter{
		core:     cfg.Core,
		info:     info,
		idle:     cfg.IdleTimeout,
		lifetime: cfg.MaxLifetime,
		max:      cfg.MaxSessions,
		limiter:  limiter,
		now:      cfg.Now,
		sessions: make(map[string]*session),
	}, nil
}

// Handle answers one 2025-11-25 POST request.
//
// The caller has already authenticated the request. The session id is only checked after the
// method is known to be a session-bearing one, so initialize and notifications/initialized
// keep their documented shapes.
func (a *Adapter) Handle(ctx context.Context, actor app.Actor, body []byte, sessionID, requestID string) Result {
	request, failure := parseRequest(body, requestID)
	if failure != nil {
		return *failure
	}
	// Classify the method and tool the request actually names; a 2025 client can call the
	// fallback `fleetops_cancel_task`, which is a write just like the 2026 method. The
	// adapter charges exactly once and passes SkipRateLimit to the core for the translated
	// call, so this is not an unconditional read budget any more.
	rateClass := mcp.RateClassFor(generated.MCPMethod(request.Method), routingName(request.Method, request.Params))
	decision, err := a.limiter.Allow(ctx, actor, rateClass)
	if err != nil {
		return Result{
			Status:    500,
			Rejection: "internal_error",
			Detail:    "the compatibility quota could not be evaluated; retry later",
		}
	}
	if !decision.Allowed {
		return Result{
			Status:            429,
			Rejection:         codeRateLimited,
			Detail:            "the 2025-11-25 client exceeded its MCP quota; retry after the reported delay",
			RetryAfterSeconds: decision.RetryAfterSeconds,
		}
	}

	switch request.Method {
	case "initialize":
		return a.initialize(actor, request, sessionID, requestID)
	case "notifications/initialized":
		if !a.touch(actor, sessionID) {
			return uninitialized()
		}
		return Result{Status: 202}
	case "ping":
		if !a.touch(actor, sessionID) {
			return uninitialized()
		}
		return Result{Status: 200, Body: &mcp.ResponseBody{JSONRPC: "2.0", ID: request.ID, Result: map[string]any{}}}
	}

	if !a.touch(actor, sessionID) {
		return uninitialized()
	}
	if !isTranslatedMethod(request.Method) {
		// server/discover and every 2026-only or unimplemented capability is refused with
		// the protocol's method-not-found code. A 2025 client must not be able to believe
		// it can use a 2026 method just because the compatibility adapter exists.
		return methodNotFound(request.Method, request.ID, requestID)
	}
	call := mcp.Call{
		Actor:           actor,
		ProtocolVersion: string(mcp.Revision20260728),
		Method:          request.Method,
		Name:            routingName(request.Method, request.Params),
		Body:            body,
		// The adapter already spent one quota unit for this request; the core must not
		// charge the same compatibility call a second time.
		SkipRateLimit: true,
	}
	reply := a.core.Handle(ctx, call)
	return Result{Status: reply.Status, Body: reply.Body}
}

// Terminate closes one compatibility session.
func (a *Adapter) Terminate(actor app.Actor, sessionID string) Result {
	if sessionID == "" {
		return rejection(400, codeMethodUnsupported, "Mcp-Session-Id is required to terminate a 2025-11-25 session")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneLocked(a.now())
	existing, ok := a.sessions[sessionID]
	if !ok || existing.principalID != actor.Principal.ID || existing.principalKind != actor.Principal.Kind {
		// Do not reveal whether another caller's session exists.
		return rejection(404, codeNotFound, "the compatibility session does not exist or has expired")
	}
	delete(a.sessions, sessionID)
	return Result{Status: 204}
}

// initialize creates a compatibility session and answers the handshake.
func (a *Adapter) initialize(actor app.Actor, request envelope, sessionID, requestID string) Result {
	if sessionID != "" {
		return rejection(400, codeMethodUnsupported, "initialize must not carry Mcp-Session-Id")
	}
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(request.Params) > 0 {
		if err := json.Unmarshal(request.Params, &params); err != nil {
			return rpcFailure(400, codeInvalidParams, "initialize parameters are invalid", "protocolVersion must be a string", request.ID, requestID)
		}
	}
	if params.ProtocolVersion != "" && contract.MCPProtocolRevision(params.ProtocolVersion) != Revision20251125 {
		return rejection(400, codeVersionUnsupported, fmt.Sprintf("protocol version %q is not served by the compatibility adapter", params.ProtocolVersion))
	}
	id, err := a.open(actor)
	if err != nil {
		return Result{
			Status:            429,
			Rejection:         codeRateLimited,
			Detail:            "too many active 2025-11-25 compatibility sessions; retry later",
			RetryAfterSeconds: 30,
		}
	}
	body := &mcp.ResponseBody{JSONRPC: "2.0", ID: request.ID, Result: initializeResult{
		ProtocolVersion: string(Revision20251125),
		Capabilities: initializeCapabilities{
			Tools:       capabilityEntry{ListChanged: false},
			Resources:   resourceCapability{Subscribe: false, ListChanged: false},
			Prompts:     capabilityEntry{ListChanged: false},
			Completions: completionCapability{},
		},
		ServerInfo: generated.MCPServerInfo{Name: a.info.Name, Version: a.info.Version},
	}}
	return Result{Status: 200, Session: id, Body: body}
}

// open creates one bounded, expiring compatibility session.
func (a *Adapter) open(actor app.Actor) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.pruneLocked(now)
	if len(a.sessions) >= a.max {
		return "", errors.New("compatibility session limit reached")
	}
	id, err := newSessionID()
	if err != nil {
		return "", err
	}
	a.sessions[id] = &session{
		principalID:   actor.Principal.ID,
		principalKind: actor.Principal.Kind,
		openedAt:      now,
		lastSeen:      now,
	}
	return id, nil
}

// touch validates and refreshes one session for the caller.
func (a *Adapter) touch(actor app.Actor, sessionID string) bool {
	if sessionID == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.pruneLocked(now)
	existing, ok := a.sessions[sessionID]
	if !ok {
		return false
	}
	// A session belongs to the principal that opened it. Binding it prevents one
	// authenticated caller from continuing another caller's handshake while still
	// requiring every request to authenticate independently.
	if existing.principalID != actor.Principal.ID || existing.principalKind != actor.Principal.Kind {
		return false
	}
	existing.lastSeen = now
	return true
}

// pruneLocked drops expired sessions. The caller holds the mutex.
func (a *Adapter) pruneLocked(now time.Time) {
	for id, existing := range a.sessions {
		idleDeadline := existing.lastSeen.Add(a.idle)
		lifetimeDeadline := existing.openedAt.Add(a.lifetime)
		if now.After(idleDeadline) || now.After(lifetimeDeadline) {
			delete(a.sessions, id)
		}
	}
}

// envelope is the JSON-RPC request as a 2025 client sends it.
type envelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// parseRequest decodes one JSON-RPC request without rejecting fields the 2025 profile allows.
func parseRequest(body []byte, requestID string) (envelope, *Result) {
	var request envelope
	if err := json.Unmarshal(body, &request); err != nil {
		failure := rpcFailure(400, codeParseError, "request body is not valid JSON-RPC", "the body is not valid JSON", nil, requestID)
		return envelope{}, &failure
	}
	if request.JSONRPC != "2.0" || request.Method == "" {
		failure := rpcFailure(400, codeInvalidRequest, "request is not a JSON-RPC 2.0 request object", "jsonrpc must be \"2.0\" and method is required", request.ID, requestID)
		return envelope{}, &failure
	}
	// notifications/initialized is the one 2025 message without an id. Everything else on
	// the compatibility profile is a request, so an id-less message is malformed rather
	// than a notification to acknowledge.
	if (len(request.ID) == 0 || string(request.ID) == "null") && request.Method != "notifications/initialized" {
		failure := rpcFailure(400, codeInvalidRequest, "request id is required", "only notifications/initialized may omit the id", nil, requestID)
		return envelope{}, &failure
	}
	return request, nil
}

// initializeResult is the 2025-11-25 initialize result.
type initializeResult struct {
	ProtocolVersion string                  `json:"protocolVersion"`
	Capabilities    initializeCapabilities  `json:"capabilities"`
	ServerInfo      generated.MCPServerInfo `json:"serverInfo"`
}

// initializeCapabilities advertises only what this build serves.
type initializeCapabilities struct {
	Tools       capabilityEntry      `json:"tools"`
	Resources   resourceCapability   `json:"resources"`
	Prompts     capabilityEntry      `json:"prompts"`
	Completions completionCapability `json:"completions"`
}

// completionCapability advertises dynamic completion. The object is empty because the
// 2025-11-25 profile defines no completion sub-flags; presence is the claim.
type completionCapability struct{}

// capabilityEntry is a minimal capability advertisement.
type capabilityEntry struct {
	ListChanged bool `json:"listChanged"`
}

// resourceCapability advertises resource support without promising a live subscription.
type resourceCapability struct {
	Subscribe   bool `json:"subscribe"`
	ListChanged bool `json:"listChanged"`
}

// isTranslatedMethod reports whether the stateless core implements the method.
func isTranslatedMethod(method string) bool {
	switch method {
	case "tools/list", "tools/call", "resources/list", "resources/read", "resources/templates/list",
		"prompts/list", "prompts/get", "completion/complete":
		return true
	default:
		return false
	}
}

// routingName reads the capability name the core validates against the body.
func routingName(method string, params json.RawMessage) string {
	if len(params) == 0 {
		return ""
	}
	var values struct {
		Name string `json:"name"`
		URI  string `json:"uri"`
	}
	if err := json.Unmarshal(params, &values); err != nil {
		return ""
	}
	switch method {
	case "tools/call", "prompts/get":
		return values.Name
	case "resources/read":
		return values.URI
	default:
		return ""
	}
}

// newSessionID returns an unguessable compatibility session identifier.
func newSessionID() (string, error) {
	buffer := make([]byte, 32)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("generate compatibility session id: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}

// rejection builds a metadata rejection the transport renders as a Problem.
func rejection(status int, code, detail string) Result {
	return Result{Status: status, Rejection: code, Detail: detail}
}

// uninitialized is the rejection for a request that arrives before initialize or with an
// expired session. The contract has no dedicated "session missing" code, so it is reported
// as an unsupported call on a profile that has not been initialized, which is what the
// client error table can act on.
func uninitialized() Result {
	return rejection(400, codeMethodUnsupported, "2025-11-25 requests after initialize must carry a live Mcp-Session-Id")
}

// methodNotFound builds the JSON-RPC method-not-found response.
func methodNotFound(method string, id json.RawMessage, requestID string) Result {
	detail := fmt.Sprintf("method %q is not implemented by the 2025-11-25 compatibility adapter", method)
	return rpcFailure(404, codeMethodNotFound, fmt.Sprintf("method %q not found", method), detail, id, requestID)
}

// rpcFailure builds one JSON-RPC error carrying the same stable Problem document REST uses.
func rpcFailure(status, code int, message, detail string, id json.RawMessage, requestID string) Result {
	problem := &generated.Problem{Type: "/problems/validation_failed", Title: "Validation failed", Status: int64(status), Detail: &detail, Code: generated.ErrorCodeValidationFailed, RequestID: generated.RequestID(requestID)}
	recovery := "fix_request"
	problem.Recovery = &recovery
	return Result{Status: status, Body: &mcp.ResponseBody{JSONRPC: "2.0", ID: id, Error: &mcp.RPCError{Code: code, Message: message, Data: problem}}}
}
