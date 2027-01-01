// Package mcphttp mounts the FleetOps MCP endpoint on net/http.
//
// Issue #14 built the stateless read-only surface as a library that imports no HTTP package.
// This package is the transport it deliberately left open: it owns the request line, the
// authentication handshake, Origin and Host validation, body limits, the
// MCP-Protocol-Version switch and the response encoding.
//
// The 2026-07-28 path is stateless. Every request carries its revision, its routing metadata
// and its credentials; the endpoint remembers nothing between calls. The 2025-11-25
// compatibility profile lives in internal/controlplane/mcpcompat and is reached only through
// the revision switch below, so its handshake state can never leak into the stateless core.
//
// There is no HTTP+SSE transport. Requests to the historical /sse path are refused with 405,
// and a GET on the Streamable HTTP endpoint is refused too: the 2026 profile is POST-only,
// and a server that answered a legacy stream would be silently downgrading its clients.
package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/google/uuid"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/mcpcompat"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// Wire values of the 2026-07-28 transport profile. They are protocol identifiers, never
// localized text and never configuration.
const (
	headerProtocolVersion = "MCP-Protocol-Version"
	headerMethod          = "Mcp-Method"
	headerName            = "Mcp-Name"
	headerSessionID       = "Mcp-Session-Id"

	defaultEndpointPath = "/mcp"
	legacyEndpointPath  = "/sse"

	// defaultMaxBodyBytes bounds one MCP request. The read-only surface returns bounded
	// pages and its largest declared tool argument is a node identifier, so a megabyte is
	// already generous; an unbounded body would be a memory-pressure surface for an
	// unauthenticated peer.
	defaultMaxBodyBytes = 1 << 20

	// sessionCookieName is the browser session cookie the REST adapter issues. It is a wire
	// value and is duplicated here rather than imported from the REST adapter: the MCP
	// transport must not depend on the REST surface, and the end-to-end harness drives a
	// real cookie through both, so a drift is visible rather than silent.
	sessionCookieName = "fleetops_session"
)

// Stable rejection and error codes this transport reports.
const (
	codeMethodMissing      = string(contract.MCPRequestRejectionCodeMCPMethodMissing)
	codeMethodUnsupported  = string(contract.MCPRequestRejectionCodeMCPMethodUnsupported)
	codeNameInvalid        = string(contract.MCPRequestRejectionCodeMCPNameInvalid)
	codeVersionUnsupported = string(contract.MCPRequestRejectionCodeVersionUnsupported)
	codeOriginRejected     = string(contract.MCPRequestRejectionCodeOriginRejected)
	codeUnauthenticated    = app.AuthCodeUnauthenticated
	codeValidationFailed   = app.AuthCodeValidationFailed
	codeInternalError      = app.AuthCodeInternal
	codePayloadTooLarge    = "payload_too_large"
	codeUnsupportedMedia   = "unsupported_media_type"
	codeNotFound           = app.AuthCodeNotFound
)

// SessionAuthenticator resolves a browser session cookie.
//
// app.AuthService satisfies it; the interface is declared here so a transport test can
// authenticate without constructing the account store.
type SessionAuthenticator interface {
	// Authenticate resolves the cookie token for the given origin.
	Authenticate(ctx context.Context, token, origin string) (app.AuthContext, error)
}

// AgentAuthenticator verifies the signature on one Agent request and returns its principal.
//
// The Control Plane's Agent service satisfies it. The body passed here is the same byte slice
// the core later decodes, so a signature can never cover a different payload than the one
// that executes.
type AgentAuthenticator interface {
	// AuthenticateAgentRequest verifies the signature over the exact body bytes.
	AuthenticateAgentRequest(ctx context.Context, request *http.Request, body []byte) (app.Actor, error)
}

// BearerAuthenticator resolves a static bearer token or an OAuth access token (#37).
//
// The transport passes only the value; the application service hashes it, looks up the
// credential, and re-reads the Agent identity and authorization. The token is never logged or
// copied into a Problem document.
type BearerAuthenticator interface {
	AuthenticateBearer(ctx context.Context, token string) (app.Actor, error)
}

// Config wires a Handler.
type Config struct {
	// Core dispatches every 2026-07-28 request. It is required.
	Core mcp.Handler
	// Compatibility serves the 2025-11-25 profile. Nil means the revision is refused.
	Compatibility *mcpcompat.Adapter
	// Sessions authenticates a browser session cookie.
	Sessions SessionAuthenticator
	// AgentAuth authenticates a signed Agent request.
	AgentAuth AgentAuthenticator
	// BearerAuth authenticates an opaque static token or OAuth access token. When nil, an
	// Authorization header is refused explicitly rather than ignored.
	BearerAuth BearerAuthenticator
	// PublicOrigin is the browser-visible origin. When set, it is the only Origin and Host
	// the endpoint accepts; behind a reverse proxy it must be configured, because a
	// forwarded header is not trusted for identity.
	PublicOrigin string
	// AllowedOrigins adds explicit origins beyond PublicOrigin or the request's own origin.
	AllowedOrigins []string
	// AllowedHosts adds explicit Host values. Without PublicOrigin the endpoint accepts
	// loopback names and IP literals only, which is the DNS-rebinding guard: a hostname an
	// attacker controls is refused before authentication runs.
	AllowedHosts []string
	// EndpointPath is the Streamable HTTP path. Defaults to /mcp.
	EndpointPath string
	// MaxBodyBytes bounds one request body. Defaults to 1 MiB.
	MaxBodyBytes int64
	// Listen configures the long-lived subscriptions/listen response stream.
	Listen ListenConfig
	// AgentStatus reports whether an Agent identity is still active. It is consulted on
	// signed streams when AgentRefresh is unavailable. Without either check the
	// stream closes on revalidation.
	AgentStatus AgentStatus
	// AgentRefresh re-reads an Agent's current grants and scopes for an open stream. It is
	// consulted on each keep-alive and before each sourced event; when set it takes
	// precedence over AgentStatus.
	AgentRefresh AgentRefresh
	// Logger receives operational lines. It never receives a credential or a body.
	Logger *slog.Logger
}

// Handler is the MCP HTTP endpoint.
type Handler struct {
	cfg          Config
	publicOrigin string
	origins      map[string]bool
	hosts        map[string]bool

	listenMu          sync.Mutex
	listenActive      int
	listenByPrincipal map[string]int
}

// New validates and builds the endpoint.
func New(cfg Config) (*Handler, error) {
	if cfg.Core == nil {
		return nil, errors.New("mcphttp: a Core handler is required")
	}
	if cfg.Sessions == nil && cfg.AgentAuth == nil && cfg.BearerAuth == nil {
		return nil, errors.New("mcphttp: at least one authenticator is required")
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	cfg.Listen = cfg.Listen.withDefaults()
	if cfg.EndpointPath == "" {
		cfg.EndpointPath = defaultEndpointPath
	}
	if !strings.HasPrefix(cfg.EndpointPath, "/") || strings.HasSuffix(cfg.EndpointPath, "/") {
		return nil, fmt.Errorf("mcphttp: endpoint path %q must start with / and must not end with /", cfg.EndpointPath)
	}
	handler := &Handler{
		cfg:               cfg,
		origins:           make(map[string]bool),
		hosts:             make(map[string]bool),
		listenByPrincipal: make(map[string]int),
	}
	if cfg.PublicOrigin != "" {
		origin, err := canonicalOrigin(cfg.PublicOrigin)
		if err != nil {
			return nil, fmt.Errorf("mcphttp: public origin: %w", err)
		}
		handler.publicOrigin = origin
		handler.origins[origin] = true
		host, err := canonicalHost(originHost(origin))
		if err != nil {
			return nil, fmt.Errorf("mcphttp: public origin: %w", err)
		}
		handler.hosts[host] = true
	}
	for _, raw := range cfg.AllowedOrigins {
		origin, err := canonicalOrigin(raw)
		if err != nil {
			return nil, fmt.Errorf("mcphttp: allowed origin %q: %w", raw, err)
		}
		handler.origins[origin] = true
	}
	for _, raw := range cfg.AllowedHosts {
		host, err := canonicalHost(raw)
		if err != nil {
			return nil, fmt.Errorf("mcphttp: allowed host %q: %w", raw, err)
		}
		handler.hosts[host] = true
	}
	return handler, nil
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID := requestIDFor(r)
	w.Header().Set("X-Request-Id", requestID)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// A reverse proxy must not buffer a long-lived response. The read-only surface has no
	// stream today, but the header is part of the transport contract and #36's
	// subscriptions/listen will reuse this endpoint.
	w.Header().Set("X-Accel-Buffering", "no")

	path := r.URL.Path
	if path == legacyEndpointPath || strings.HasPrefix(path, legacyEndpointPath+"/") {
		h.writeProblem(w, r, requestID, rejection{
			status:   http.StatusMethodNotAllowed,
			code:     codeValidationFailed,
			detail:   "the deprecated HTTP+SSE transport is not supported; use the Streamable HTTP endpoint " + h.cfg.EndpointPath,
			recovery: "fix_request",
			allow:    http.MethodPost,
		})
		return
	}
	if path != h.cfg.EndpointPath {
		h.writeProblem(w, r, requestID, rejection{
			status:   http.StatusNotFound,
			code:     codeNotFound,
			detail:   "the MCP endpoint is " + h.cfg.EndpointPath,
			recovery: "fix_request",
		})
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		h.writeProblem(w, r, requestID, rejection{
			status:   http.StatusMethodNotAllowed,
			code:     codeValidationFailed,
			detail:   "the Streamable HTTP endpoint accepts POST; a GET stream is not served",
			recovery: "fix_request",
			allow:    http.MethodPost + ", " + http.MethodDelete,
		})
		return
	}
	if reject := h.checkOrigin(r); reject != nil {
		h.writeProblem(w, r, requestID, *reject)
		return
	}

	if r.Method == http.MethodDelete {
		h.handleDelete(w, r, requestID)
		return
	}

	if reject := requireJSON(r); reject != nil {
		h.writeProblem(w, r, requestID, *reject)
		return
	}
	body, reject := h.readBody(r)
	if reject != nil {
		h.writeProblem(w, r, requestID, *reject)
		return
	}
	actor, reject := h.authenticate(r, body, requestID)
	if reject != nil {
		h.writeProblem(w, r, requestID, *reject)
		return
	}
	revision, reject := h.negotiateVersion(r)
	if reject != nil && strings.TrimSpace(r.Header.Get(headerProtocolVersion)) == "" && h.cfg.Compatibility != nil && isCompatibilityInitialize(body) {
		// A 2025-11-25 client negotiates its revision in the initialize body; the
		// MCP-Protocol-Version header is required on the requests that follow. The
		// 2026-07-28 profile has no such handshake, so a body that is not a compatible
		// initialize still gets version_unsupported.
		revision = mcpcompat.Revision20251125
		reject = nil
	}
	if reject != nil {
		h.writeProblem(w, r, requestID, *reject)
		return
	}

	switch revision {
	case mcp.Revision20260728:
		h.handleStateless(w, r, requestID, actor, body)
	case mcpcompat.Revision20251125:
		if h.cfg.Compatibility == nil {
			h.writeProblem(w, r, requestID, versionUnsupported(fmt.Sprintf("protocol revision %q is not served by this Control Plane", revision)))
			return
		}
		result := h.cfg.Compatibility.Handle(r.Context(), actor, body, strings.TrimSpace(r.Header.Get(headerSessionID)), requestID)
		h.writeCompatibility(w, r, requestID, result)
	default:
		h.writeProblem(w, r, requestID, versionUnsupported(fmt.Sprintf("protocol revision %q is not served by this Control Plane", revision)))
	}
}

// handleDelete terminates one 2025-11-25 compatibility session.
//
// The 2026 profile has no protocol session, so DELETE is not a valid request there: answering
// it with a no-op would let a client believe a session existed.
func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request, requestID string) {
	actor, reject := h.authenticate(r, nil, requestID)
	if reject != nil {
		h.writeProblem(w, r, requestID, *reject)
		return
	}
	revision, reject := h.negotiateVersion(r)
	if reject != nil {
		h.writeProblem(w, r, requestID, *reject)
		return
	}
	if revision != mcpcompat.Revision20251125 || h.cfg.Compatibility == nil {
		h.writeProblem(w, r, requestID, rejection{
			status:   http.StatusMethodNotAllowed,
			code:     codeMethodUnsupported,
			detail:   "the 2026-07-28 profile has no protocol session to terminate",
			recovery: "fix_request",
			allow:    http.MethodPost,
		})
		return
	}
	h.writeCompatibility(w, r, requestID, h.cfg.Compatibility.Terminate(actor, strings.TrimSpace(r.Header.Get(headerSessionID))))
}

// handleStateless serves one 2026-07-28 request.
func (h *Handler) handleStateless(w http.ResponseWriter, r *http.Request, requestID string, actor app.Actor, body []byte) {
	method := strings.TrimSpace(r.Header.Get(headerMethod))
	if method == "" {
		h.writeProblem(w, r, requestID, rejection{
			status:   http.StatusBadRequest,
			code:     codeMethodMissing,
			detail:   "Mcp-Method is required on every 2026-07-28 request",
			recovery: "fix_request",
			invalid:  []generated.InvalidParam{{Name: headerMethod, Code: "missing"}},
		})
		return
	}
	if session := strings.TrimSpace(r.Header.Get(headerSessionID)); session != "" {
		h.writeProblem(w, r, requestID, rejection{
			status:   http.StatusBadRequest,
			code:     codeMethodUnsupported,
			detail:   "the 2026-07-28 profile is stateless; Mcp-Session-Id must not be sent",
			recovery: "fix_request",
		})
		return
	}
	name := strings.TrimSpace(r.Header.Get(headerName))
	if methodRequiresName(method) && name == "" {
		h.writeProblem(w, r, requestID, rejection{
			status:   http.StatusBadRequest,
			code:     codeNameInvalid,
			detail:   fmt.Sprintf("Mcp-Name is required for %s", method),
			recovery: "fix_request",
			invalid:  []generated.InvalidParam{{Name: headerName, Code: "missing"}},
		})
		return
	}
	reply := h.cfg.Core.Handle(r.Context(), mcp.Call{
		Actor:           actor,
		ProtocolVersion: string(mcp.Revision20260728),
		Method:          method,
		Name:            name,
		Body:            body,
	})
	if reply.Status == http.StatusOK || reply.Status == 0 {
		w.Header().Set(headerMethod, method)
	}
	if reply.Stream != nil {
		h.serveListen(w, r, requestID, actor, reply.Stream)
		return
	}
	h.writeReply(w, reply)
}

// writeCompatibility renders one compatibility-adapter result.
func (h *Handler) writeCompatibility(w http.ResponseWriter, r *http.Request, requestID string, result mcpcompat.Result) {
	if result.Session != "" {
		w.Header().Set(headerSessionID, result.Session)
	}
	if result.Rejection != "" {
		status := result.Status
		if status == 0 {
			status = http.StatusBadRequest
		}
		h.writeProblem(w, r, requestID, rejection{
			status:            status,
			code:              result.Rejection,
			detail:            result.Detail,
			recovery:          "fix_request",
			retryAfterSeconds: result.RetryAfterSeconds,
		})
		return
	}
	if result.Body == nil {
		status := result.Status
		if status == 0 {
			status = http.StatusAccepted
		}
		w.WriteHeader(status)
		return
	}
	h.writeReply(w, mcp.Reply{Status: result.Status, Body: result.Body})
}

// writeReply renders one JSON-RPC reply.
func (h *Handler) writeReply(w http.ResponseWriter, reply mcp.Reply) {
	status := reply.Status
	if status == 0 {
		status = http.StatusOK
	}
	if reply.Body == nil {
		w.WriteHeader(status)
		return
	}
	if status == http.StatusTooManyRequests && reply.Body.Error != nil {
		if problem, ok := reply.Body.Error.Data.(*generated.Problem); ok && problem.RetryAfterSeconds != nil {
			w.Header().Set("Retry-After", strconv.FormatInt(*problem.RetryAfterSeconds, 10))
		}
	}
	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	w.WriteHeader(status)
	_ = encoder.Encode(reply.Body)
}

// rejection is one transport-level refusal.
type rejection struct {
	status            int
	code              string
	detail            string
	recovery          string
	retryAfterSeconds int
	allow             string
	invalid           []generated.InvalidParam
}

// writeProblem renders a stable RFC 9457 problem document.
//
// A transport rejection happens before any JSON-RPC body is trusted, so it uses the Problem
// shape directly. A request the core rejected keeps the JSON-RPC envelope from the core; only
// the status and, for a rate limit, Retry-After are added here.
func (h *Handler) writeProblem(w http.ResponseWriter, r *http.Request, requestID string, reject rejection) {
	if reject.allow != "" {
		w.Header().Set("Allow", reject.allow)
	}
	if reject.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="fleetops-mcp"`)
	}
	detail := reject.detail
	recovery := reject.recovery
	if recovery == "" {
		recovery = "fix_request"
	}
	instance := ""
	if r != nil {
		instance = r.URL.Path
	}
	problem := generated.MCPTransportProblem{
		Type:      "/problems/" + reject.code,
		Title:     titleFor(reject.code),
		Status:    int64(reject.status),
		Detail:    &detail,
		Code:      reject.code,
		RequestID: generated.RequestID(requestID),
		Recovery:  &recovery,
	}
	if instance != "" {
		problem.Instance = &instance
	}
	retryable := reject.status == http.StatusTooManyRequests || reject.status == http.StatusServiceUnavailable
	problem.Retryable = &retryable
	if len(reject.invalid) > 0 {
		problem.InvalidParams = reject.invalid
	}
	if reject.retryAfterSeconds > 0 {
		seconds := int64(reject.retryAfterSeconds)
		problem.RetryAfterSeconds = &seconds
		w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(reject.status)
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(problem)
	h.cfg.Logger.Debug("mcp request rejected", "request_id", requestID, "status", reject.status, "code", reject.code)
}

// authenticate resolves the caller's principal from exactly one of a signed Agent request,
// a Bearer credential or a session cookie. Every request is authenticated; there is no
// anonymous discovery request and mixed credentials are rejected before dispatch.
func (h *Handler) authenticate(r *http.Request, body []byte, requestID string) (app.Actor, *rejection) {
	agentID := strings.TrimSpace(r.Header.Get(identity.HeaderAgentID))
	signaturePresent := hasAgentSignature(r)
	authorizationPresent := strings.TrimSpace(r.Header.Get("Authorization")) != ""
	cookiePresent := false
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		cookiePresent = true
	}
	present := 0
	for _, signal := range []bool{signaturePresent, authorizationPresent, cookiePresent} {
		if signal {
			present++
		}
	}
	if present > 1 {
		return app.Actor{}, unauthenticated("mixed credentials are not accepted on this endpoint")
	}
	if signaturePresent {
		if h.cfg.AgentAuth == nil || agentID == "" {
			return app.Actor{}, unauthenticated("Agent request authentication is not available on this endpoint")
		}
		actor, err := h.cfg.AgentAuth.AuthenticateAgentRequest(r.Context(), r, body)
		if err != nil {
			h.cfg.Logger.Debug("mcp agent authentication failed", "request_id", requestID)
			return app.Actor{}, unauthenticated("the Agent request signature is not valid")
		}
		actor.Transport = domain.TransportMCP
		actor.RequestID = requestID
		return actor, nil
	}
	if authorization := strings.TrimSpace(r.Header.Get("Authorization")); authorizationPresent {
		scheme, token, found := strings.Cut(authorization, " ")
		token = strings.TrimSpace(token)
		if !found || !strings.EqualFold(scheme, "Bearer") || token == "" {
			return app.Actor{}, unauthenticated("the Authorization header is not a Bearer credential")
		}
		if h.cfg.BearerAuth == nil {
			return app.Actor{}, unauthenticated("bearer credentials are not enabled on this endpoint")
		}
		actor, err := h.cfg.BearerAuth.AuthenticateBearer(r.Context(), token)
		if err != nil {
			h.cfg.Logger.Debug("mcp bearer authentication failed", "request_id", requestID)
			return app.Actor{}, unauthenticated("the bearer credential is not valid")
		}
		actor.Transport = domain.TransportMCP
		actor.RequestID = requestID
		return actor, nil
	}
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		if h.cfg.Sessions == nil {
			return app.Actor{}, unauthenticated("session authentication is not available on this endpoint")
		}
		actx, err := h.cfg.Sessions.Authenticate(r.Context(), cookie.Value, h.requestOrigin(r))
		if err != nil {
			h.cfg.Logger.Debug("mcp session authentication failed", "request_id", requestID)
			return app.Actor{}, unauthenticated("the session is not valid for this endpoint")
		}
		actor := actx.Actor(domain.TransportMCP)
		actor.RequestID = requestID
		return actor, nil
	}
	return app.Actor{}, unauthenticated("authentication is required")
}

// negotiateVersion validates the MCP-Protocol-Version header.
func (h *Handler) negotiateVersion(r *http.Request) (contract.MCPProtocolRevision, *rejection) {
	raw := strings.TrimSpace(r.Header.Get(headerProtocolVersion))
	if raw == "" {
		reject := versionUnsupported("MCP-Protocol-Version is required on every request")
		return "", &reject
	}
	revision, err := contract.ParseMCPProtocolRevision(raw)
	if err != nil {
		reject := versionUnsupported(fmt.Sprintf("protocol revision %q is not supported", raw))
		return "", &reject
	}
	switch revision {
	case mcp.Revision20260728:
		return revision, nil
	case mcpcompat.Revision20251125:
		if h.cfg.Compatibility == nil {
			reject := versionUnsupported("the 2025-11-25 compatibility profile is not enabled")
			return "", &reject
		}
		return revision, nil
	default:
		reject := versionUnsupported(fmt.Sprintf("protocol revision %q is not supported", revision))
		return "", &reject
	}
}

// checkOrigin enforces the same-origin rule and the DNS-rebinding Host check.
func (h *Handler) checkOrigin(r *http.Request) *rejection {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		return originRejected("cross-site requests are not accepted")
	}
	if !h.hostAllowed(r) {
		return originRejected("the request Host is not accepted by this endpoint")
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		// A non-browser client sends no Origin. It still has to pass authentication; the
		// Host check above is what stops a rebinding page from reaching the endpoint.
		return nil
	}
	normalized, err := canonicalOrigin(origin)
	if err != nil {
		return originRejected("the request origin is not accepted")
	}
	if h.origins[normalized] {
		return nil
	}
	if h.cfg.PublicOrigin != "" {
		return originRejected("the request origin is not accepted")
	}
	if normalized != h.requestOrigin(r) {
		return originRejected("the request origin is not accepted")
	}
	return nil
}

// hostAllowed reports whether Host is a value this endpoint answers for.
func (h *Handler) hostAllowed(r *http.Request) bool {
	host, err := canonicalHost(r.Host)
	if err != nil {
		return false
	}
	if h.hosts[host] {
		return true
	}
	if name, port, splitErr := net.SplitHostPort(host); splitErr == nil && (port == "80" || port == "443") {
		if h.hosts[name] {
			return true
		}
	}
	if h.cfg.PublicOrigin != "" {
		return false
	}
	name := host
	if splitHost, _, splitErr := net.SplitHostPort(host); splitErr == nil {
		name = splitHost
	}
	if strings.EqualFold(name, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(name, "[]"))
	if ip == nil {
		return false
	}
	// DNS-rebinding guard for an IP literal: the Host must name the address this server is
	// actually bound to. A page on an attacker-controlled name cannot make a victim's
	// browser send a Host that matches a different local interface. A request context
	// without a local address (a hand-built test request) keeps the literal check only,
	// because net/http always supplies the bound address for a served connection.
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return true
	}
	localHost, _, splitErr := net.SplitHostPort(local.String())
	if splitErr != nil {
		localHost = local.String()
	}
	localIP := net.ParseIP(strings.Trim(localHost, "[]"))
	if localIP == nil || localIP.IsUnspecified() {
		return true
	}
	return ip.Equal(localIP)
}

// requestOrigin is the origin a browser session is bound to.
func (h *Handler) requestOrigin(r *http.Request) string {
	if h.publicOrigin != "" {
		return h.publicOrigin
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host, err := canonicalHost(r.Host)
	if err != nil {
		return ""
	}
	return scheme + "://" + dropDefaultPort(scheme, host)
}

// readBody reads one bounded request body.
func (h *Handler) readBody(r *http.Request) ([]byte, *rejection) {
	limited := io.LimitReader(r.Body, h.cfg.MaxBodyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		reject := rejection{status: http.StatusBadRequest, code: codeValidationFailed, detail: "the request body is unreadable", recovery: "fix_request"}
		return nil, &reject
	}
	if int64(len(body)) > h.cfg.MaxBodyBytes {
		reject := rejection{
			status:   http.StatusRequestEntityTooLarge,
			code:     codePayloadTooLarge,
			detail:   fmt.Sprintf("the MCP request body exceeds %d bytes", h.cfg.MaxBodyBytes),
			recovery: "fix_request",
		}
		return nil, &reject
	}
	return body, nil
}

// requireJSON rejects a POST whose body is not declared as JSON.
func requireJSON(r *http.Request) *rejection {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		reject := rejection{status: http.StatusUnsupportedMediaType, code: codeUnsupportedMedia, detail: "Content-Type must be application/json", recovery: "fix_request"}
		return &reject
	}
	return nil
}

// versionUnsupported builds the version rejection.
func versionUnsupported(detail string) rejection {
	return rejection{
		status:   http.StatusBadRequest,
		code:     codeVersionUnsupported,
		detail:   detail,
		recovery: "fix_request",
		invalid:  []generated.InvalidParam{{Name: headerProtocolVersion, Code: "unsupported_value"}},
	}
}

// originRejected builds the Origin rejection.
func originRejected(detail string) *rejection {
	return &rejection{
		status:   http.StatusForbidden,
		code:     codeOriginRejected,
		detail:   detail,
		recovery: "fix_request",
		invalid:  []generated.InvalidParam{{Name: "Origin", Code: "unsupported_value"}},
	}
}

// unauthenticated builds the authentication rejection.
func unauthenticated(detail string) *rejection {
	return &rejection{status: http.StatusUnauthorized, code: codeUnauthenticated, detail: detail, recovery: "reauthenticate"}
}

// hasAgentSignature reports whether the request presents Agent authentication headers.
func hasAgentSignature(r *http.Request) bool {
	for _, header := range []string{identity.HeaderAgentID, identity.HeaderSignature, identity.HeaderTimestamp, identity.HeaderNonce} {
		if strings.TrimSpace(r.Header.Get(header)) != "" {
			return true
		}
	}
	return false
}

// isCompatibilityInitialize reports whether the body is a 2025-11-25 initialize request.
func isCompatibilityInitialize(body []byte) bool {
	var request struct {
		Method string `json:"method"`
		Params struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		return false
	}
	return request.Method == "initialize" &&
		contract.MCPProtocolRevision(request.Params.ProtocolVersion) == mcpcompat.Revision20251125
}

// methodRequiresName reports whether a method addresses one named capability.
//
// The list mirrors the methods the contract describes as named; the core still validates the
// header against the body, so this check only produces the contract-shaped rejection when the
// header is absent.
func methodRequiresName(method string) bool {
	switch method {
	case "tools/call", "resources/read", "prompts/get", "tasks/get", "tasks/cancel", "tasks/update":
		return true
	default:
		return false
	}
}

// requestIDFor returns the correlation identifier the adapter must echo.
func requestIDFor(r *http.Request) string {
	value := strings.TrimSpace(r.Header.Get("X-Request-Id"))
	builder := strings.Builder{}
	for _, character := range value {
		if builder.Len() >= 64 {
			break
		}
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '.' || character == '_' || character == '-' {
			builder.WriteRune(character)
		}
	}
	if builder.Len() == 0 {
		return uuid.NewString()
	}
	return builder.String()
}

// canonicalOrigin normalizes an http(s) origin for comparison.
func canonicalOrigin(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", errors.New("origin is not a URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", errors.New("origin must be http or https")
	}
	if parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("origin must be scheme and host only")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", errors.New("origin must not include a path")
	}
	host, err := canonicalHost(parsed.Host)
	if err != nil {
		return "", err
	}
	host = dropDefaultPort(parsed.Scheme, host)
	return parsed.Scheme + "://" + host, nil
}

// canonicalHost normalizes a Host value for comparison.
func canonicalHost(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if value == "" {
		return "", errors.New("host is required")
	}
	if strings.Contains(value, "://") {
		return "", errors.New("host must not include a scheme")
	}
	name, port, err := net.SplitHostPort(value)
	if err != nil {
		if net.ParseIP(strings.Trim(value, "[]")) != nil {
			return strings.Trim(value, "[]"), nil
		}
		return value, nil
	}
	if name == "" {
		return "", errors.New("host is required")
	}
	if port != "" {
		if _, err := strconv.Atoi(port); err != nil {
			return "", errors.New("host port must be numeric")
		}
	}
	if port == "" {
		return name, nil
	}
	return net.JoinHostPort(name, port), nil
}

// originHost extracts the host[:port] part of a canonical origin.
func originHost(origin string) string {
	parsed, err := url.Parse(origin)
	if err != nil {
		return origin
	}
	return parsed.Host
}

// dropDefaultPort removes :80 and :443 so two spellings of one origin compare equal.
func dropDefaultPort(scheme, host string) string {
	if scheme == "http" && strings.HasSuffix(host, ":80") {
		return strings.TrimSuffix(host, ":80")
	}
	if scheme == "https" && strings.HasSuffix(host, ":443") {
		return strings.TrimSuffix(host, ":443")
	}
	return host
}

// titleFor renders a stable English title from a machine code.
func titleFor(code string) string {
	title := strings.ReplaceAll(code, "_", " ")
	if title == "" {
		return "Error"
	}
	return strings.ToUpper(title[:1]) + title[1:]
}
