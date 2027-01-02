// Package httpapi is the REST adapter for human authentication.
//
// It owns HTTP concerns only: JSON decoding, cookies, CSRF, origin checks and stable problem
// responses. Every authorization decision is delegated to internal/app, so a handler cannot grant
// a permission the service would refuse.
package httpapi

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Cookie and header names. They are stable wire values.
const (
	sessionCookieName    = "fleetops_session"
	setupCookieName      = "fleetops_setup"
	mfaCookieName        = "fleetops_mfa"
	oidcStateCookieName  = "fleetops_oidc_state"
	csrfHeaderName       = "X-CSRF-Token"
	idempotencyKeyHeader = "Idempotency-Key"
)

// Config configures the adapter.
type Config struct {
	// PublicOrigin is the browser-visible origin, for example https://fleetops.example.com.
	// When empty the request's own scheme and Host are used; production deployments behind a
	// reverse proxy must set it so a forwarded header cannot change session binding.
	PublicOrigin string
	// SecureCookies must be true wherever the browser reaches the service over TLS.
	SecureCookies bool
	// WebDir is the built Web application. Empty means API only.
	WebDir string
	// MaxBodyBytes bounds every request body.
	MaxBodyBytes int64
	// Logger receives operational lines.
	Logger *slog.Logger
	// Nodes and Agents are the Issue #9 application surfaces. They are optional so the
	// authentication-only constructor used before #9 keeps working; when set, the node,
	// agent and enrollment routes are registered.
	Nodes  app.NodeService
	Agents app.AgentService
	// AgentAuth authenticates a signed Agent request. It is required together with
	// Telemetry, Heartbeat and AgentConfig to mount the Agent-facing routes.
	AgentAuth AgentAuthenticator
	// AgentRefresh reloads grants for a waiting claim without consuming its nonce again.
	AgentRefresh func(context.Context, string) (app.Actor, error)
	// ClaimShutdown interrupts idle polls during graceful shutdown.
	ClaimShutdown <-chan struct{}
	// Telemetry, Heartbeat, Policies and AgentConfig are the Issue #10/#11 surfaces. They
	// are optional so an authentication-only adapter keeps working.
	Telemetry app.TelemetryService
	// Discovery is the Issue #17 discovery-decision surface. It is optional so an adapter
	// without it simply does not mount the discovery routes.
	Discovery app.DiscoveryService
	// Services is the production application bundle. The drift read route uses its
	// Drift member; the individual fields below remain for adapters built before the
	// bundle existed.
	Services app.Services
	// Logs is the Issue #19 bounded log surface. It is optional so an adapter without it
	// keeps working; when set, the human and Agent log routes are mounted.
	Logs        app.LogService
	Heartbeat   app.HeartbeatService
	Policies    app.PolicyService
	AgentConfig app.AgentConfigService
	// Credentials owns MCP Agent credential lifecycle and OAuth client-credentials exchange
	// (#37). Nil leaves the credential routes unmounted.
	Credentials app.CredentialService
	// MCP is the Streamable HTTP MCP endpoint (#34). It owns its own authentication,
	// version negotiation and error rendering, so it is mounted as-is instead of behind
	// the REST session middleware. Nil leaves the endpoint unmounted.
	MCP http.Handler
	// MCPClientConfigs is the saved MCP client configuration surface (#39). Nil leaves the
	// routes unmounted. It is the one generation path Web and CLI share.
	MCPClientConfigs app.MCPClientConfigService
	// Denials records a redacted audit event when an authenticated request is refused with
	// 403. Service-level denials are recorded by the service; this covers refusals produced by
	// the adapter (for example CSRF, origin, or a service that returned a safe 403).
	Denials app.DenialRecorder
	// Tasks is the operator task surface (#20). Plans is the plan-submission surface the same
	// service implements. TaskEngine adds the lease, attempt and bounded-log views. All three are
	// optional so an adapter built for an earlier Issue keeps working.
	Tasks      app.TaskService
	Plans      app.PlanService
	TaskEngine app.TaskEngineService
	// WriteFreezeFile is the path of the disaster-recovery write-freeze marker (Issue #51). When
	// it exists and is set, mutating requests are refused with a stable dependency_unavailable
	// problem until the workflow resumes writes. A missing or empty value leaves the gate open.
	WriteFreezeFile string
}

// AgentAuthenticator proves the ML-DSA-65 signature on one Agent request and returns the
// caller the telemetry and configuration services authorize against.
type AgentAuthenticator interface {
	AuthenticateAgentRequest(ctx context.Context, request *http.Request, body []byte) (app.Actor, error)
}

// routeMux lets contract tests observe the same registrations served by http.ServeMux.
type routeMux interface {
	http.Handler
	Handler(*http.Request) (http.Handler, string)
	Handle(pattern string, handler http.Handler)
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

// Server is the HTTP adapter.
type Server struct {
	auth  app.AuthService
	setup app.SetupService
	oidc  app.OIDCService
	cfg   Config
	mux   routeMux
}

// New builds the adapter and registers every route.
func New(authService app.AuthService, setupService app.SetupService, oidcService app.OIDCService, cfg Config) (*Server, error) {
	return newServer(authService, setupService, oidcService, cfg, http.NewServeMux())
}

func newServer(authService app.AuthService, setupService app.SetupService, oidcService app.OIDCService, cfg Config, mux routeMux) (*Server, error) {
	if authService == nil || setupService == nil || oidcService == nil {
		return nil, errors.New("httpapi: auth, setup and oidc services are required")
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 64 * 1024
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.PublicOrigin != "" {
		normalized, err := normalizeOrigin(cfg.PublicOrigin)
		if err != nil {
			return nil, errors.New("httpapi: public origin is not a valid origin")
		}
		cfg.PublicOrigin = normalized
	}
	server := &Server{auth: authService, setup: setupService, oidc: oidcService, cfg: cfg, mux: mux}
	server.routes()
	return server, nil
}

// Handler returns the complete handler, including common middleware.
func (s *Server) Handler() http.Handler { return s.withCommon(s.mux) }

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.Handler().ServeHTTP(w, r) }

func (s *Server) routes() {
	s.mux.HandleFunc("GET /api/v1/version", s.public(s.handleVersion))
	s.mux.HandleFunc("GET /api/v1/capabilities", s.public(s.handleCapabilities))

	// Unauthenticated health probes. The Agent preflight uses /live for its clock check;
	// a container or reverse proxy uses /ready to decide whether to route traffic.
	s.mux.HandleFunc("GET /api/v1/health/live", s.public(s.handleHealthLive))
	s.mux.HandleFunc("GET /api/v1/health/ready", s.public(s.handleHealthReady))

	// Public authentication and setup.
	s.mux.HandleFunc("GET /api/v1/auth/setup/status", s.public(s.handleSetupStatus))
	s.mux.HandleFunc("POST /api/v1/auth/setup/begin", s.public(s.handleSetupBegin))
	s.mux.HandleFunc("POST /api/v1/auth/setup/complete", s.public(s.handleSetupComplete))
	s.mux.HandleFunc("POST /api/v1/auth/login", s.public(s.handleLogin))
	s.mux.HandleFunc("POST /api/v1/auth/mfa/verify", s.public(s.handleMFAVerify))
	s.mux.HandleFunc("POST /api/v1/auth/mfa/enroll/complete", s.public(s.handleMFAEnrollComplete))

	// Current session and its security settings.
	s.mux.HandleFunc("GET /api/v1/auth/session", s.authenticated(s.handleSession))
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.mutating(s.handleLogout))
	s.mux.HandleFunc("POST /api/v1/auth/credential", s.mutating(s.handlePasswordChange))
	s.mux.HandleFunc("GET /api/v1/auth/sessions", s.authenticated(s.handleListSessions))
	s.mux.HandleFunc("DELETE /api/v1/auth/sessions/{sessionId}", s.mutating(s.handleRevokeSession))
	s.mux.HandleFunc("POST /api/v1/auth/mfa/totp/enroll", s.mutating(s.handleTOTPEnroll))
	s.mux.HandleFunc("POST /api/v1/auth/mfa/totp/confirm", s.mutating(s.handleTOTPConfirm))
	s.mux.HandleFunc("POST /api/v1/auth/recovery-codes", s.mutating(s.handleRecoveryCodes))

	// Public OIDC login surface.
	s.mux.HandleFunc("GET /api/v1/auth/oidc/providers", s.public(s.handleListEnabledProviders))
	s.mux.HandleFunc("POST /api/v1/auth/oidc/providers/{providerId}/authorize", s.optionalAuth(s.handleOIDCAuthorize))
	s.mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.public(s.handleOIDCCallback))
	s.mux.HandleFunc("GET /api/v1/auth/oidc/links", s.authenticated(s.handleListLinks))
	s.mux.HandleFunc("DELETE /api/v1/auth/oidc/links/{identityId}", s.mutating(s.handleUnlink))

	// Account administration.
	s.mux.HandleFunc("GET /api/v1/users", s.authenticated(s.handleListUsers))
	s.mux.HandleFunc("GET /api/v1/users/{userId}/scopes", s.authenticated(s.handleUserScopes))
	s.mux.HandleFunc("PATCH /api/v1/users/{userId}/scopes", s.mutating(s.handleUserScopes))
	s.mux.HandleFunc("POST /api/v1/users", s.mutating(s.handleCreateUser))
	s.mux.HandleFunc("PATCH /api/v1/users/{userId}", s.mutating(s.handleUpdateUser))
	s.mux.HandleFunc("POST /api/v1/users/{userId}/reset-credentials", s.mutating(s.handleResetUser))

	// Provider administration.
	s.mux.HandleFunc("GET /api/v1/oidc-providers", s.authenticated(s.handleListProviders))
	s.mux.HandleFunc("POST /api/v1/oidc-providers", s.mutating(s.handleCreateProvider))
	s.mux.HandleFunc("PATCH /api/v1/oidc-providers/{providerId}", s.mutating(s.handleUpdateProvider))
	s.mux.HandleFunc("DELETE /api/v1/oidc-providers/{providerId}", s.mutating(s.handleDeleteProvider))
	s.mux.HandleFunc("POST /api/v1/oidc-providers/{providerId}/test", s.mutating(s.handleTestProvider))

	if s.cfg.Nodes != nil {
		s.mux.HandleFunc("GET /api/v1/nodes", s.authenticated(s.handleListNodes))
		s.mux.HandleFunc("POST /api/v1/nodes", s.mutating(s.handleCreateNode))
		s.mux.HandleFunc("GET /api/v1/nodes/{nodeId}", s.authenticated(s.handleGetNode))
	}
	if s.cfg.Policies != nil {
		s.mux.HandleFunc("GET /api/v1/collection-policies", s.authenticated(s.handleListCollectionPolicies))
		s.mux.HandleFunc("POST /api/v1/collection-policies", s.mutating(s.handleCreateCollectionPolicy))
		s.mux.HandleFunc("GET /api/v1/collection-policies/{policyId}", s.authenticated(s.handleGetCollectionPolicy))
		s.mux.HandleFunc("PUT /api/v1/collection-policies/{policyId}", s.mutating(s.handleReviseCollectionPolicy))
		s.mux.HandleFunc("GET /api/v1/nodes/{nodeId}/collection-policy", s.authenticated(s.handleEffectivePolicy))
	}
	if s.cfg.Telemetry != nil {
		s.mux.HandleFunc("GET /api/v1/events", s.authenticated(s.handleListEvents))
		s.mux.HandleFunc("GET /api/v1/nodes/{nodeId}/metrics", s.authenticated(s.handleListNodeMetrics))
		s.mux.HandleFunc("POST /api/v1/nodes/{nodeId}/telemetry/baselines/reset",
			s.mutating(s.handleResetBaselines))
	}
	if s.cfg.Logs != nil {
		s.mux.HandleFunc("POST /api/v1/nodes/{nodeId}/logs/query", s.authenticated(s.handleQueryLogs))
		s.mux.HandleFunc("GET /api/v1/nodes/{nodeId}/logs/stream", s.authenticated(s.handleStreamLogs))
		s.mux.HandleFunc("GET /api/v1/nodes/{nodeId}/log-sources", s.authenticated(s.handleListLogSources))
		s.mux.HandleFunc("POST /api/v1/nodes/{nodeId}/log-sources", s.mutating(s.handleCreateLogSource))
		s.mux.HandleFunc("DELETE /api/v1/nodes/{nodeId}/log-sources/{sourceId}", s.mutating(s.handleDeleteLogSource))
	}
	if s.cfg.Logs != nil && s.cfg.AgentAuth != nil {
		s.mux.HandleFunc("POST /api/v1/agent/log-requests/claim", s.agentAudited(s.handleClaimLogRequest))
		s.mux.HandleFunc("POST /api/v1/agent/log-requests/{requestId}/chunks", s.agentAudited(s.handleSubmitLogChunk))
	}
	if s.cfg.Discovery != nil {
		s.mux.HandleFunc("GET /api/v1/nodes/{nodeId}/collectors", s.authenticated(s.handleListNodeCollectors))
		if s.cfg.Services.Drift != nil {
			s.mux.HandleFunc("GET /api/v1/nodes/{nodeId}/drift", s.authenticated(s.handleListDrift))
		}
		s.mux.HandleFunc("GET /api/v1/nodes/{nodeId}/discovery", s.authenticated(s.handleListDiscoveryDecisions))
		s.mux.HandleFunc("GET /api/v1/nodes/{nodeId}/discovery/{project}", s.authenticated(s.handleGetDiscoveryDecision))
		s.mux.HandleFunc("POST /api/v1/nodes/{nodeId}/discovery/{project}/transitions", s.mutating(s.handleTransitionDiscovery))
	}
	if s.cfg.Services.Watchtower != nil {
		s.mux.HandleFunc("GET /api/v1/nodes/{nodeId}/watchtower",
			s.authenticated(s.handleNodeWatchtower))
	}
	if s.metricsEnabled() {
		s.mux.HandleFunc("POST /api/v1/agent/heartbeat", s.agentAudited(s.handleAgentHeartbeat))
		s.mux.HandleFunc("POST /api/v1/agent/metrics/batches", s.agentAudited(s.handleAgentMetricBatch))
		s.mux.HandleFunc("POST /api/v1/agent/events", s.agentAudited(s.handleAgentEvents))
		s.mux.HandleFunc("POST /api/v1/agent/inventory", s.agentAudited(s.handleAgentInventory))
		s.mux.HandleFunc("GET /api/v1/agent/config", s.agentAudited(s.handleAgentConfig))
	}
	if s.cfg.Agents != nil {
		s.mux.HandleFunc("GET /api/v1/agents", s.authenticated(s.handleListAgents))
		s.mux.HandleFunc("GET /api/v1/agents/{agentId}", s.authenticated(s.handleGetAgent))
		s.mux.HandleFunc("GET /api/v1/agents/{agentId}/capabilities", s.authenticated(s.handleListAgentCapabilities))
		s.mux.HandleFunc("GET /api/v1/agents/{agentId}/grants", s.authenticated(s.handleAgentGrants))
		s.mux.HandleFunc("PATCH /api/v1/agents/{agentId}/grants", s.mutating(s.handleAgentGrants))
		s.mux.HandleFunc("POST /api/v1/agents/{agentId}/capabilities", s.mutating(s.handleSetAgentCapabilities))
		s.mux.HandleFunc("POST /api/v1/agents/{agentId}/revoke", s.mutating(s.handleRevokeAgent))
		if s.cfg.AgentAuth != nil {
			// Rotation is initiated by the Agent itself. The proof-of-possession signature is
			// in the body; the request signature authenticates the transport identity.
			s.mux.HandleFunc("POST /api/v1/agents/{agentId}/rotate-credential", s.agentAudited(s.handleAgentCredentialRotation))
		}
		s.mux.HandleFunc("POST /api/v1/agents/enrollments", s.mutating(s.handleCreateEnrollment))
		s.mux.HandleFunc("POST /api/v1/agents/enrollments/{enrollmentId}/revoke", s.mutating(s.handleRevokeEnrollment))
		// Agent-facing enrollment is authenticated by the bootstrap token, never by a
		// browser session. It still passes the common origin check, which allows a
		// non-browser client with no Origin header.
		s.mux.HandleFunc("POST /api/v1/agent/enroll", s.public(s.handleSubmitEnrollment))
	}
	if s.cfg.Credentials != nil {
		s.mux.HandleFunc("GET /api/v1/agents/{agentId}/credentials", s.authenticated(s.handleListAgentCredentials))
		s.mux.HandleFunc("POST /api/v1/agents/{agentId}/credentials", s.mutating(s.handleCreateAgentCredential))
		s.mux.HandleFunc("POST /api/v1/agents/{agentId}/credentials/{credentialId}/rotate", s.mutating(s.handleRotateAgentCredential))
		s.mux.HandleFunc("POST /api/v1/agents/{agentId}/credentials/{credentialId}/revoke", s.mutating(s.handleRevokeAgentCredential))
		s.mux.HandleFunc("POST /api/v1/oauth/token", s.public(s.handleOAuthToken))
		s.mux.HandleFunc("POST /api/v1/oauth/rotate", s.public(s.handleOAuthRotate))
	}
	if s.cfg.MCPClientConfigs != nil {
		s.mux.HandleFunc("GET /api/v1/mcp/client-profiles", s.authenticated(s.handleListMCPClientProfiles))
		s.mux.HandleFunc("GET /api/v1/mcp/client-configs", s.authenticated(s.handleListMCPClientConfigs))
		s.mux.HandleFunc("GET /api/v1/users/{userId}/mcp/client-configs/{alias}", s.authenticated(s.handleGetMCPClientConfig))
		s.mux.HandleFunc("PUT /api/v1/users/{userId}/mcp/client-configs/{alias}", s.mutating(s.handleUpsertMCPClientConfig))
		s.mux.HandleFunc("DELETE /api/v1/users/{userId}/mcp/client-configs/{alias}", s.mutating(s.handleDeleteMCPClientConfig))
	}
	if s.cfg.Services.Skills != nil {
		s.mux.HandleFunc("GET /api/v1/skills", s.authenticated(s.handleListSkills))
		s.mux.HandleFunc("POST /api/v1/skills", s.mutating(s.handleInstallSkill))
		s.mux.HandleFunc("GET /api/v1/skills/{name}", s.authenticated(s.handleGetSkill))
		s.mux.HandleFunc("PATCH /api/v1/skills/{name}", s.mutating(s.handleUpdateSkill))
		s.mux.HandleFunc("DELETE /api/v1/skills/{name}", s.mutating(s.handleUninstallSkill))
		s.mux.HandleFunc("POST /api/v1/skills/{name}/check-update", s.authenticated(s.handleCheckSkillUpdate))
		s.mux.HandleFunc("GET /api/v1/skills/{name}/download", s.authenticated(s.handleDownloadSkill))
		s.mux.HandleFunc("GET /api/v1/skills/{name}/client-package", s.authenticated(s.handleSkillClientPackage))
	}
	if s.cfg.Tasks != nil {
		s.mux.HandleFunc("GET /api/v1/tasks", s.authenticated(s.handleListTasks))
		s.mux.HandleFunc("GET /api/v1/tasks/{taskId}", s.authenticated(s.handleGetTask))
		s.mux.HandleFunc("POST /api/v1/tasks/{taskId}/cancel", s.mutating(s.handleCancelTask))
		s.mux.HandleFunc("GET /api/v1/tasks/{taskId}/reconciliations", s.authenticated(s.handleListTaskReconciliations))
		s.mux.HandleFunc("POST /api/v1/tasks/{taskId}/reconciliations", s.mutating(s.handleReconcileTask))
	}
	if s.cfg.Plans != nil {
		s.mux.HandleFunc("POST /api/v1/tasks", s.mutating(s.handleSubmitTask))
		// Dry Run plan and approval surface (#25). The plan is created before a task, so these
		// routes exist even when the task surface is not mounted.
		s.mux.HandleFunc("POST /api/v1/plans", s.mutating(s.handleCreatePlan))
		s.mux.HandleFunc("GET /api/v1/plans/{planId}", s.authenticated(s.handleGetPlan))
		s.mux.HandleFunc("POST /api/v1/plans/{planId}/approval", s.mutating(s.handleDecideApproval))
	}
	if s.cfg.Tasks != nil && s.cfg.AgentAuth != nil {
		// The Agent task surface authenticates the request signature inside the handler, exactly
		// like the telemetry routes, so it is not wrapped in the browser session middleware.
		s.mux.HandleFunc("POST /api/v1/agent/tasks/claim", s.agentAudited(s.handleAgentClaimTask))
		s.mux.HandleFunc("POST /api/v1/agent/tasks/{taskId}/progress", s.agentAudited(s.handleAgentTaskProgress))
		s.mux.HandleFunc("POST /api/v1/agent/tasks/{taskId}/steps/{stepId}/confirm", s.agentAudited(s.handleAgentTaskStepConfirmation))
		s.mux.HandleFunc("POST /api/v1/agent/tasks/{taskId}/result", s.agentAudited(s.handleAgentTaskResult))
		s.mux.HandleFunc("POST /api/v1/agent/observations/claim", s.agentAudited(s.handleAgentObservationClaim))
		s.mux.HandleFunc("POST /api/v1/agent/observations/{observationId}/result", s.agentAudited(s.handleAgentObservationResult))
	}
	if s.cfg.MCP != nil {
		// The MCP endpoint authenticates every request itself (browser session or signed
		// Agent request) and enforces Origin/Host before dispatch, so it is not wrapped in
		// the REST session middleware. The /sse paths stay mounted so the deprecated
		// HTTP+SSE transport is refused explicitly instead of falling through to the Web
		// handler and returning a page.
		s.mux.Handle("/mcp", s.cfg.MCP)
		s.mux.Handle("/mcp/", s.cfg.MCP)
		s.mux.Handle("/sse", s.cfg.MCP)
		s.mux.Handle("/sse/", s.cfg.MCP)
	}
	if s.cfg.WebDir != "" {
		s.mux.Handle("/", s.webHandler())
	} else {
		s.mux.HandleFunc("/", s.handleRoot)
	}
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		problem(w, r, app.NewAuthError(app.AuthCodeNotFound, "the endpoint was not found"))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("FleetOps Control Plane\n"))
}

// withCommon sets the request id, safe response headers, the write-freeze gate and panic recovery.
func (s *Server) withCommon(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := requestID(r)
		r = withRequestID(r, id)
		r.Header.Set("X-Request-Id", id)
		w.Header().Set("X-Request-Id", id)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		if err := s.checkWriteFreeze(r); err != nil {
			problem(w, r, err)
			return
		}
		defer func() {
			if recovered := recover(); recovered != nil {
				s.cfg.Logger.Error("http handler panic")
				problem(w, r, app.NewAuthError(app.AuthCodeInternal, "an internal error occurred"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// checkWriteFreeze refuses a mutating request while a disaster-recovery workflow holds the
// durable write-freeze marker. Read-only requests and health probes stay available so an operator
// can still inspect the instance while writes are paused.
func (s *Server) checkWriteFreeze(r *http.Request) error {
	if s.cfg.WriteFreezeFile == "" || !isMutatingRequest(r.Method) {
		return nil
	}
	if _, err := os.Stat(s.cfg.WriteFreezeFile); err == nil {
		return app.NewAuthError(app.AuthCodeDependencyUnavailable,
			"writes are paused for a disaster-recovery workflow; resume the workflow before mutating the Control Plane")
	} else if !errors.Is(err, os.ErrNotExist) {
		return app.NewAuthError(app.AuthCodeDependencyUnavailable,
			"the write-freeze marker cannot be read; check the configured freeze path")
	}
	return nil
}

func isMutatingRequest(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func (s *Server) public(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.checkOrigin(r); err != nil {
			problem(w, r, err)
			return
		}
		next(w, r)
	}
}

func (s *Server) authenticated(next func(http.ResponseWriter, *http.Request, app.AuthContext)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.checkOrigin(r); err != nil {
			problem(w, r, err)
			return
		}
		if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
			problem(w, r, app.SessionExpired("Bearer credentials are not accepted on this endpoint; use the browser session cookie"))
			return
		}
		actx, err := s.authenticate(r)
		if err != nil {
			s.clearCookie(w, sessionCookieName, "/")
			problem(w, r, err)
			return
		}
		recorder := &statusRecorder{ResponseWriter: w}
		next(recorder, r, actx)
		if recorder.status == http.StatusForbidden && s.cfg.Denials != nil {
			if auditErr := s.cfg.Denials.RecordDenial(r.Context(), actx.Actor(domain.TransportREST),
				actx.User.Scopes, "http_403"); auditErr != nil {
				s.cfg.Logger.Warn("authorization denial audit failed", "error", auditErr)
			}
		}
	}
}

// requestAudit carries the Agent actor from agentBody to the route wrapper. It is scoped to one
// request and never shared between requests.
type requestAuditKey struct{}

type requestAudit struct {
	actor *app.Actor
}

// agentAudited records a redacted denial for an Agent-facing route. Agent routes authenticate
// inside the handler, so the common authenticated wrapper cannot see the actor; this wrapper
// captures it through the request context and audits a 403 after the service decision.
func (s *Server) agentAudited(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		capture := &requestAudit{}
		r = r.WithContext(context.WithValue(r.Context(), requestAuditKey{}, capture))
		recorder := &statusRecorder{ResponseWriter: w}
		next(recorder, r)
		if recorder.status == http.StatusForbidden && s.cfg.Denials != nil && capture.actor != nil {
			if auditErr := s.cfg.Denials.RecordDenial(r.Context(), *capture.actor,
				capture.actor.Scopes, "agent_403"); auditErr != nil {
				s.cfg.Logger.Warn("Agent authorization denial audit failed", "error", auditErr)
			}
		}
	}
}

// statusRecorder preserves the status code so the adapter can audit a refusal without
// changing the response. It deliberately does not buffer the body.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(data []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(data)
}

// Hijack forwards the WebSocket upgrade to the wrapped writer.
//
// The log stream endpoint is mounted behind the authenticated wrapper, which needs the
// status code for denial auditing. A wrapper without Hijack would make the upgrade fail with
// a generic 500 even though authentication and authorization succeeded.
func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("the response writer does not support hijacking")
	}
	return hijacker.Hijack()
}

// Unwrap exposes the wrapped writer to http.ResponseController.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (s *Server) mutating(next func(http.ResponseWriter, *http.Request, app.AuthContext)) http.HandlerFunc {
	return s.authenticated(func(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
		if err := s.auth.CheckCSRF(r.Context(), actx, r.Header.Get(csrfHeaderName)); err != nil {
			problem(w, r, err)
			return
		}
		next(w, r, actx)
	})
}

func (s *Server) optionalAuth(next func(http.ResponseWriter, *http.Request, *app.AuthContext)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.checkOrigin(r); err != nil {
			problem(w, r, err)
			return
		}
		var actx *app.AuthContext
		if token := s.sessionToken(r); token != "" {
			if resolved, err := s.authenticate(r); err == nil {
				actx = &resolved
			} else {
				s.clearCookie(w, sessionCookieName, "/")
			}
		}
		next(w, r, actx)
	}
}

func (s *Server) authenticate(r *http.Request) (app.AuthContext, error) {
	token := s.sessionToken(r)
	if token == "" {
		return app.AuthContext{}, errNoSession
	}
	actx, err := s.auth.Authenticate(r.Context(), token, s.requestOrigin(r))
	if err != nil {
		return app.AuthContext{}, err
	}
	return actx, nil
}

func (s *Server) sessionToken(r *http.Request) string {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return ""
	}
	return cookie.Value
}

// checkOrigin rejects a cross-site mutation even when a stale CSRF token is present. A request with
// neither Origin nor Referer (a CLI client) is allowed through and still needs the CSRF token.
func (s *Server) checkOrigin(r *http.Request) error {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return nil
	}
	if value := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); value == "cross-site" {
		return app.NewAuthError(app.AuthCodePermissionDenied, "cross-site requests are not accepted")
	}
	expected := s.requestOrigin(r)
	if origin := strings.TrimSuffix(strings.TrimSpace(r.Header.Get("Origin")), "/"); origin != "" {
		if !strings.EqualFold(origin, expected) {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the request origin is not accepted")
		}
		return nil
	}
	if referer := strings.TrimSpace(r.Header.Get("Referer")); referer != "" {
		parsed, err := url.Parse(referer)
		if err != nil {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the request origin is not accepted")
		}
		if !strings.EqualFold(parsed.Scheme+"://"+parsed.Host, expected) {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the request origin is not accepted")
		}
	}
	return nil
}

// requestOrigin is the origin a session is bound to.
func (s *Server) requestOrigin(r *http.Request) string {
	if s.cfg.PublicOrigin != "" {
		return s.cfg.PublicOrigin
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func normalizeOrigin(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", errors.New("origin must be http or https")
	}
	if parsed.Host == "" {
		return "", errors.New("origin must include a host")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("origin must be scheme and host only")
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}

func (s *Server) setCookie(w http.ResponseWriter, name, value, path string, maxAge time.Duration) {
	cookie := &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		HttpOnly: true,
		Secure:   s.cfg.SecureCookies,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(maxAge.Seconds()),
	}
	http.SetCookie(w, cookie)
}

func (s *Server) clearCookie(w http.ResponseWriter, name, path string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     path,
		HttpOnly: true,
		Secure:   s.cfg.SecureCookies,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0).UTC(),
	})
}

// --- domain to wire conversions ------------------------------------------------

func apiUser(user domain.User) generated.User {
	out := generated.User{
		ID:          generated.UserID(user.ID),
		Username:    user.Username,
		Role:        generated.UserRole(user.Role),
		Scopes:      make([]generated.ResourceScope, 0, len(user.Scopes)),
		Status:      generated.UserStatus(user.Status),
		MFAEnrolled: user.MFAEnrolled,
		CreatedAt:   user.CreatedAt,
		UpdatedAt:   user.UpdatedAt,
		LastLoginAt: user.LastLoginAt,
	}
	if user.DisplayName != "" {
		display := user.DisplayName
		out.DisplayName = &display
	}
	if user.Email != "" {
		email := user.Email
		out.Email = &email
	}
	for _, scope := range user.Scopes {
		item := generated.ResourceScope{ScopeType: generated.ScopeType(scope.Type)}
		if scope.ID != "" {
			id := scope.ID
			item.ScopeID = &id
		}
		out.Scopes = append(out.Scopes, item)
	}
	return out
}

func apiSession(session domain.Session, current bool) generated.SessionInfo {
	out := generated.SessionInfo{
		ID:                session.ID,
		CreatedAt:         session.CreatedAt,
		LastSeenAt:        session.LastSeenAt,
		IdleExpiresAt:     session.IdleExpiresAt,
		AbsoluteExpiresAt: session.AbsoluteExpiresAt,
		Current:           current,
	}
	if !session.MFAAt.IsZero() {
		out.MFAAt = &session.MFAAt
	}
	if session.UserAgent != "" {
		userAgent := session.UserAgent
		out.UserAgent = &userAgent
	}
	return out
}

func apiAuthSession(result app.SessionResult) generated.AuthSession {
	return generated.AuthSession{
		User:      apiUser(result.User),
		Session:   apiSession(result.Session, true),
		CsrfToken: result.CSRFToken,
	}
}

func apiPageInfo(page app.Page) generated.PageInfo {
	out := generated.PageInfo{HasMore: page.HasMore, Limit: generated.Limit(page.Limit)}
	if page.NextCursor != "" {
		cursor := generated.Cursor(page.NextCursor)
		out.NextCursor = &cursor
	}
	return out
}

// webHandler serves the built SPA and falls back to index.html for client routes.
func (s *Server) webHandler() http.Handler {
	fileServer := http.FileServer(http.Dir(s.cfg.WebDir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			problem(w, r, app.NewAuthError(app.AuthCodeNotFound, "the endpoint was not found"))
			return
		}
		cleaned := strings.TrimPrefix(r.URL.Path, "/")
		if cleaned != "" {
			// Clean a leading slash away before joining so a crafted "../" cannot escape the
			// configured Web directory while the existence check runs.
			info, err := os.Stat(filepath.Join(s.cfg.WebDir, filepath.Clean("/"+cleaned)))
			if err == nil && !info.IsDir() {
				w.Header().Set("Cache-Control", "public, max-age=300")
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		http.ServeFile(w, r, filepath.Join(s.cfg.WebDir, "index.html"))
	})
}

// clientIP returns the peer address. Forwarded headers are deliberately not consulted: a
// deployment behind a proxy configures the origin, but an untrusted header never decides identity
// or rate-limit scope.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func parseLimit(r *http.Request) int {
	value := r.URL.Query().Get("limit")
	if value == "" {
		return 0
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 {
		return 0
	}
	return parsed
}
