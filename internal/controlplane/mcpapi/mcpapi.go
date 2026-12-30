// Package mcpapi assembles the Control Plane's MCP surface.
//
// It is the one place that knows about both halves of Issue #34: the stateless core from
// internal/mcp, the isolated 2025-11-25 compatibility adapter and the HTTP transport from
// internal/controlplane/mcphttp. It also connects the #36 task event source to the listen
// channel. Keeping the assembly here means the transport owns no policy decision and the core
// owns no HTTP state.
package mcpapi

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/mcpcompat"
	"github.com/sagehou/FleetOps/internal/controlplane/mcphttp"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// Config wires the MCP surface into the Control Plane.
type Config struct {
	// Nodes is the application service every node tool and resource reads through. It is
	// required: the surface has no direct storage access.
	Nodes app.NodeService
	// Tasks is the durable Task Engine the Tasks extension and the fallback task tools use.
	// Nil leaves the extension unadvertised and the fallback tools hidden.
	Tasks app.TaskService
	// Telemetry is the collected-resource read path for the node inventory resource.
	Telemetry app.TelemetryService
	// Metrics supplies bounded raw observations for both protocol revisions.
	Metrics mcp.NodeMetricsReader
	// MetricGroups resolves direct group grants for individual metric requests.
	MetricGroups mcp.MetricGroupAccess
	// ResourceGraph is the authorized Resource Graph read path.
	ResourceGraph app.ResourceGraphService
	// Policies is the collection-policy read path.
	Policies app.PolicyService
	// Drift is the configuration-drift read path.
	Drift app.DriftService
	// Logs is the bounded log query path.
	Logs app.LogService
	// Plans is the Dry Run plan read path.
	Plans app.PlanService
	// TaskEvents publishes post-commit task changes to the listen streams.
	TaskEvents *tasks.Broker
	// Operations executes the controlled-operation pipeline. Nil leaves those tools failing
	// closed with dependency_unavailable rather than bypassing the plan pipeline.
	Operations app.OperationService
	// Skills is the instance-level Skill guidance surface. Nil keeps the Skill tools hidden;
	// MCP remains fully usable without it.
	Skills app.SkillService
	// Exports is the MCP evidence-export surface (#48). Nil hides every export tool.
	Exports app.EvidenceExportService
	// Sessions authenticates a browser session cookie.
	Sessions mcphttp.SessionAuthenticator
	// AgentAuth authenticates a signed Agent request.
	AgentAuth mcphttp.AgentAuthenticator
	// BearerAuth authenticates a static token or OAuth access token.
	BearerAuth mcphttp.BearerAuthenticator
	// RateLimiter enforces the instance and per-principal quotas. Nil leaves the server on
	// the documented unlimited placeholder; the production binary always supplies one.
	RateLimiter mcp.RateLimiter
	// Denials records a redacted audit event when the MCP authorizer refuses a call.
	Denials app.DenialRecorder
	// Info is the server identity build version reported by discovery.
	Info mcp.ServerInfo
	// PublicOrigin is the browser-visible origin, forwarded from the Control Plane flag.
	PublicOrigin string
	// AllowedOrigins and AllowedHosts extend the transport's Origin/Host allowlists.
	AllowedOrigins []string
	AllowedHosts   []string
	// MaxBodyBytes bounds one MCP request body.
	MaxBodyBytes int64
	// Listen bounds and feeds the subscriptions/listen response streams.
	Listen mcphttp.ListenConfig
	// AgentStatus reports whether an Agent identity is still active. The transport
	// consults it on each listen keep-alive so revocation ends the stream.
	AgentStatus mcphttp.AgentStatus
	// AgentRefresh re-reads an Agent's current grants and scopes for open listen streams.
	// It takes precedence over AgentStatus.
	AgentRefresh mcphttp.AgentRefresh
	// Logger receives operational lines. It never receives a credential or a body.
	Logger *slog.Logger
}

// New builds the MCP endpoint the Control Plane mounts.
func New(cfg Config) (*mcphttp.Handler, error) {
	if cfg.Nodes == nil {
		return nil, errors.New("mcpapi: a NodeService is required")
	}
	info := cfg.Info
	if info.Name == "" {
		info.Name = "fleetops"
	}
	if info.Version == "" {
		info.Version = "dev"
	}
	core, err := mcp.NewServer(mcp.Config{
		Services: app.Services{
			Nodes:           cfg.Nodes,
			Tasks:           cfg.Tasks,
			Operations:      cfg.Operations,
			Telemetry:       cfg.Telemetry,
			ResourceGraph:   cfg.ResourceGraph,
			Policies:        cfg.Policies,
			Drift:           cfg.Drift,
			Logs:            cfg.Logs,
			Plans:           cfg.Plans,
			Skills:          cfg.Skills,
			EvidenceExports: cfg.Exports,
		},
		Metrics:     cfg.Metrics,
		Authorizer:  &mcp.PermissionAuthorizer{Denials: cfg.Denials, MetricGroups: cfg.MetricGroups},
		RateLimiter: cfg.RateLimiter,
		Denials:     cfg.Denials,
		Info:        info,
	})
	if err != nil {
		return nil, fmt.Errorf("mcpapi: build MCP core: %w", err)
	}
	compatibility, err := mcpcompat.New(mcpcompat.Config{
		Core:        core,
		Info:        info,
		RateLimiter: cfg.RateLimiter,
	})
	if err != nil {
		return nil, fmt.Errorf("mcpapi: build 2025-11-25 compatibility adapter: %w", err)
	}
	listen := cfg.Listen
	if listen.Source == nil && cfg.Tasks != nil && cfg.TaskEvents != nil {
		listen.Source = &TaskListenSource{
			Broker: cfg.TaskEvents,
			Tasks:  cfg.Tasks,
			Logger: cfg.Logger,
		}
	}
	handler, err := mcphttp.New(mcphttp.Config{
		Core:           core,
		Compatibility:  compatibility,
		Sessions:       cfg.Sessions,
		AgentAuth:      cfg.AgentAuth,
		BearerAuth:     cfg.BearerAuth,
		PublicOrigin:   cfg.PublicOrigin,
		AllowedOrigins: cfg.AllowedOrigins,
		AllowedHosts:   cfg.AllowedHosts,
		MaxBodyBytes:   cfg.MaxBodyBytes,
		Listen:         listen,
		AgentStatus:    cfg.AgentStatus,
		AgentRefresh:   cfg.AgentRefresh,
		Logger:         cfg.Logger,
	})
	if err != nil {
		return nil, fmt.Errorf("mcpapi: build MCP transport: %w", err)
	}
	return handler, nil
}
