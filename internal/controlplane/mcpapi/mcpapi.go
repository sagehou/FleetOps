// Package mcpapi assembles the Control Plane's MCP surface.
//
// It is the one place that knows about both halves of Issue #34: the stateless read-only core
// from internal/mcp, the isolated 2025-11-25 compatibility adapter and the HTTP transport
// from internal/controlplane/mcphttp. Keeping the assembly here means the transport owns no
// policy decision and the core owns no HTTP state.
package mcpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/mcpcompat"
	"github.com/sagehou/FleetOps/internal/controlplane/mcphttp"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// Config wires the MCP surface into the Control Plane.
type Config struct {
	// Nodes is the application service every tool and resource reads through. It is
	// required: the surface has no direct storage access.
	Nodes app.NodeService
	// Sessions authenticates a browser session cookie.
	Sessions mcphttp.SessionAuthenticator
	// AgentAuth authenticates a signed Agent request.
	AgentAuth mcphttp.AgentAuthenticator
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
		Services:   app.Services{Nodes: cfg.Nodes},
		Authorizer: Authorizer{},
		Info:       info,
	})
	if err != nil {
		return nil, fmt.Errorf("mcpapi: build MCP core: %w", err)
	}
	compatibility, err := mcpcompat.New(mcpcompat.Config{Core: core, Info: info})
	if err != nil {
		return nil, fmt.Errorf("mcpapi: build 2025-11-25 compatibility adapter: %w", err)
	}
	handler, err := mcphttp.New(mcphttp.Config{
		Core:           core,
		Compatibility:  compatibility,
		Sessions:       cfg.Sessions,
		AgentAuth:      cfg.AgentAuth,
		PublicOrigin:   cfg.PublicOrigin,
		AllowedOrigins: cfg.AllowedOrigins,
		AllowedHosts:   cfg.AllowedHosts,
		MaxBodyBytes:   cfg.MaxBodyBytes,
		Listen:         cfg.Listen,
		AgentStatus:    cfg.AgentStatus,
		Logger:         cfg.Logger,
	})
	if err != nil {
		return nil, fmt.Errorf("mcpapi: build MCP transport: %w", err)
	}
	return handler, nil
}

// Authorizer is the baseline decision point for the read-only surface.
//
// It is a thin projection of the existing identity model, not a second policy engine: it
// reads the actor's baseline role permissions and resource scopes, and an allow only means
// "continue to the application service", which authorizes the node again. A denial is final.
//
// Issue #31 replaces this with the full RBAC decision point behind the same mcp.Authorizer
// port. No role name appears here: the checks ask for the stated capability
// (fleet.read) and the actor's scopes, so the replacement changes one constructor argument
// rather than every tool.
type Authorizer struct{}

var _ mcp.Authorizer = Authorizer{}

// Authorize decides one visibility or pre-check question.
func (Authorizer) Authorize(_ context.Context, actor app.Actor, target mcp.Target) (mcp.Decision, error) {
	if actor.Principal.ID == "" {
		return denied("unauthenticated"), nil
	}
	switch target.Action {
	case mcp.ActionListNodes:
		if mayReadFleet(actor) {
			return allowed(), nil
		}
		return denied("scope_not_granted"), nil
	case mcp.ActionReadNode:
		if target.NodeID == nil {
			// A caller that may read at least one node class may see the template and the
			// catalogue entry. This is visibility, not a grant: every concrete read is
			// checked again.
			if mayReadFleet(actor) {
				return allowed(), nil
			}
			return denied("scope_not_granted"), nil
		}
		if mayReadNode(actor, *target.NodeID) {
			return allowed(), nil
		}
		return denied("scope_not_granted"), nil
	case mcp.ActionReadNodeMetrics:
		// Metrics are a separate capability from node health, so a caller that may see a
		// node is not automatically allowed to read its telemetry. #31 owns the full RBAC
		// matrix; the baseline permission is the seam it replaces.
		if !actor.Can(domain.PermissionFleetMetricsRead) {
			return denied("metrics_not_granted"), nil
		}
		if target.NodeID == nil {
			if mayReadFleet(actor) {
				return allowed(), nil
			}
			return denied("scope_not_granted"), nil
		}
		if mayReadNode(actor, *target.NodeID) {
			return allowed(), nil
		}
		return denied("scope_not_granted"), nil
	default:
		return denied("unsupported_action"), nil
	}
}

// allowed is the "continue to the application service" decision.
func allowed() mcp.Decision { return mcp.Decision{Allowed: true} }

// denied is the final negative decision.
func denied(reason string) mcp.Decision { return mcp.Decision{Allowed: false, Reason: reason} }

// mayReadFleet reports whether the caller can see any fleet resource at all.
func mayReadFleet(actor app.Actor) bool {
	if actor.Can(domain.PermissionFleetRead) {
		return true
	}
	// An Agent has no human role, so the permission check above cannot answer for it. Its
	// effective scope is still an authorization input, and the application service applies
	// the owning-user ceiling when it re-checks the node.
	for _, scope := range actor.Scopes {
		switch scope.Type {
		case contract.ScopeTypeInstance, contract.ScopeTypeNode, contract.ScopeTypeNodeGroup:
			return true
		default:
		}
	}
	return false
}

// mayReadNode reports whether one node may be read.
func mayReadNode(actor app.Actor, id domain.NodeID) bool {
	for _, scope := range actor.Scopes {
		switch scope.Type {
		case contract.ScopeTypeInstance:
			return true
		case contract.ScopeTypeNode:
			if scope.ID == id {
				return true
			}
		case contract.ScopeTypeNodeGroup:
			// Group membership is an application-service decision; the authorizer has no
			// data access. Allowing the call here only continues to the service, which
			// resolves the group and authorizes the node itself.
			return true
		default:
		}
	}
	return false
}
