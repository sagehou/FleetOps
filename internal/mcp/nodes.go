package mcp

import (
	"context"
	"errors"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// This file is the single place where the read-only surface turns an application service
// answer into a wire value. Tools and resources both call it, which is what keeps a tool
// result and the REST body describing the same node from drifting apart.

// Limits that bound a single response.
//
// The values are deliberately lower than the REST defaults: an MCP client feeds results
// into a model context, so a 200-item page of nodes is a cost, not a feature. `limit` is
// clamped rather than rejected, and the clamped value is reported so a caller can see it
// was applied.
const (
	// defaultPageLimit is the page size when the caller asks for none.
	defaultPageLimit = 20
	// maxPageLimit is the largest page this surface will return.
	maxPageLimit = 50
	// maxResultBytes bounds any serialized tool result. A page that would exceed it is
	// returned as a stable `payload_too_large` result instead of a truncated document,
	// because a truncated list is indistinguishable from a complete one.
	maxResultBytes = 96 * 1024
)

// NodeView is the node projection this surface returns.
//
// It is a strict subset of the contract `Node`: stable identity, lifecycle state and
// operator metadata only. Agent-reported fields that could carry host detail (platform,
// machine identifier hash, clock offset) are included only as safe summaries, and no field
// ever carries a secret, a key, a token or an environment value.
type NodeView struct {
	ID       domain.NodeID       `json:"id"`
	Name     string              `json:"display_name"`
	Hostname *string             `json:"hostname,omitempty"`
	Status   domain.NodeStatus   `json:"status"`
	GroupID  *domain.NodeGroupID `json:"node_group_id,omitempty"`
	Tags     []string            `json:"tags"`
	// AgentRegistered tells a caller whether the node can be queried for live state at all.
	AgentRegistered bool       `json:"agent_registered"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
	RetiredAt       *time.Time `json:"retired_at,omitempty"`
}

// Why `last_heartbeat_at` is absent.
//
// The contract's REST `Node` carries `last_heartbeat_at`, but `domain.Node` does not track a
// heartbeat instant and nothing in `internal/app` exposes one: heartbeat acceptance belongs
// to #10. Declaring the field here would ship a member that is always omitted, which a client
// reads as "this node has never reported" — a wrong fact, and a worse failure than a missing
// field. The field lands together with its data source; until then the gap is recorded in
// docs/MCP-READONLY.md so a reviewer sees a decision rather than an oversight.

// PageView is the pagination envelope returned with every list.
type PageView struct {
	NextCursor *string `json:"next_cursor,omitempty"`
	HasMore    bool    `json:"has_more"`
	Limit      int     `json:"limit"`
}

// NodeListView is one page of nodes.
type NodeListView struct {
	Items []NodeView `json:"items"`
	Page  PageView   `json:"page"`
}

// NodeStatusView is the detail projection for one node.
type NodeStatusView struct {
	NodeView
	// Platform carries only the reported OS family, version, kernel and architecture.
	Platform *PlatformView `json:"platform,omitempty"`
	// Clock holds clock-trust metadata. A low-confidence clock is reported as such rather
	// than being silently promoted to trusted time.
	Clock *ClockView `json:"clock_sync,omitempty"`
}

// PlatformView is the safe platform summary of a node.
type PlatformView struct {
	OS           *string `json:"os,omitempty"`
	OSVersion    *string `json:"os_version,omitempty"`
	Kernel       *string `json:"kernel,omitempty"`
	Architecture *string `json:"architecture,omitempty"`
}

// ClockView is the clock-trust summary of a node.
type ClockView struct {
	Synchronized  bool     `json:"synchronized"`
	OffsetSeconds *float64 `json:"offset_seconds,omitempty"`
	Confidence    string   `json:"confidence"`
}

// Tool names are stable machine identifiers and are never localized or renamed inside v1.
const (
	// ToolListNodes lists the nodes the caller may read.
	ToolListNodes = "fleetops_list_nodes"
	// ToolGetNodeStatus returns one node's lifecycle state and safe metadata.
	ToolGetNodeStatus = "fleetops_get_node_status"
	// ToolGetNodeMetrics returns one node's recent metric history.
	ToolGetNodeMetrics = "fleetops_get_node_metrics"
)

// allowedNodeStatusFilters is the filter vocabulary of the list tool.
//
// It is the contract `NodeStatus` enum, so a status the product does not model can never be
// requested and no free-form query language becomes an injection surface.
var allowedNodeStatusFilters = contract.NodeStatusValues

// nodeLister is the read path into the application service.
//
// It is an interface rather than app.NodeService directly so a test can prove a negative
// authorization path without a database, while production wiring still passes the real
// service. The service authorizes; this interface only narrows what is reachable.
type nodeLister interface {
	ListNodes(ctx context.Context, actor app.Actor, filter app.NodeFilter, page app.PageRequest) (app.ListResult[domain.Node], error)
	GetNode(ctx context.Context, actor app.Actor, id domain.NodeID) (domain.Node, error)
}

// nodeService returns the read path of the configured application services.
func (s *Server) nodeService() nodeLister { return s.services.Nodes }

// newPageRequest clamps a caller-supplied limit into the documented range.
//
// Clamping is reported back through PageView.Limit so a caller that asked for 500 sees what
// it actually received instead of assuming the whole fleet fits in one page.
func newPageRequest(limit int, cursor string) app.PageRequest {
	if limit <= 0 {
		limit = defaultPageLimit
	}
	if limit > maxPageLimit {
		limit = maxPageLimit
	}
	return app.PageRequest{Cursor: cursor, Limit: limit}
}

// toPageView renders the application pagination metadata.
func toPageView(page app.Page) PageView {
	view := PageView{HasMore: page.HasMore, Limit: page.Limit}
	if page.NextCursor != "" {
		view.NextCursor = ptr(page.NextCursor)
	}
	return view
}

// toNodeView projects a domain node onto the wire subset.
//
// Fields the domain does not track (a dedicated display name vs hostname distinction) map
// straight across; nothing is derived here, because a derived display value would be a
// second source of truth for what a node is called.
func toNodeView(node domain.Node) NodeView {
	view := NodeView{
		ID:              node.ID,
		Name:            node.DisplayName,
		Status:          node.Status(),
		Tags:            append([]string{}, node.Tags...),
		AgentRegistered: node.AgentRegistered,
		CreatedAt:       node.CreatedAt,
		UpdatedAt:       node.UpdatedAt,
		RetiredAt:       node.RetiredAt,
	}
	if node.Hostname != "" {
		view.Hostname = ptr(node.Hostname)
	}
	view.GroupID = node.NodeGroupID
	return view
}

// toNodeStatusView projects the node plus its safe reported detail.
func toNodeStatusView(node domain.Node) NodeStatusView {
	view := NodeStatusView{NodeView: toNodeView(node)}
	if node.Platform.OS != "" || node.Platform.OSVersion != "" || node.Platform.Kernel != "" || node.Platform.Architecture != "" {
		platform := PlatformView{Architecture: optionalString(node.Platform.Architecture)}
		platform.OS = optionalString(node.Platform.OS)
		platform.OSVersion = optionalString(node.Platform.OSVersion)
		platform.Kernel = optionalString(node.Platform.Kernel)
		view.Platform = &platform
	}
	if node.ClockSync.Confidence != "" {
		clock := ClockView{
			Synchronized: node.ClockSync.Synchronized,
			Confidence:   node.ClockSync.Confidence,
		}
		if node.ClockSync.OffsetSeconds != 0 {
			clock.OffsetSeconds = ptr(node.ClockSync.OffsetSeconds)
		}
		view.Clock = &clock
	}
	return view
}

// optionalString maps an empty string to an absent field so an unreported value is never
// rendered as an empty one.
func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return ptr(value)
}

// authorizedNodes returns the nodes the caller may actually read, after both layers agree.
//
// The application service already filters by resource scope; this pass asks the Authorizer
// per returned node because the two layers answer different questions: the service answers
// "may this principal read this node", the Authorizer answers "should this surface show
// this node to this Agent". A node is returned only when both say yes, so a coarse or
// mistaken application filter can never widen visibility here.
func (s *Server) authorizedNodes(ctx context.Context, actor app.Actor, nodes []domain.Node) ([]domain.Node, error) {
	visible := make([]domain.Node, 0, len(nodes))
	for _, node := range nodes {
		decision, err := s.authorizeNode(ctx, actor, node.ID, node.NodeGroupID, ActionReadNode)
		if err != nil {
			return nil, err
		}
		if decision.Allowed {
			visible = append(visible, node)
		}
	}
	return visible, nil
}

// authorizeNode asks the Authorizer about one node. A list pass already has the node's direct
// group; a directly addressed node has no group in the target, so the authorizer falls back to
// the node-id scope and the application service still authorizes the node with its group.
func (s *Server) authorizeNode(ctx context.Context, actor app.Actor, nodeID domain.NodeID, groupID *domain.NodeGroupID, action Action) (Decision, error) {
	target := Target{NodeID: ptr(nodeID), NodeGroupID: groupID, Action: action}
	decision, err := s.authorizer.Authorize(ctx, actor, target)
	if err != nil {
		// A decision that could not be made is a denial, and it is reported as an internal
		// failure rather than as an empty list: an empty list would look like "no nodes",
		// which is a materially different answer for an operator.
		return deny("authorizer_error"), err
	}
	if !decision.Allowed {
		if decision.Reason == "" {
			decision.Reason = "not_granted"
		}
		return decision, nil
	}
	return decision, nil
}

// nodeFilterSet is the validated filter of the list tool.
type nodeFilterSet struct {
	Filter app.NodeFilter
}

// parseNodeFilters validates the tool's filter arguments.
//
// Every value is checked against the contract vocabulary; an unknown status fails the call
// instead of being ignored, because silently dropping a filter makes a caller believe it
// narrowed a result it did not.
func parseNodeFilters(arguments map[string]any) (nodeFilterSet, error) {
	set := nodeFilterSet{}
	if raw, ok := arguments["status"]; ok && raw != nil {
		statuses, err := statusList(raw)
		if err != nil {
			return nodeFilterSet{}, err
		}
		set.Filter.Statuses = statuses
	}
	if raw, ok := arguments["node_group_id"]; ok && raw != nil {
		groupID, err := stringValue("node_group_id", raw)
		if err != nil {
			return nodeFilterSet{}, err
		}
		set.Filter.NodeGroupID = ptr(groupID)
	}
	if raw, ok := arguments["query"]; ok && raw != nil {
		query, err := stringValue("query", raw)
		if err != nil {
			return nodeFilterSet{}, err
		}
		set.Filter.Query = query
	}
	return set, nil
}

// statusList converts the filter argument into declared node statuses.
func statusList(raw any) ([]domain.NodeStatus, error) {
	values, ok := raw.([]any)
	if !ok {
		return nil, errors.New("status must be an array of declared node statuses")
	}
	if len(values) > len(allowedNodeStatusFilters) {
		return nil, errors.New("status carries more values than the node lifecycle declares")
	}
	statuses := make([]domain.NodeStatus, 0, len(values))
	for _, value := range values {
		text, err := stringValue("status", value)
		if err != nil {
			return nil, err
		}
		status, err := contract.ParseNodeStatus(text)
		if err != nil {
			return nil, errors.New("status contains an undeclared node status: " + text)
		}
		statuses = append(statuses, status)
	}
	return statuses, nil
}

// stringValue requires a JSON string argument.
func stringValue(name string, raw any) (string, error) {
	text, ok := raw.(string)
	if !ok {
		return "", errors.New(name + " must be a string")
	}
	return text, nil
}

// numberValue requires a JSON number argument.
func numberValue(name string, raw any) (int, error) {
	switch value := raw.(type) {
	case float64:
		return int(value), nil
	case int:
		return value, nil
	default:
		return 0, errors.New(name + " must be a number")
	}
}

// newDependencyProblem builds the result for a capability whose data source is not wired.
//
// It is reported as a tool result error, not a protocol error: the tool exists and the call
// was authorized, the underlying dependency is simply not available in this deployment.
func newDependencyProblem(missing string) *generated.Problem {
	problem := newProblem(contract.ErrorCodeDependencyUnavailable, 503, "")
	problem.Detail = ptr(missing + " is not wired in this deployment yet")
	problem.Retryable = ptr(false)
	problem.Recovery = ptr("contact_owner")
	return problem
}
