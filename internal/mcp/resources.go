package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Resources of the read-only surface.
//
// Resources are read-only by design (docs/MCP-2026-07-28.md): a stable identifier addresses
// one object, and a read never mutates it. URI identity follows the same rule as the REST
// path: `fleetops://nodes/{nodeId}` is the node's identity, so a retired node keeps its URI
// as a tombstone and the URI is never reused for a different node.
//
// Resources are also the place where "list filtering is not authorization" matters most: a
// client may hold a URI from an earlier response after a permission reduction, so every read
// re-authorizes and every read is re-checked by the application service.

// Resource URI scheme and authority.
//
// The scheme is `fleetops` rather than `file` or `http` on purpose: a resource URI must not
// look like a filesystem path or a remote fetch, because a client that renders URIs as links
// would otherwise turn a read-only surface into a way to probe a host.
const (
	resourceScheme    = "fleetops"
	resourceAuthority = "nodes"
	resourceMimeJSON  = "application/json"
)

// collectionURI is the URI of the node collection resource.
func collectionURI() string {
	return resourceScheme + "://" + resourceAuthority
}

// nodeURI is the stable URI of one node resource.
//
// The identifier is percent-escaped so a Node ID containing a reserved character cannot
// produce a URI that parses as a different resource.
func nodeURI(nodeID domain.NodeID) string {
	return collectionURI() + "/" + url.PathEscape(string(nodeID))
}

// parseNodeURI extracts the node identifier from a node resource URI.
//
// Parsing is strict: an unexpected scheme, authority, extra path segment or query is
// rejected rather than ignored, because a lenient parser is how one URI ends up addressing
// two objects.
func parseNodeURI(raw string) (domain.NodeID, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("resource URI is not a valid URI: %w", err)
	}
	if parsed.Scheme != resourceScheme {
		return "", fmt.Errorf("resource URI scheme must be %q", resourceScheme)
	}
	if parsed.Host != resourceAuthority {
		return "", fmt.Errorf("resource URI authority must be %q", resourceAuthority)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("resource URI must not carry a query or fragment")
	}
	// Userinfo is refused rather than ignored: `fleetops://someone@nodes/x` addresses the
	// same node as `fleetops://nodes/x`, so accepting it would let one resource be rendered
	// under two different-looking links.
	if parsed.User != nil {
		return "", fmt.Errorf("resource URI must not carry user information")
	}
	// Splitting the *escaped* path is what makes the round trip exact: decoded first, an
	// identifier containing a percent-escaped slash would look like two path segments and
	// one URI could address two different nodes.
	segments := strings.Split(strings.Trim(parsed.EscapedPath(), "/"), "/")
	if len(segments) != 1 || segments[0] == "" {
		return "", fmt.Errorf("resource URI must address exactly one node")
	}
	nodeID, err := url.PathUnescape(segments[0])
	if err != nil {
		return "", fmt.Errorf("resource URI node identifier is not valid: %w", err)
	}
	if nodeID == "" {
		return "", fmt.Errorf("resource URI node identifier must not be empty")
	}
	return domain.NodeID(nodeID), nil
}

// resourceDescriptor is one advertised resource before filtering.
type resourceDescriptor struct {
	URI         string
	Name        string
	Description string
	MimeType    string
	Action      Action
}

// resourceWireItem is one advertised resource.
type resourceWireItem struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// listResourcesResult is a `resources/list` result.
type listResourcesResult struct {
	ResultType string             `json:"resultType"`
	TTLMillis  int                `json:"ttlMs"`
	CacheScope string             `json:"cacheScope"`
	Resources  []resourceWireItem `json:"resources"`
}

// listResourceTemplatesResult is a `resources/templates/list` result.
type listResourceTemplatesResult struct {
	ResultType        string                 `json:"resultType"`
	TTLMillis         int                    `json:"ttlMs"`
	CacheScope        string                 `json:"cacheScope"`
	ResourceTemplates []resourceTemplateWire `json:"resourceTemplates"`
}

// resourceTemplateWire is one advertised resource template.
type resourceTemplateWire struct {
	URITemplate string `json:"uriTemplate"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// readResourceResult is a `resources/read` result.
type readResourceResult struct {
	ResultType string                 `json:"resultType"`
	TTLMillis  int                    `json:"ttlMs"`
	CacheScope string                 `json:"cacheScope"`
	Contents   []resourceContentsWire `json:"contents"`
}

// resourceContentsWire is one text resource content block.
type resourceContentsWire struct {
	URI      string `json:"uri"`
	MimeType string `json:"mimeType,omitempty"`
	Text     string `json:"text"`
}

// listResources returns the concrete resources this caller may read.
//
// Only the collection resource is concrete: individual nodes are discovered through the
// template, because enumerating every node as a resource would duplicate `tools/list`
// filtering into a second, larger list that a client would have to page through before it
// could do anything.
func (s *Server) listResources(ctx context.Context, actor app.Actor, params json.RawMessage) (any, *protocolFailure) {
	if failure := rejectCursor(params, "resources/list"); failure != nil {
		return nil, failure
	}
	decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: ActionListNodes})
	if err != nil {
		failure := internalFailure()
		return nil, failure
	}
	resources := make([]resourceWireItem, 0, 1)
	if decision.Allowed {
		resources = append(resources, resourceWireItem{
			URI:         collectionURI(),
			Name:        "nodes",
			Description: "The FleetOps node collection visible to this caller.",
			MimeType:    resourceMimeJSON,
		})
	}
	return listResourcesResult{
		ResultType: resultTypeComplete,
		TTLMillis:  listTTLMillis,
		CacheScope: cacheScopePrivate,
		Resources:  resources,
	}, nil
}

// listResourceTemplates returns the templates this caller may use.
//
// The node template is advertised only when the caller may read at least one node class.
// Advertising it unconditionally would tell a caller that a node resource exists, which is
// information about the fleet, not about the caller.
func (s *Server) listResourceTemplates(ctx context.Context, actor app.Actor, params json.RawMessage) (any, *protocolFailure) {
	if failure := rejectCursor(params, "resources/templates/list"); failure != nil {
		return nil, failure
	}
	decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: ActionReadNode})
	if err != nil {
		failure := internalFailure()
		return nil, failure
	}
	templates := make([]resourceTemplateWire, 0, 1)
	if decision.Allowed {
		templates = append(templates, resourceTemplateWire{
			URITemplate: collectionURI() + "/{nodeId}",
			Name:        "node",
			Description: "One node's lifecycle state and safe metadata.",
			MimeType:    resourceMimeJSON,
		})
	}
	return listResourceTemplatesResult{
		ResultType:        resultTypeComplete,
		TTLMillis:         listTTLMillis,
		CacheScope:        cacheScopePrivate,
		ResourceTemplates: templates,
	}, nil
}

// readResource reads one resource.
//
// An unreadable URI is a protocol-level `Invalid params`, matching the MCP contract for an
// unknown resource. A URI that exists but is not permitted for this caller is reported with
// the same code, so a caller cannot use the error to discover which node IDs exist.
func (s *Server) readResource(ctx context.Context, actor app.Actor, uri string) (any, *protocolFailure) {
	nodeID, err := parseNodeURI(uri)
	if err != nil {
		failure := unknownResource(uri, err.Error())
		return nil, failure
	}

	decision, err := s.authorizeNode(ctx, actor, nodeID, ActionReadNode)
	if err != nil {
		failure := internalFailure()
		return nil, failure
	}
	if !decision.Allowed {
		failure := unknownResource(uri, "resource is not available to this caller")
		return nil, failure
	}

	node, err := s.nodeService().GetNode(ctx, actor, nodeID)
	if err != nil {
		// A read failure for one resource is a resource-level error. It is reported as an
		// invalid resource rather than as an internal error so the message does not depend
		// on whether the node exists, which would be an enumeration oracle.
		failure := unknownResource(uri, "resource is not available to this caller")
		return nil, failure
	}

	body, err := json.Marshal(toNodeStatusView(node))
	if err != nil {
		failure := internalFailure()
		return nil, failure
	}
	if len(body) > maxResultBytes {
		failure := resourceTooLarge(uri)
		return nil, failure
	}
	return readResourceResult{
		ResultType: resultTypeComplete,
		TTLMillis:  listTTLMillis,
		CacheScope: cacheScopePrivate,
		Contents: []resourceContentsWire{{
			URI:      nodeURI(node.ID),
			MimeType: resourceMimeJSON,
			Text:     string(body),
		}},
	}, nil
}

// unknownResource builds the rejection for a resource that cannot be read by this caller.
func unknownResource(uri string, reason string) *protocolFailure {
	failure := invalidParams(fmt.Sprintf("resource %q is not available", uri))
	failure.err.Data.InvalidParams = []generated.InvalidParam{{
		Name:     "uri",
		Code:     "unsupported_value",
		Expected: ptr(reason),
	}}
	return failure
}

// resourceTooLarge builds the rejection for a resource whose body exceeds the limit.
func resourceTooLarge(uri string) *protocolFailure {
	detail := fmt.Sprintf("resource %q exceeds the documented response size limit", uri)
	problem := newProblem(contract.ErrorCodePayloadTooLarge, 413, detail)
	problem.Recovery = ptr("fix_request")
	return &protocolFailure{
		status: 413,
		err: RPCError{
			Code:    codeInvalidParams,
			Message: detail,
			Data:    problem,
		},
	}
}

// rejectCursor refuses a pagination cursor on a list that returns one page.
//
// The alternative — accepting a cursor and ignoring it — would make a client believe it had
// paged through a catalogue when it had only ever seen the first page.
func rejectCursor(params json.RawMessage, method string) *protocolFailure {
	if len(params) == 0 {
		return nil
	}
	var pagination struct {
		Cursor *string `json:"cursor"`
	}
	if err := json.Unmarshal(params, &pagination); err != nil {
		failure := invalidParams("params are not a valid pagination request")
		return failure
	}
	if pagination.Cursor != nil && *pagination.Cursor != "" {
		failure := invalidParams(method + " returns a single page and does not accept a cursor")
		return failure
	}
	return nil
}
