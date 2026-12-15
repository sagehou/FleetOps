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

// Resources of the FleetOps MCP surface.
//
// Resources are read-only by design (docs/MCP-2026-07-28.md): a stable identifier addresses
// one object, and a read never mutates it. URI identity follows the same rule as the REST
// path: a display name is metadata, and a retired object keeps its URI as a tombstone rather
// than being redirected to a successor.
//
// Resources are also the place where "list filtering is not authorization" matters most: a
// client may hold a URI from an earlier response after a permission reduction, so every read
// re-authorizes and every read is re-checked by the application service. The bounded read
// cache in freshness.go is keyed by the caller's grants for the same reason.

// Resource URI scheme. The scheme is `fleetops` rather than `file` or `http` on purpose: a
// resource URI must not look like a filesystem path or a remote fetch, because a client that
// renders URIs as links would otherwise turn a read-only surface into a way to probe a host.
const (
	resourceScheme = "fleetops"

	resourceAuthorityNodes    = "nodes"
	resourceAuthorityTasks    = "tasks"
	resourceAuthorityPolicies = "policies"
	resourceAuthorityPlans    = "plans"
	resourceAuthorityExports  = "exports"

	// Node-scoped sub-resources. They are path segments, not query parameters, so a URI
	// remains one identity: a query string would let two spellings address the same object.
	resourceSubResources     = "resources"
	resourceSubRelationships = "relationships"
	resourceSubDrift         = "drift"
	resourceSubUnits         = "units"
	resourceSubContainers    = "containers"

	resourceMimeJSON = "application/json"
)

// collectionURI is the URI of the node collection resource.
func collectionURI() string {
	return resourceScheme + "://" + resourceAuthorityNodes
}

// taskURI is the stable URI of one durable task resource.
func taskURI(taskID domain.TaskID) string {
	return resourceScheme + "://" + resourceAuthorityTasks + "/" + url.PathEscape(taskID)
}

// nodeURI is the stable URI of one node resource.
//
// The identifier is percent-escaped so a Node ID containing a reserved character cannot
// produce a URI that parses as a different resource.
func nodeURI(nodeID domain.NodeID) string {
	return collectionURI() + "/" + url.PathEscape(nodeID)
}

// resourceKind identifies the authority a resource URI addresses.
type resourceKind string

const (
	resourceKindNodes  resourceKind = resourceAuthorityNodes
	resourceKindTask   resourceKind = resourceAuthorityTasks
	resourceKindPolicy resourceKind = resourceAuthorityPolicies
	resourceKindPlan   resourceKind = resourceAuthorityPlans
	resourceKindExport resourceKind = resourceAuthorityExports
)

// resourceRef is what a resource URI addresses.
//
// Exactly one shape is produced. The zero NodeID with resourceKindNodes is the node
// collection; every other case names an object or a node-scoped sub-resource.
type resourceRef struct {
	Kind   resourceKind
	NodeID domain.NodeID
	// Sub is one of the node-scoped sub-resource segments, empty for a node itself.
	Sub string
	// ID is the task, policy or plan identity for the non-node authorities, or the stable
	// Resource identity for a unit/container sub-resource.
	ID string
}

// isCollection reports whether the reference addresses the node collection.
func (r resourceRef) isCollection() bool {
	return r.Kind == resourceKindNodes && r.NodeID == "" && r.Sub == ""
}

// canonicalURI renders the canonical URI of the reference.
//
// Every accepted spelling normalizes to this one, so a result always echoes the identity a
// client can re-read rather than the string it happened to send.
func (r resourceRef) canonicalURI() string {
	switch r.Kind {
	case resourceKindTask:
		return resourceScheme + "://" + resourceAuthorityTasks + "/" + url.PathEscape(r.ID)
	case resourceKindPolicy:
		return resourceScheme + "://" + resourceAuthorityPolicies + "/" + url.PathEscape(r.ID)
	case resourceKindPlan:
		return resourceScheme + "://" + resourceAuthorityPlans + "/" + url.PathEscape(r.ID)
	case resourceKindExport:
		return resourceScheme + "://" + resourceAuthorityExports + "/" + url.PathEscape(r.ID) + "/package"
	default:
		base := nodeURI(r.NodeID)
		if r.NodeID == "" {
			base = collectionURI()
		}
		if r.Sub == "" {
			return base
		}
		if r.ID != "" {
			return base + "/" + r.Sub + "/" + url.PathEscape(r.ID)
		}
		return base + "/" + r.Sub
	}
}

// class returns the documented cache window and timeout class.
func (r resourceRef) class() resourceClass {
	switch {
	case r.Kind == resourceKindNodes && r.NodeID == "":
		return resourceClassAsset
	case r.Kind == resourceKindNodes && r.Sub == "":
		return resourceClassStatus
	case r.Kind == resourceKindNodes && (r.Sub == resourceSubRelationships || r.Sub == resourceSubDrift):
		return resourceClassComplex
	case r.Kind == resourceKindNodes:
		return resourceClassAsset
	default:
		return resourceClassStatus
	}
}

// parseResourceURI resolves a resource URI to its reference.
//
// Parsing is strict: an unexpected scheme, authority, extra path segment, query, fragment or
// userinfo is rejected rather than ignored, because a lenient parser is how one URI ends up
// addressing two objects.
func parseResourceURI(raw string) (resourceRef, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return resourceRef{}, fmt.Errorf("resource URI is not a valid URI: %w", err)
	}
	if parsed.Scheme != resourceScheme {
		return resourceRef{}, fmt.Errorf("resource URI scheme must be %q", resourceScheme)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return resourceRef{}, fmt.Errorf("resource URI must not carry a query or fragment")
	}
	// Userinfo is refused rather than ignored: `fleetops://someone@nodes/x` addresses the
	// same node as `fleetops://nodes/x`, so accepting it would let one resource be rendered
	// under two different-looking links.
	if parsed.User != nil {
		return resourceRef{}, fmt.Errorf("resource URI must not carry user information")
	}
	authority := parsed.Host
	if authority != resourceAuthorityNodes && authority != resourceAuthorityTasks &&
		authority != resourceAuthorityPolicies && authority != resourceAuthorityPlans &&
		authority != resourceAuthorityExports {
		return resourceRef{}, fmt.Errorf("resource URI authority is not declared")
	}

	// Splitting the *escaped* path is what makes the round trip exact: decoded first, an
	// identifier containing a percent-escaped slash would look like two path segments and
	// one URI could address two different nodes.
	trimmed := strings.Trim(parsed.EscapedPath(), "/")
	segments := []string{}
	if trimmed != "" {
		segments = strings.Split(trimmed, "/")
	}
	for index, segment := range segments {
		decoded, err := url.PathUnescape(segment)
		if err != nil {
			return resourceRef{}, fmt.Errorf("resource URI segment is not valid: %w", err)
		}
		if decoded == "" {
			return resourceRef{}, fmt.Errorf("resource URI segment must not be empty")
		}
		if len(decoded) > 256 {
			return resourceRef{}, fmt.Errorf("resource URI segment exceeds 256 characters")
		}
		segments[index] = decoded
	}

	switch authority {
	case resourceAuthorityNodes:
		ref := resourceRef{Kind: resourceKindNodes}
		switch len(segments) {
		case 0:
			return ref, nil
		case 1:
			ref.NodeID = segments[0]
			return ref, nil
		case 2:
			if segments[1] != resourceSubResources && segments[1] != resourceSubRelationships && segments[1] != resourceSubDrift {
				return resourceRef{}, fmt.Errorf("resource URI does not address a declared node sub-resource")
			}
			ref.NodeID = segments[0]
			ref.Sub = segments[1]
			return ref, nil
		case 3:
			if segments[1] != resourceSubUnits && segments[1] != resourceSubContainers {
				return resourceRef{}, fmt.Errorf("resource URI does not address a declared node resource kind")
			}
			ref.NodeID = segments[0]
			ref.Sub = segments[1]
			ref.ID = segments[2]
			return ref, nil
		default:
			return resourceRef{}, fmt.Errorf("resource URI addresses the collection, one node or one node sub-resource")
		}
	case resourceAuthorityTasks:
		if len(segments) != 1 {
			return resourceRef{}, fmt.Errorf("task resource URI must name exactly one task")
		}
		return resourceRef{Kind: resourceKindTask, ID: segments[0]}, nil
	case resourceAuthorityPolicies:
		if len(segments) != 1 {
			return resourceRef{}, fmt.Errorf("policy resource URI must name exactly one policy")
		}
		return resourceRef{Kind: resourceKindPolicy, ID: segments[0]}, nil
	case resourceAuthorityExports:
		if len(segments) != 2 || segments[1] != "package" {
			return resourceRef{}, fmt.Errorf("export resource URI must name one export and its package")
		}
		return resourceRef{Kind: resourceKindExport, ID: segments[0]}, nil
	default:
		if len(segments) != 1 {
			return resourceRef{}, fmt.Errorf("plan resource URI must name exactly one plan")
		}
		return resourceRef{Kind: resourceKindPlan, ID: segments[0]}, nil
	}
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
	Text     string `json:"text,omitempty"`
	// Blob is the base64 form MCP uses for binary resource contents. A text resource uses Text;
	// an export package uses Blob when it is inside the configured MCP resource threshold.
	Blob string `json:"blob,omitempty"`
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

// resourceTemplate is one catalogue entry plus the capability gate that makes it visible.
type resourceTemplate struct {
	Template resourceTemplateWire
	Action   Action
	// Available reports whether the deployment wired the service that serves the template
	// and, for a human-only discovery read, whether the caller is a human principal.
	Available func(s *Server, actor app.Actor) bool
}

// resourceTemplates is the declared template catalogue.
func resourceTemplates() []resourceTemplate {
	return []resourceTemplate{
		{
			Template: resourceTemplateWire{
				URITemplate: collectionURI() + "/{nodeId}",
				Name:        "node",
				Description: "One node's lifecycle state and safe metadata.",
				MimeType:    resourceMimeJSON,
			},
			Action: ActionReadNode,
		},
		{
			Template: resourceTemplateWire{
				URITemplate: collectionURI() + "/{nodeId}/" + resourceSubResources,
				Name:        "node_resources",
				Description: "Collected systemd units, containers and Compose resources of one node.",
				MimeType:    resourceMimeJSON,
			},
			Action: ActionListResources,
			Available: func(s *Server, actor app.Actor) bool {
				return s.services.Telemetry != nil && !actor.Principal.IsAgent()
			},
		},
		{
			Template: resourceTemplateWire{
				URITemplate: collectionURI() + "/{nodeId}/" + resourceSubUnits + "/{unit}",
				Name:        "node_unit",
				Description: "One systemd unit addressed by its stable Resource identity.",
				MimeType:    resourceMimeJSON,
			},
			Action: ActionListResources,
			Available: func(s *Server, actor app.Actor) bool {
				return s.services.Telemetry != nil && !actor.Principal.IsAgent()
			},
		},
		{
			Template: resourceTemplateWire{
				URITemplate: collectionURI() + "/{nodeId}/" + resourceSubContainers + "/{container}",
				Name:        "node_container",
				Description: "One container addressed by its stable Resource identity.",
				MimeType:    resourceMimeJSON,
			},
			Action: ActionListResources,
			Available: func(s *Server, actor app.Actor) bool {
				return s.services.Telemetry != nil && !actor.Principal.IsAgent()
			},
		},
		{
			Template: resourceTemplateWire{
				URITemplate: collectionURI() + "/{nodeId}/" + resourceSubRelationships,
				Name:        "node_relationships",
				Description: "Resource Graph edges that touch one node; both endpoints are scope-filtered.",
				MimeType:    resourceMimeJSON,
			},
			Action: ActionListRelationships,
			Available: func(s *Server, actor app.Actor) bool {
				return s.services.ResourceGraph != nil && !actor.Principal.IsAgent()
			},
		},
		{
			Template: resourceTemplateWire{
				URITemplate: collectionURI() + "/{nodeId}/" + resourceSubDrift,
				Name:        "node_drift",
				Description: "Active and cleared configuration-drift records of one node.",
				MimeType:    resourceMimeJSON,
			},
			Action: ActionListDrifts,
			Available: func(s *Server, actor app.Actor) bool {
				return s.services.Drift != nil && !actor.Principal.IsAgent()
			},
		},
		{
			Template: resourceTemplateWire{
				URITemplate: resourceScheme + "://" + resourceAuthorityTasks + "/{taskId}",
				Name:        "task",
				Description: "One durable task and its progress.",
				MimeType:    resourceMimeJSON,
			},
			Action:    ActionReadTask,
			Available: func(s *Server, _ app.Actor) bool { return s.services.Tasks != nil },
		},
		{
			Template: resourceTemplateWire{
				URITemplate: resourceScheme + "://" + resourceAuthorityPolicies + "/{policyId}",
				Name:        "collection_policy",
				Description: "One collection policy revision.",
				MimeType:    resourceMimeJSON,
			},
			Action: ActionReadPolicy,
			Available: func(s *Server, actor app.Actor) bool {
				return s.services.Policies != nil && !actor.Principal.IsAgent()
			},
		},
		{
			Template: resourceTemplateWire{
				URITemplate: resourceScheme + "://" + resourceAuthorityPlans + "/{planId}",
				Name:        "plan",
				Description: "One Dry Run plan, its risk and its impact snapshot.",
				MimeType:    resourceMimeJSON,
			},
			Action:    ActionReadPlan,
			Available: func(s *Server, _ app.Actor) bool { return s.services.Plans != nil },
		},
		{
			Template: resourceTemplateWire{
				URITemplate: resourceScheme + "://" + resourceAuthorityExports + "/{exportId}/package",
				Name:        "export_package",
				Description: "The strict-redacted ordinary ZIP of one completed evidence export.",
				MimeType:    "application/zip",
			},
			Action: ActionDownloadEvidenceExport,
			Available: func(s *Server, _ app.Actor) bool {
				return s.services.EvidenceExports != nil
			},
		},
	}
}

// listResourceTemplates returns the templates this caller may use.
//
// A template is advertised only when the caller holds the matching permission and scope (the
// authorizer answers the catalogue question) and the deployment wired its service. Advertising
// a template whose service is absent would make a client build a URI that can only fail.
func (s *Server) listResourceTemplates(ctx context.Context, actor app.Actor, params json.RawMessage) (any, *protocolFailure) {
	if failure := rejectCursor(params, "resources/templates/list"); failure != nil {
		return nil, failure
	}
	templates := make([]resourceTemplateWire, 0, len(resourceTemplates()))
	for _, candidate := range resourceTemplates() {
		if candidate.Available != nil && !candidate.Available(s, actor) {
			continue
		}
		decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: candidate.Action})
		if err != nil {
			return nil, internalFailure()
		}
		if decision.Allowed {
			templates = append(templates, candidate.Template)
		}
	}
	return listResourceTemplatesResult{
		ResultType:        resultTypeComplete,
		TTLMillis:         listTTLMillis,
		CacheScope:        cacheScopePrivate,
		ResourceTemplates: templates,
	}, nil
}

// readResourceParams is the declared `resources/read` params plus the freshness extension.
//
// `uri` is validated by the routing layer against Mcp-Name; the freshness choice lives under
// `_meta`, the protocol's extension slot, and never changes identity.
type readResourceParams struct {
	URI  string                     `json:"uri"`
	Meta map[string]json.RawMessage `json:"_meta"`
}

// parseReadResourceParams reads the optional freshness mode.
func parseReadResourceParams(params json.RawMessage) (freshnessMode, *protocolFailure) {
	if len(params) == 0 {
		return freshnessCache, nil
	}
	var decoded readResourceParams
	if err := json.Unmarshal(params, &decoded); err != nil {
		return "", invalidParams("resources/read params are not a valid object")
	}
	raw, ok := decoded.Meta[freshnessMetadataKey]
	if !ok {
		return freshnessCache, nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return "", invalidParams("_meta[\"" + freshnessMetadataKey + "\"] must be a string")
	}
	mode, err := parseFreshness(text)
	if err != nil {
		return "", invalidParams(err.Error())
	}
	return mode, nil
}

// readResource reads one resource.
//
// An unreadable URI is a protocol-level `Invalid params`, matching the MCP contract for an
// unknown resource. A URI that exists but is not permitted for this caller is reported with
// the same code, so a caller cannot use the error to discover which node IDs exist.
func (s *Server) readResource(ctx context.Context, actor app.Actor, uri string, params json.RawMessage) (any, *protocolFailure) {
	ref, err := parseResourceURI(uri)
	if err != nil {
		failure := unknownResource(uri, err.Error())
		return nil, failure
	}
	mode, failure := parseReadResourceParams(params)
	if failure != nil {
		return nil, failure
	}

	switch {
	case ref.isCollection():
		return s.readNodeCollection(ctx, actor, ref, mode)
	case ref.Kind == resourceKindNodes && ref.Sub == "":
		return s.readNode(ctx, actor, ref, mode)
	case ref.Kind == resourceKindNodes && ref.Sub == resourceSubResources:
		return s.readNodeInventory(ctx, actor, ref, mode)
	case ref.Kind == resourceKindNodes && ref.Sub == resourceSubRelationships:
		return s.readNodeRelationships(ctx, actor, ref, mode)
	case ref.Kind == resourceKindNodes && ref.Sub == resourceSubDrift:
		return s.readNodeDrift(ctx, actor, ref, mode)
	case ref.Kind == resourceKindNodes && ref.Sub == resourceSubUnits:
		return s.readNodeResource(ctx, actor, ref, mode, contract.ResourceKindSystemdUnit)
	case ref.Kind == resourceKindNodes && ref.Sub == resourceSubContainers:
		return s.readNodeResource(ctx, actor, ref, mode, contract.ResourceKindContainer)
	case ref.Kind == resourceKindTask:
		return s.readTaskResource(ctx, actor, ref, mode)
	case ref.Kind == resourceKindPolicy:
		return s.readPolicyResource(ctx, actor, ref, mode)
	case ref.Kind == resourceKindPlan:
		return s.readPlanResource(ctx, actor, ref, mode)
	case ref.Kind == resourceKindExport:
		return s.readExportPackage(ctx, actor, ref)
	default:
		return nil, unknownResource(uri, "resource is not available to this caller")
	}
}

// cachedResourceRead authorizes a node-scoped read, then serves it through the freshness cache.
func (s *Server) cachedNodeRead(ctx context.Context, actor app.Actor, ref resourceRef, mode freshnessMode,
	action Action, read func(context.Context) ([]byte, *protocolFailure)) (any, *protocolFailure) {
	decision, err := s.authorizeNode(ctx, actor, ref.NodeID, nil, action)
	if err != nil {
		return nil, internalFailure()
	}
	if !decision.Allowed {
		return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
	}
	return s.cachedRead(ctx, actor, ref, mode, read)
}

// cachedRead serves one already-authorized resource through the freshness cache.
func (s *Server) cachedRead(ctx context.Context, actor app.Actor, ref resourceRef, mode freshnessMode,
	read func(context.Context) ([]byte, *protocolFailure)) (any, *protocolFailure) {
	body, failure := s.cache.read(ctx, cacheKey(ref.canonicalURI(), grantsFingerprint(actor)), mode, ref.class(), read)
	if failure != nil {
		return nil, failure
	}
	if len(body) > maxResultBytes {
		return nil, resourceTooLarge(ref.canonicalURI())
	}
	return readResourceResult{
		ResultType: resultTypeComplete,
		TTLMillis:  listTTLMillis,
		CacheScope: cacheScopePrivate,
		Contents: []resourceContentsWire{{
			URI:      ref.canonicalURI(),
			MimeType: resourceMimeJSON,
			Text:     string(body),
		}},
	}, nil
}

// readNode serves `fleetops://nodes/{nodeId}`.
func (s *Server) readNode(ctx context.Context, actor app.Actor, ref resourceRef, mode freshnessMode) (any, *protocolFailure) {
	return s.cachedNodeRead(ctx, actor, ref, mode, ActionReadNode, func(ctx context.Context) ([]byte, *protocolFailure) {
		node, err := s.nodeService().GetNode(ctx, actor, ref.NodeID)
		if err != nil {
			// A read failure for one resource is a resource-level error. It is reported as
			// an invalid resource rather than as an internal error so the message does not
			// depend on whether the node exists, which would be an enumeration oracle.
			return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
		}
		body, err := json.Marshal(toNodeStatusView(node))
		if err != nil {
			return nil, internalFailure()
		}
		return body, nil
	})
}

// readNodeCollection serves `fleetops://nodes`, the collection resource that `resources/list`
// advertises.
//
// A catalogue entry that cannot be read is a broken surface, so the collection is a real
// resource: it returns the same permission-filtered, size-bounded page the list tool returns.
// It is deliberately bounded rather than exhaustive — an unbounded collection read would be a
// way to page the whole fleet in one request and sidestep the pagination limits.
func (s *Server) readNodeCollection(ctx context.Context, actor app.Actor, ref resourceRef, mode freshnessMode) (any, *protocolFailure) {
	decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: ActionListNodes})
	if err != nil {
		return nil, internalFailure()
	}
	if !decision.Allowed {
		return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
	}
	return s.cachedRead(ctx, actor, ref, mode, func(ctx context.Context) ([]byte, *protocolFailure) {
		result, err := s.nodeService().ListNodes(ctx, actor, app.NodeFilter{}, newPageRequest(defaultPageLimit, ""))
		if err != nil {
			return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
		}
		visible, err := s.authorizedNodes(ctx, actor, result.Items)
		if err != nil {
			return nil, internalFailure()
		}
		list := NodeListView{Items: make([]NodeView, 0, len(visible)), Page: toPageView(result.Page)}
		for _, node := range visible {
			list.Items = append(list.Items, toNodeView(node))
		}
		body, err := json.Marshal(list)
		if err != nil {
			return nil, internalFailure()
		}
		return body, nil
	})
}

// readNodeInventory serves `fleetops://nodes/{nodeId}/resources`.
func (s *Server) readNodeInventory(ctx context.Context, actor app.Actor, ref resourceRef, mode freshnessMode) (any, *protocolFailure) {
	if s.services.Telemetry == nil {
		return nil, unknownResource(ref.canonicalURI(), "resource is not available in this deployment")
	}
	return s.cachedNodeRead(ctx, actor, ref, mode, ActionListResources, func(ctx context.Context) ([]byte, *protocolFailure) {
		result, err := s.services.Telemetry.ListResources(ctx, actor,
			app.ResourceFilter{NodeID: ptr(ref.NodeID)}, newPageRequest(defaultPageLimit, ""))
		if err != nil {
			return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
		}
		body, err := json.Marshal(resourceListViewFor(result))
		if err != nil {
			return nil, internalFailure()
		}
		return body, nil
	})
}

// readNodeResource serves `fleetops://nodes/{nodeId}/units/{unit}` and the container form.
//
// The path segment is the stable Resource identity from Issue #40, never the display name:
// renaming a unit or rebuilding a container keeps or retires the identity without redirecting
// an old URI. The telemetry service applies the caller's node scope; this method then selects
// the one stable ID from that authorized page.
func (s *Server) readNodeResource(ctx context.Context, actor app.Actor, ref resourceRef, mode freshnessMode,
	kind domain.ResourceKind) (any, *protocolFailure) {
	if s.services.Telemetry == nil {
		return nil, unknownResource(ref.canonicalURI(), "resource is not available in this deployment")
	}
	return s.cachedNodeRead(ctx, actor, ref, mode, ActionListResources, func(ctx context.Context) ([]byte, *protocolFailure) {
		result, err := s.services.Telemetry.ListResources(ctx, actor,
			app.ResourceFilter{NodeID: ptr(ref.NodeID), Kinds: []domain.ResourceKind{kind}},
			newPageRequest(maxPageLimit, ""))
		if err != nil {
			return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
		}
		for _, resource := range result.Items {
			if resource.ID != ref.ID {
				continue
			}
			body, err := json.Marshal(resourceViewFor(resource))
			if err != nil {
				return nil, internalFailure()
			}
			return body, nil
		}
		return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
	})
}

// readNodeRelationships serves `fleetops://nodes/{nodeId}/relationships`.
func (s *Server) readNodeRelationships(ctx context.Context, actor app.Actor, ref resourceRef, mode freshnessMode) (any, *protocolFailure) {
	if s.services.ResourceGraph == nil {
		return nil, unknownResource(ref.canonicalURI(), "resource is not available in this deployment")
	}
	return s.cachedNodeRead(ctx, actor, ref, mode, ActionListRelationships, func(ctx context.Context) ([]byte, *protocolFailure) {
		result, err := s.services.ResourceGraph.ListRelationships(ctx, actor,
			app.ResourceGraphFilter{NodeID: ptr(ref.NodeID)}, newPageRequest(defaultPageLimit, ""))
		if err != nil {
			return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
		}
		body, err := json.Marshal(relationshipListViewFor(result))
		if err != nil {
			return nil, internalFailure()
		}
		return body, nil
	})
}

// readNodeDrift serves `fleetops://nodes/{nodeId}/drift`.
func (s *Server) readNodeDrift(ctx context.Context, actor app.Actor, ref resourceRef, mode freshnessMode) (any, *protocolFailure) {
	if s.services.Drift == nil {
		return nil, unknownResource(ref.canonicalURI(), "resource is not available in this deployment")
	}
	return s.cachedNodeRead(ctx, actor, ref, mode, ActionListDrifts, func(ctx context.Context) ([]byte, *protocolFailure) {
		result, err := s.services.Drift.ListDrifts(ctx, actor,
			app.DriftFilter{NodeID: ptr(ref.NodeID)}, newPageRequest(defaultPageLimit, ""))
		if err != nil {
			return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
		}
		body, err := json.Marshal(driftListViewFor(result))
		if err != nil {
			return nil, internalFailure()
		}
		return body, nil
	})
}

// readTaskResource serves `fleetops://tasks/{taskId}`.
func (s *Server) readTaskResource(ctx context.Context, actor app.Actor, ref resourceRef, mode freshnessMode) (any, *protocolFailure) {
	if s.services.Tasks == nil {
		return nil, unknownResource(ref.canonicalURI(), "resource is not available in this deployment")
	}
	taskID := ref.ID
	decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: ActionReadTask, TaskID: &taskID})
	if err != nil {
		return nil, internalFailure()
	}
	if !decision.Allowed {
		return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
	}
	return s.cachedRead(ctx, actor, ref, mode, func(ctx context.Context) ([]byte, *protocolFailure) {
		task, err := s.services.Tasks.GetTask(ctx, actor, taskID)
		if err != nil {
			return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
		}
		body, err := json.Marshal(taskViewFor(task))
		if err != nil {
			return nil, internalFailure()
		}
		return body, nil
	})
}

// readPolicyResource serves `fleetops://policies/{policyId}`.
func (s *Server) readPolicyResource(ctx context.Context, actor app.Actor, ref resourceRef, mode freshnessMode) (any, *protocolFailure) {
	if s.services.Policies == nil {
		return nil, unknownResource(ref.canonicalURI(), "resource is not available in this deployment")
	}
	decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: ActionReadPolicy})
	if err != nil {
		return nil, internalFailure()
	}
	if !decision.Allowed {
		return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
	}
	return s.cachedRead(ctx, actor, ref, mode, func(ctx context.Context) ([]byte, *protocolFailure) {
		policy, err := s.services.Policies.GetCollectionPolicy(ctx, actor, ref.ID)
		if err != nil {
			return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
		}
		body, err := json.Marshal(policyViewFor(policy))
		if err != nil {
			return nil, internalFailure()
		}
		return body, nil
	})
}

// readPlanResource serves `fleetops://plans/{planId}`.
func (s *Server) readPlanResource(ctx context.Context, actor app.Actor, ref resourceRef, mode freshnessMode) (any, *protocolFailure) {
	if s.services.Plans == nil {
		return nil, unknownResource(ref.canonicalURI(), "resource is not available in this deployment")
	}
	decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: ActionReadPlan})
	if err != nil {
		return nil, internalFailure()
	}
	if !decision.Allowed {
		return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
	}
	return s.cachedRead(ctx, actor, ref, mode, func(ctx context.Context) ([]byte, *protocolFailure) {
		plan, err := s.services.Plans.GetPlan(ctx, actor, ref.ID)
		if err != nil {
			return nil, unknownResource(ref.canonicalURI(), "resource is not available to this caller")
		}
		body, err := json.Marshal(planViewFor(plan))
		if err != nil {
			return nil, internalFailure()
		}
		return body, nil
	})
}

// readExportPackage serves `fleetops://exports/{exportId}/package`.
//
// The service re-authorizes the download on every read. A small package travels as one base64
// blob; a large one returns a JSON delivery descriptor pointing at the authenticated HTTPS route.
// Neither form is cached: a revocation must take effect on the next read.
func (s *Server) readExportPackage(ctx context.Context, actor app.Actor,
	ref resourceRef) (any, *protocolFailure) {
	if s.services.EvidenceExports == nil {
		return nil, unknownResource(ref.canonicalURI(), "resource is not available in this deployment")
	}
	artifact, err := s.services.EvidenceExports.OpenExport(ctx, actor, domain.ExportID(ref.ID))
	if err != nil {
		return nil, exportResourceFailure(err)
	}
	if artifact.Delivery == string(app.ExportDeliveryResource) {
		return readResourceResult{
			ResultType: resultTypeComplete,
			TTLMillis:  0,
			CacheScope: cacheScopePrivate,
			Contents: []resourceContentsWire{{
				URI:      ref.canonicalURI(),
				MimeType: "application/zip",
				Blob:     exportPackageBlob(artifact.Data),
			}},
		}, nil
	}
	return readResourceResult{
		ResultType: resultTypeComplete,
		TTLMillis:  0,
		CacheScope: cacheScopePrivate,
		Contents: []resourceContentsWire{{
			URI:      ref.canonicalURI(),
			MimeType: resourceMimeJSON,
			Text:     string(exportPackageEnvelopeJSON(artifact)),
		}},
	}, nil
}

// exportResourceFailure turns a stable export failure into a protocol error with the same Problem.
func exportResourceFailure(err error) *protocolFailure {
	result := exportFailureResult(err)
	status := 500
	if result.Problem != nil && result.Problem.Status > 0 {
		status = int(result.Problem.Status)
	}
	message := "the export package is not available"
	if result.Problem != nil {
		message = result.Problem.Title
	}
	return &protocolFailure{
		status: status,
		err: RPCError{
			Code:    codeInvalidParams,
			Message: message,
			Data:    result.Problem,
		},
	}
}

// unknownResource builds the rejection for a resource that cannot be read by this caller.
func unknownResource(uri string, reason string) *protocolFailure {
	failure := invalidParams(fmt.Sprintf("resource %q is not available", uri))
	failure.problem().InvalidParams = []generated.InvalidParam{{
		Name:     "uri",
		Code:     invalidParamUnsupportedValue,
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
