package resourcegraph

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Dependency traversal and impact analysis (Issue #41).
//
// The storage layer can answer "what edges touch this set of identities"; this file owns the
// business half: which direction a typed edge propagates, how far a caller may walk, which
// resources the caller is allowed to see, how an uncertain path lowers confidence, and how the
// result becomes a frozen #25 ImpactSnapshot.
//
// # Why the full graph is loaded before visibility is applied
//
// An impact analysis must be able to refuse an execution when the affected set contains a
// resource the caller cannot see. A query that only loads visible edges cannot answer that
// question: an invisible resource is simply absent. The service therefore walks the complete
// graph for the requested depth, then produces two views:
//
//   - the full reachable set, used only to decide whether a hidden resource exists (the answer is
//     a single boolean, never an identity or a count);
//   - the visible closure, which is the only thing an adapter may render. A visible resource whose
//     only path crosses an invisible resource is omitted rather than shown with a shortened path,
//     because a shortened path would still reveal that something was removed.
//
// # Determinism
//
// Every layer is ordered by (from, type, to). Candidate paths are compared lexicographically. The
// final lists are sorted by resource identity and blocked relationships by their typed key. The
// only time-dependent field is CapturedAt, which is provenance and is excluded from
// ImpactSnapshotDigest and the plan fingerprint.

const impactCursorSeparator = "\x1f"

// QueryRelationships returns a bounded, paginated traversal from one visible root.
func (s *Service) QueryRelationships(ctx context.Context, actor app.Actor,
	query app.DependencyQuery) (app.DependencyResult, error) {
	if err := s.requireImpactRead(ctx, actor); err != nil {
		return app.DependencyResult{}, err
	}
	direction, err := domain.ParseImpactDirection(string(query.Direction))
	if err != nil {
		return app.DependencyResult{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	depth, err := domain.NormalizeImpactDepth(query.Depth)
	if err != nil {
		return app.DependencyResult{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	types, err := normalizeImpactTypes(query.Types)
	if err != nil {
		return app.DependencyResult{}, err
	}
	limit := normalizeImpactLimit(query.Limit)
	cursorDepth, cursorID, err := decodeImpactCursor(query.Cursor)
	if err != nil {
		return app.DependencyResult{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	rootID := strings.TrimSpace(query.ResourceID)
	if rootID == "" {
		return app.DependencyResult{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a resource id is required")
	}
	seeds, err := s.resolveImpactSeeds(ctx, actor, []domain.ResourceID{rootID}, query.Historical, true)
	if err != nil {
		return app.DependencyResult{}, err
	}
	graph, err := s.loadImpactGraph(ctx, seeds, direction, depth, types, query.Historical)
	if err != nil {
		return app.DependencyResult{}, err
	}
	visible := func(id domain.ResourceID) bool {
		resource, ok := graph.resources[id]
		return ok && s.resourceVisible(actor, resource, query.Historical)
	}
	closure, depthLimit, closureTruncated, cycle := buildImpactClosure(graph, direction, depth, visible)
	conflicts, err := s.impactConflictIndex(ctx, graph, closure)
	if err != nil {
		return app.DependencyResult{}, err
	}

	nodes := make([]app.DependencyNode, 0, len(closure))
	for id, node := range closure {
		if node.depth == 0 {
			continue
		}
		resource, ok := graph.resources[id]
		if !ok {
			continue
		}
		path := make([]app.DependencyPathStep, 0, len(node.steps))
		for _, step := range node.steps {
			path = append(path, app.DependencyPathStep{
				Edge:    graphEdge(step.edge, conflicts),
				Forward: step.forward,
			})
		}
		nodes = append(nodes, app.DependencyNode{
			Resource: graphResource(resource),
			Depth:    node.depth,
			Path:     path,
		})
	}
	sort.Slice(nodes, func(i, j int) bool {
		return dependencyNodeLess(nodes[i], nodes[j])
	})
	start := 0
	if cursorDepth >= 0 && cursorID != "" {
		start = sort.Search(len(nodes), func(index int) bool {
			node := nodes[index]
			if node.Depth != cursorDepth {
				return node.Depth > cursorDepth
			}
			return node.Resource.ID > cursorID
		})
	}
	end := start + limit
	hasMore := end < len(nodes)
	if end > len(nodes) {
		end = len(nodes)
	}
	pageItems := make([]app.DependencyNode, 0, end-start)
	pageItems = append(pageItems, nodes[start:end]...)
	page := app.Page{Limit: limit, HasMore: hasMore}
	if hasMore && len(pageItems) > 0 {
		last := pageItems[len(pageItems)-1]
		page.NextCursor = encodeImpactCursor(last.Depth, last.Resource.ID)
	}
	root := graph.resources[rootID]
	return app.DependencyResult{
		Root:              graphResource(root),
		Direction:         direction,
		Depth:             depth,
		Items:             pageItems,
		Page:              page,
		DepthLimitReached: depthLimit,
		CycleDetected:     cycle,
		Truncated:         graph.truncated || closureTruncated,
	}, nil
}

// AnalyzeImpact computes the frozen impact snapshot for a proposed change.
//
// The snapshot contains only resources the caller can see. The full reachable set is used
// internally to decide whether the caller may ever execute the change; that decision is exposed
// through VerifyImpactComplete, not as a hidden-resource flag on this read-only result.
func (s *Service) AnalyzeImpact(ctx context.Context, actor app.Actor,
	request app.ImpactRequest) (app.ImpactAnalysis, error) {
	return s.analyzeImpact(ctx, actor, request, false, true)
}

// VerifyImpactComplete re-runs the analysis as an execution precondition.
//
// It refuses with a redacted authorization error when the reachable impact set contains a resource
// the caller cannot see, or when the graph could not be traversed completely. The refusal names no
// identity, kind, path or count. It does not grant write authority: the operation's own permission,
// plan fingerprint and approval checks still decide whether execution may start.
func (s *Service) VerifyImpactComplete(ctx context.Context, actor app.Actor,
	request app.ImpactRequest) (domain.ImpactSnapshot, error) {
	analysis, err := s.analyzeImpact(ctx, actor, request, true, true)
	if err != nil {
		return domain.ImpactSnapshot{}, err
	}
	return analysis.Snapshot, nil
}

// VerifyImpactCompleteForTask re-runs the impact analysis as a server-side task precondition.
//
// The Task Engine has already authorized the task's creator and executor and supplies the
// creator's current scope so the snapshot stays reproducible. This variant never writes a denial
// audit, which makes it safe to call while the Task Engine holds the single SQLite writer
// transaction; a refused verification is audited by the caller's own refusal path.
func (s *Service) VerifyImpactCompleteForTask(ctx context.Context, actor app.Actor,
	request app.ImpactRequest) (domain.ImpactSnapshot, error) {
	analysis, err := s.analyzeImpact(ctx, actor, request, true, false)
	if err != nil {
		return domain.ImpactSnapshot{}, err
	}
	return analysis.Snapshot, nil
}

// analyzeImpact is the shared implementation for the read-only analysis and the execution
// precondition.
func (s *Service) analyzeImpact(ctx context.Context, actor app.Actor,
	request app.ImpactRequest, verify, auditDenials bool) (app.ImpactAnalysis, error) {
	if err := requireGraphRead(actor); err != nil {
		if auditDenials {
			s.recordDenial(ctx, actor, "permission_not_granted")
		}
		return app.ImpactAnalysis{}, err
	}
	targets, err := normalizeImpactResourceIDs(request.Targets)
	if err != nil {
		return app.ImpactAnalysis{}, err
	}
	if len(targets) == 0 {
		return app.ImpactAnalysis{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"at least one directly changed resource is required")
	}
	if len(targets) > domain.MaxImpactDirectTargets {
		return app.ImpactAnalysis{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"too many directly changed resources for one impact snapshot")
	}
	depth, err := domain.NormalizeImpactDepth(request.Depth)
	if err != nil {
		return app.ImpactAnalysis{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	types, err := normalizeImpactTypes(request.Types)
	if err != nil {
		return app.ImpactAnalysis{}, err
	}
	seeds, err := s.resolveImpactSeeds(ctx, actor, targets, false, auditDenials)
	if err != nil {
		return app.ImpactAnalysis{}, err
	}
	graph, err := s.loadImpactGraph(ctx, seeds, domain.ImpactDirectionDownstream, depth, types, false)
	if err != nil {
		return app.ImpactAnalysis{}, err
	}
	if graph.truncated {
		return app.ImpactAnalysis{}, s.incompleteImpactError(ctx, actor, verify, auditDenials)
	}

	hidden := false
	for _, resource := range graph.resources {
		if !s.resourceVisible(actor, resource, false) {
			hidden = true
			break
		}
	}
	if verify && hidden {
		if auditDenials {
			s.recordDenial(ctx, actor, "impact_scope_not_granted")
		}
		return app.ImpactAnalysis{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the impact scope cannot be fully authorized for execution")
	}
	visible := func(id domain.ResourceID) bool {
		resource, ok := graph.resources[id]
		return ok && s.resourceVisible(actor, resource, false)
	}
	closure, depthLimit, closureTruncated, cycle := buildImpactClosure(graph,
		domain.ImpactDirectionDownstream, depth, visible)
	if closureTruncated {
		return app.ImpactAnalysis{}, s.incompleteImpactError(ctx, actor, verify, auditDenials)
	}
	conflicts, err := s.impactConflictIndex(ctx, graph, closure)
	if err != nil {
		return app.ImpactAnalysis{}, err
	}
	return s.buildImpactAnalysis(seeds, graph, closure, conflicts, depthLimit, cycle)
}

// incompleteImpactError is the fail-closed answer when a hard bound prevented a complete
// analysis. A preview gets a stable resource-limit error; an execution precondition gets a
// redacted denial so the caller cannot use the missing part of the graph as an oracle.
func (s *Service) incompleteImpactError(ctx context.Context, actor app.Actor,
	verify, auditDenials bool) error {
	if verify {
		if auditDenials {
			s.recordDenial(ctx, actor, "impact_scope_not_verified")
		}
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the impact scope cannot be verified completely")
	}
	return app.NewAuthError(app.AuthCodePayloadTooLarge,
		"the resource graph is too large to analyze completely")
}

// resolveImpactSeeds normalizes and authorizes the concrete resources a query or analysis starts
// from. A missing or out-of-scope identity is refused without telling the caller which of the two
// it was, except for an instance-scoped caller who is authorized to see every row.
func (s *Service) resolveImpactSeeds(ctx context.Context, actor app.Actor,
	resourceIDs []domain.ResourceID, historical, auditDenials bool) ([]persistence.GraphResource, error) {
	ids, err := normalizeImpactResourceIDs(resourceIDs)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, app.NewAuthError(app.AuthCodeValidationFailed, "a resource id is required")
	}
	stored, err := s.store.ResourceGraph().GraphResources(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("read graph resource: %w", err)
	}
	byID := make(map[domain.ResourceID]persistence.GraphResource, len(stored))
	for _, resource := range stored {
		byID[resource.ResourceID] = resource
	}
	seeds := make([]persistence.GraphResource, 0, len(ids))
	for _, id := range ids {
		resource, ok := byID[id]
		if !ok {
			if actor.HasInstanceScope() {
				return nil, app.NewAuthError(app.AuthCodeNotFound, "the resource was not found")
			}
			if auditDenials {
				s.recordDenial(ctx, actor, "scope_not_granted")
			}
			return nil, app.NewAuthError(app.AuthCodePermissionDenied,
				"the resource is not available to the caller")
		}
		if s.resourceVisible(actor, resource, historical) {
			seeds = append(seeds, resource)
			continue
		}
		if resource.Visibility == domain.RelationshipVisibilityRemoved && !historical &&
			s.nodeVisible(actor, resource) {
			// The caller can see the owning node, so naming the state does not reveal a hidden
			// identity: the resource is visible history, not an authorization failure.
			return nil, app.NewAuthError(app.AuthCodeNotFound, "the resource is not in the active graph")
		}
		if auditDenials {
			s.recordDenial(ctx, actor, "scope_not_granted")
		}
		return nil, app.NewAuthError(app.AuthCodePermissionDenied,
			"the resource is not available to the caller")
	}
	return seeds, nil
}

// resourceVisible applies the node-scope boundary plus the active/historical rule.
//
// A resource-scoped grant does not widen to its node: the RBAC contract leaves that mapping with
// #31, and guessing it here would give a resource grant visibility over every neighbour on the
// same host. Node, node-group and instance scopes are authoritative.
func (s *Service) resourceVisible(actor app.Actor, resource persistence.GraphResource,
	historical bool) bool {
	if resource.Visibility == domain.RelationshipVisibilityRemoved && !historical {
		return false
	}
	if actor.HasInstanceScope() {
		return true
	}
	return s.nodeVisible(actor, resource)
}

// nodeVisible reports whether the actor's node scope covers the resource's owning node.
func (s *Service) nodeVisible(actor app.Actor, resource persistence.GraphResource) bool {
	if resource.NodeID == nil {
		return false
	}
	return domain.ScopeCoversNode(actor.Scopes, *resource.NodeID, resource.NodeGroupID)
}

// impactGraph is one bounded storage load of the reachable subgraph.
type impactGraph struct {
	seeds     []domain.ResourceID
	resources map[domain.ResourceID]persistence.GraphResource
	edges     map[domain.RelationshipKey]domain.Relationship
	depths    map[domain.ResourceID]int
	// truncated means a layer or the node bound was hit. The partial graph is enough for a
	// read-only page but never for an execution decision.
	truncated bool
	// depthLimitForced is set when the boundary expansion found an outward edge or could not be
	// read completely. It is a graph fact and names no resource.
	depthLimitForced bool
}

// loadImpactGraph expands one traversal direction layer by layer, applying the hard bounds before
// a resource query can grow without limit.
func (s *Service) loadImpactGraph(ctx context.Context, seedResources []persistence.GraphResource,
	direction domain.ImpactDirection, depth int, types []domain.RelationshipType,
	historical bool) (*impactGraph, error) {
	graph := &impactGraph{
		seeds:     make([]domain.ResourceID, 0, len(seedResources)),
		resources: make(map[domain.ResourceID]persistence.GraphResource, len(seedResources)),
		edges:     make(map[domain.RelationshipKey]domain.Relationship),
		depths:    make(map[domain.ResourceID]int, len(seedResources)),
	}
	for _, resource := range seedResources {
		graph.seeds = append(graph.seeds, resource.ResourceID)
		graph.resources[resource.ResourceID] = resource
		graph.depths[resource.ResourceID] = 0
	}
	sort.Slice(graph.seeds, func(i, j int) bool { return graph.seeds[i] < graph.seeds[j] })
	frontier := append([]domain.ResourceID(nil), graph.seeds...)

	for level := 1; level <= depth && len(frontier) > 0; level++ {
		neighborhood, err := s.store.ResourceGraph().IncidentRelationships(ctx,
			persistence.RelationshipIncidentFilter{
				Frontier:       frontier,
				Types:          types,
				IncludeRemoved: historical,
				Limit:          domain.MaxImpactEdges,
			})
		if err != nil {
			return nil, fmt.Errorf("expand resource graph: %w", err)
		}
		if neighborhood.Truncated {
			graph.truncated = true
		}
		frontierSet := make(map[domain.ResourceID]struct{}, len(frontier))
		for _, id := range frontier {
			frontierSet[id] = struct{}{}
		}
		nextSet := make(map[domain.ResourceID]struct{})
		for _, edge := range neighborhood.Items {
			graph.edges[edge.Key()] = edge
			for _, step := range impactTraversalSteps(edge, frontierSet, direction) {
				if _, seen := graph.depths[step.target]; seen {
					continue
				}
				nextSet[step.target] = struct{}{}
			}
		}
		next := make([]domain.ResourceID, 0, len(nextSet))
		for id := range nextSet {
			next = append(next, id)
		}
		sort.Slice(next, func(i, j int) bool { return next[i] < next[j] })
		remaining := domain.MaxImpactNodes - len(graph.depths)
		if remaining < 0 {
			remaining = 0
		}
		if len(next) > remaining {
			next = next[:remaining]
			graph.truncated = true
		}
		if len(next) == 0 {
			break
		}
		stored, err := s.store.ResourceGraph().GraphResources(ctx, next)
		if err != nil {
			return nil, fmt.Errorf("read expanded graph resources: %w", err)
		}
		byID := make(map[domain.ResourceID]persistence.GraphResource, len(stored))
		for _, resource := range stored {
			byID[resource.ResourceID] = resource
		}
		if len(byID) != len(next) {
			return nil, fmt.Errorf("%w: an expanded resource identity was not found", persistence.ErrCorrupt)
		}
		for _, id := range next {
			graph.resources[id] = byID[id]
			graph.depths[id] = level
		}
		frontier = next
		if graph.truncated {
			break
		}
	}

	// The boundary expansion answers one question only: does a traversable edge leave the
	// requested depth? It never adds a node to the closure.
	if !graph.truncated && len(frontier) > 0 {
		boundary, err := s.store.ResourceGraph().IncidentRelationships(ctx,
			persistence.RelationshipIncidentFilter{
				Frontier:       frontier,
				Types:          types,
				IncludeRemoved: historical,
				Limit:          domain.MaxImpactEdges,
			})
		if err != nil {
			return nil, fmt.Errorf("expand depth boundary: %w", err)
		}
		if boundary.Truncated {
			graph.depthLimitForced = true
		}
		frontierSet := make(map[domain.ResourceID]struct{}, len(frontier))
		for _, id := range frontier {
			frontierSet[id] = struct{}{}
		}
		for _, edge := range boundary.Items {
			for _, step := range impactTraversalSteps(edge, frontierSet, direction) {
				if _, seen := graph.depths[step.target]; !seen {
					graph.depthLimitForced = true
					break
				}
			}
			if graph.depthLimitForced {
				break
			}
		}
	}
	return graph, nil
}

// impactTraversalStep is one directed expansion from a frontier resource.
type impactTraversalStep struct {
	parent  domain.ResourceID
	target  domain.ResourceID
	edge    domain.Relationship
	forward bool
}

// impactTraversalSteps applies the typed direction rule to one effective edge.
func impactTraversalSteps(edge domain.Relationship, frontier map[domain.ResourceID]struct{},
	direction domain.ImpactDirection) []impactTraversalStep {
	changed, affected := domain.ImpactEndpoints(edge)
	reversed := domain.RelationshipImpactReversed(edge.Type)
	steps := make([]impactTraversalStep, 0, 2)
	if direction.FollowsDownstream() {
		if _, present := frontier[changed]; present {
			steps = append(steps, impactTraversalStep{
				parent: changed, target: affected, edge: edge, forward: !reversed,
			})
		}
	}
	if direction.FollowsUpstream() {
		if _, present := frontier[affected]; present {
			steps = append(steps, impactTraversalStep{
				parent: affected, target: changed, edge: edge, forward: reversed,
			})
		}
	}
	return steps
}

// impactClosureNode is one resource in the visible closure with its deterministic path.
type impactClosureNode struct {
	depth int
	// path contains the resource identities after the seed, ending with this node. Excluding the
	// seed keeps the frozen ImpactedResource.Path within the contract's ten-item bound at the hard
	// depth ceiling.
	path  []domain.ResourceID
	steps []impactClosureStep
}

// impactClosureStep is one traversed edge on a closure path.
type impactClosureStep struct {
	edge    domain.Relationship
	forward bool
}

// buildImpactClosure computes the visible closure from the already loaded graph.
//
// It is pure: the same graph, direction, depth and visibility predicate always produce the same
// depths, paths and cycle answer.
func buildImpactClosure(graph *impactGraph, direction domain.ImpactDirection, depth int,
	visible func(domain.ResourceID) bool) (map[domain.ResourceID]*impactClosureNode, bool, bool, bool) {
	closure := make(map[domain.ResourceID]*impactClosureNode, len(graph.seeds))
	frontier := make([]domain.ResourceID, 0, len(graph.seeds))
	for _, seed := range graph.seeds {
		if !visible(seed) {
			continue
		}
		closure[seed] = &impactClosureNode{depth: 0}
		frontier = append(frontier, seed)
	}
	sort.Slice(frontier, func(i, j int) bool { return frontier[i] < frontier[j] })
	keys := sortedRelationshipKeys(graph.edges)
	truncated := false

	for level := 1; level <= depth && len(frontier) > 0; level++ {
		frontierSet := make(map[domain.ResourceID]struct{}, len(frontier))
		for _, id := range frontier {
			frontierSet[id] = struct{}{}
		}
		pending := make(map[domain.ResourceID]*impactClosureNode)
		for _, key := range keys {
			edge := graph.edges[key]
			for _, step := range impactTraversalSteps(edge, frontierSet, direction) {
				if _, seen := closure[step.target]; seen {
					continue
				}
				if !visible(step.target) {
					continue
				}
				parent, ok := closure[step.parent]
				if !ok {
					continue
				}
				candidate := &impactClosureNode{
					depth: level,
					path:  appendImpactResourceID(parent.path, step.target),
					steps: appendImpactStep(parent.steps, impactClosureStep{
						edge: step.edge, forward: step.forward,
					}),
				}
				existing, exists := pending[step.target]
				if !exists || lessImpactPath(candidate.path, existing.path) {
					pending[step.target] = candidate
				}
			}
		}
		next := make([]domain.ResourceID, 0, len(pending))
		for id := range pending {
			next = append(next, id)
		}
		sort.Slice(next, func(i, j int) bool { return next[i] < next[j] })
		remaining := domain.MaxImpactNodes - len(closure)
		if remaining < 0 {
			remaining = 0
		}
		if len(next) > remaining {
			next = next[:remaining]
			truncated = true
		}
		for _, id := range next {
			closure[id] = pending[id]
		}
		frontier = next
		if truncated {
			break
		}
	}
	depthLimit := graph.depthLimitForced ||
		impactDepthLimit(closure, graph.edges, direction, depth, visible)
	return closure, depthLimit, truncated, impactCycleDetected(closure, graph.edges)
}

// impactDepthLimit reports whether a traversable edge leaves the requested depth from a visible
// closure node at the ceiling. The boundary expansion covers edges the layer load did not read;
// this check covers edges already loaded because a resource was reached earlier through another
// path.
func impactDepthLimit(closure map[domain.ResourceID]*impactClosureNode,
	edges map[domain.RelationshipKey]domain.Relationship, direction domain.ImpactDirection,
	maxDepth int, visible func(domain.ResourceID) bool) bool {
	beyond := func(parent, target domain.ResourceID) bool {
		node, present := closure[parent]
		if !present || node.depth != maxDepth {
			return false
		}
		if !visible(target) {
			return false
		}
		_, seen := closure[target]
		return !seen
	}
	for _, edge := range edges {
		changed, affected := domain.ImpactEndpoints(edge)
		if direction.FollowsDownstream() && beyond(changed, affected) {
			return true
		}
		if direction.FollowsUpstream() && beyond(affected, changed) {
			return true
		}
	}
	return false
}

// sortedRelationshipKeys returns the typed edge keys in a deterministic order.
func sortedRelationshipKeys(edges map[domain.RelationshipKey]domain.Relationship) []domain.RelationshipKey {
	keys := make([]domain.RelationshipKey, 0, len(edges))
	for key := range edges {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].From != keys[j].From {
			return keys[i].From < keys[j].From
		}
		if keys[i].Type != keys[j].Type {
			return keys[i].Type < keys[j].Type
		}
		return keys[i].To < keys[j].To
	})
	return keys
}

// appendImpactResourceID returns a new path with the identity appended. Copying is deliberate:
// sharing a backing array between sibling paths would let one branch rewrite another.
func appendImpactResourceID(path []domain.ResourceID, id domain.ResourceID) []domain.ResourceID {
	out := make([]domain.ResourceID, len(path)+1)
	copy(out, path)
	out[len(path)] = id
	return out
}

// appendImpactStep returns a new step slice with the step appended.
func appendImpactStep(steps []impactClosureStep, step impactClosureStep) []impactClosureStep {
	out := make([]impactClosureStep, len(steps)+1)
	copy(out, steps)
	out[len(steps)] = step
	return out
}

// lessImpactPath compares two resource paths lexicographically.
func lessImpactPath(left, right []domain.ResourceID) bool {
	for index := 0; index < len(left) && index < len(right); index++ {
		if left[index] != right[index] {
			return left[index] < right[index]
		}
	}
	return len(left) < len(right)
}

// impactCycleDetected reports whether the closure contains a directed cycle in change-propagation
// order. Every resource still appears at most once in a result.
func impactCycleDetected(closure map[domain.ResourceID]*impactClosureNode,
	edges map[domain.RelationshipKey]domain.Relationship) bool {
	adjacency := make(map[domain.ResourceID][]domain.ResourceID, len(closure))
	for _, edge := range edges {
		changed, affected := domain.ImpactEndpoints(edge)
		if _, present := closure[changed]; !present {
			continue
		}
		if _, present := closure[affected]; !present {
			continue
		}
		adjacency[changed] = append(adjacency[changed], affected)
	}
	for id := range adjacency {
		sort.Slice(adjacency[id], func(i, j int) bool {
			return adjacency[id][i] < adjacency[id][j]
		})
	}
	const (
		unvisited = 0
		visiting  = 1
		finished  = 2
	)
	state := make(map[domain.ResourceID]int, len(closure))
	var visit func(domain.ResourceID) bool
	visit = func(id domain.ResourceID) bool {
		switch state[id] {
		case visiting:
			return true
		case finished:
			return false
		}
		state[id] = visiting
		for _, next := range adjacency[id] {
			if visit(next) {
				return true
			}
		}
		state[id] = finished
		return false
	}
	for id := range closure {
		if state[id] == unvisited && visit(id) {
			return true
		}
	}
	return false
}

// buildImpactAnalysis turns the visible closure into the frozen plan-ready snapshot.
func (s *Service) buildImpactAnalysis(seeds []persistence.GraphResource, graph *impactGraph,
	closure map[domain.ResourceID]*impactClosureNode, conflicts map[domain.RelationshipKey][]string,
	depthLimit bool, cycle bool) (app.ImpactAnalysis, error) {
	confidence := impactConfidences(graph, closure)
	direct := make([]domain.ImpactedResource, 0, len(seeds))
	certain := make([]domain.ResourceID, 0, len(closure))
	potential := make([]domain.ResourceID, 0, len(closure))
	for _, seed := range seeds {
		value, ok := domain.ImpactConfidenceForVisibility(seed.Visibility)
		if !ok {
			continue
		}
		direct = append(direct, domain.ImpactedResource{
			ResourceID: seed.ResourceID,
			Kind:       seed.Kind,
			Confidence: value,
			Path:       []domain.ResourceID{},
		})
		if value == domain.ImpactConfidenceActive {
			certain = append(certain, seed.ResourceID)
		} else {
			potential = append(potential, seed.ResourceID)
		}
	}
	if len(direct) == 0 {
		return app.ImpactAnalysis{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"no directly changed resource is in the active graph")
	}
	sortImpactedResources(direct)

	indirect := make([]domain.ImpactedResource, 0, len(closure))
	for id, node := range closure {
		if node.depth == 0 {
			continue
		}
		resource, ok := graph.resources[id]
		if !ok {
			continue
		}
		value, ok := confidence[id]
		if !ok {
			continue
		}
		path := make([]domain.ResourceID, len(node.path))
		copy(path, node.path)
		indirect = append(indirect, domain.ImpactedResource{
			ResourceID: id,
			Kind:       resource.Kind,
			Confidence: value,
			Path:       path,
		})
		if value == domain.ImpactConfidenceActive {
			certain = append(certain, id)
		} else {
			potential = append(potential, id)
		}
	}
	sortImpactedResources(indirect)
	if len(direct) > domain.MaxImpactDirectTargets {
		return app.ImpactAnalysis{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the directly changed resource set exceeds the impact snapshot limit")
	}
	if len(indirect) > domain.MaxImpactIndirectTargets {
		return app.ImpactAnalysis{}, app.NewAuthError(app.AuthCodePayloadTooLarge,
			"the affected resource set exceeds the impact snapshot limit")
	}
	blocked := impactBlockedRelationships(graph, closure)
	if len(blocked) > domain.MaxImpactBlockedRelationships {
		return app.ImpactAnalysis{}, app.NewAuthError(app.AuthCodePayloadTooLarge,
			"the affected subgraph has too many uncertain relationships to snapshot safely")
	}
	return app.ImpactAnalysis{
		Snapshot: domain.ImpactSnapshot{
			CapturedAt:           s.now(),
			DirectlyChanged:      direct,
			IndirectlyAffected:   indirect,
			DepthLimitReached:    depthLimit,
			BlockedRelationships: blocked,
		},
		Certain:           uniqueSortedResourceIDs(certain),
		Potential:         uniqueSortedResourceIDs(potential),
		Edges:             impactEdges(graph, closure, conflicts),
		CycleDetected:     cycle,
		DepthLimitReached: depthLimit,
	}, nil
}

// sortImpactedResources orders the frozen snapshot deterministically by stable identity.
func sortImpactedResources(resources []domain.ImpactedResource) {
	sort.Slice(resources, func(i, j int) bool {
		if resources[i].ResourceID != resources[j].ResourceID {
			return resources[i].ResourceID < resources[j].ResourceID
		}
		return resources[i].Kind < resources[j].Kind
	})
}

// uniqueSortedResourceIDs deduplicates and sorts an identity list.
func uniqueSortedResourceIDs(ids []domain.ResourceID) []domain.ResourceID {
	if len(ids) == 0 {
		return []domain.ResourceID{}
	}
	sorted := append([]domain.ResourceID(nil), ids...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	out := sorted[:0]
	for _, id := range sorted {
		if len(out) == 0 || out[len(out)-1] != id {
			out = append(out, id)
		}
	}
	return out
}

// impactConfidences computes the conservative confidence of every visible closure resource.
//
// A resource is certain only when every path to it is active. A single unverified or stale edge
// anywhere on a path makes the resource potential impact, even when another active path exists.
// This is the safe direction for an approval: a reviewer is asked about the uncertainty, and the
// #25 risk rules can escalate it.
func impactConfidences(graph *impactGraph,
	closure map[domain.ResourceID]*impactClosureNode) map[domain.ResourceID]domain.ImpactConfidence {
	ranks := make(map[domain.ResourceID]int, len(closure))
	for id := range closure {
		resource, ok := graph.resources[id]
		if !ok {
			continue
		}
		rank, known := impactVisibilityRank(resource.Visibility)
		if !known {
			continue
		}
		ranks[id] = rank
	}
	outgoing := make(map[domain.ResourceID][]domain.Relationship, len(closure))
	for _, edge := range graph.edges {
		changed, affected := domain.ImpactEndpoints(edge)
		if _, present := closure[changed]; !present {
			continue
		}
		if _, present := closure[affected]; !present {
			continue
		}
		outgoing[changed] = append(outgoing[changed], edge)
	}
	seeds := make(map[domain.ResourceID]struct{}, len(graph.seeds))
	for _, seed := range graph.seeds {
		seeds[seed] = struct{}{}
	}
	queue := make([]domain.ResourceID, 0, len(ranks))
	for id := range ranks {
		queue = append(queue, id)
	}
	sort.Slice(queue, func(i, j int) bool { return queue[i] < queue[j] })
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, edge := range outgoing[current] {
			_, affected := domain.ImpactEndpoints(edge)
			if _, isSeed := seeds[affected]; isSeed {
				continue
			}
			affectedRank, present := ranks[affected]
			if !present {
				continue
			}
			candidate := ranks[current]
			if edgeRank, known := impactVisibilityRank(edge.Visibility); known && edgeRank < candidate {
				candidate = edgeRank
			}
			if candidate < affectedRank {
				ranks[affected] = candidate
				queue = append(queue, affected)
			}
		}
	}
	out := make(map[domain.ResourceID]domain.ImpactConfidence, len(ranks))
	for id, rank := range ranks {
		out[id] = impactConfidenceForRank(rank)
	}
	return out
}

// impactVisibilityRank orders resource visibilities from most to least certain.
func impactVisibilityRank(visibility domain.ResourceVisibility) (int, bool) {
	switch visibility {
	case domain.RelationshipVisibilityActive:
		return 2, true
	case domain.RelationshipVisibilityUnverified:
		return 1, true
	case domain.RelationshipVisibilityStale:
		return 0, true
	case domain.RelationshipVisibilityRemoved:
		return -1, false
	default:
		return -1, false
	}
}

// impactConfidenceForRank maps an internal rank onto the frozen confidence vocabulary.
func impactConfidenceForRank(rank int) domain.ImpactConfidence {
	switch rank {
	case 2:
		return domain.ImpactConfidenceActive
	case 1:
		return domain.ImpactConfidenceUnverified
	default:
		return domain.ImpactConfidenceStale
	}
}

// impactBlockedRelationships returns the unverified/stale edges inside the affected subgraph.
//
// They are the edges #25's BlockingRelationships rule can use to stop a Critical plan. A
// same-priority conflict on an otherwise active edge is not silently recast as unverified: it is
// annotated on the returned edge and in the conflict queue, while the frozen visibility stays the
// value the contract actually stores.
func impactBlockedRelationships(graph *impactGraph,
	closure map[domain.ResourceID]*impactClosureNode) []domain.ResourceRelationship {
	blocked := make([]domain.ResourceRelationship, 0)
	for _, edge := range graph.edges {
		if _, present := closure[edge.FromResourceID]; !present {
			continue
		}
		if _, present := closure[edge.ToResourceID]; !present {
			continue
		}
		if edge.Visibility != domain.RelationshipVisibilityUnverified &&
			edge.Visibility != domain.RelationshipVisibilityStale {
			continue
		}
		observedAt := edge.ObservedAt
		var confirmedAt *domain.Timestamp
		if edge.ConfirmedAt != nil {
			confirmed := *edge.ConfirmedAt
			confirmedAt = &confirmed
		}
		blocked = append(blocked, domain.ResourceRelationship{
			FromResourceID:   edge.FromResourceID,
			ToResourceID:     edge.ToResourceID,
			RelationshipType: edge.Type,
			Visibility:       edge.Visibility,
			Source:           edge.Source,
			Confidence:       edge.Confidence,
			ObservedAt:       &observedAt,
			ConfirmedAt:      confirmedAt,
		})
	}
	sort.Slice(blocked, func(i, j int) bool {
		if blocked[i].FromResourceID != blocked[j].FromResourceID {
			return blocked[i].FromResourceID < blocked[j].FromResourceID
		}
		if blocked[i].RelationshipType != blocked[j].RelationshipType {
			return blocked[i].RelationshipType < blocked[j].RelationshipType
		}
		return blocked[i].ToResourceID < blocked[j].ToResourceID
	})
	unique := blocked[:0]
	for _, relationship := range blocked {
		if len(unique) > 0 {
			previous := unique[len(unique)-1]
			if previous.FromResourceID == relationship.FromResourceID &&
				previous.ToResourceID == relationship.ToResourceID &&
				previous.RelationshipType == relationship.RelationshipType {
				continue
			}
		}
		unique = append(unique, relationship)
	}
	return unique
}

// impactEdges returns the visible edges inside the affected subgraph with conflict annotations.
func impactEdges(graph *impactGraph, closure map[domain.ResourceID]*impactClosureNode,
	conflicts map[domain.RelationshipKey][]string) []app.GraphEdge {
	edges := make([]app.GraphEdge, 0)
	for _, edge := range graph.edges {
		if _, present := closure[edge.FromResourceID]; !present {
			continue
		}
		if _, present := closure[edge.ToResourceID]; !present {
			continue
		}
		edges = append(edges, graphEdge(edge, conflicts))
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		if edges[i].Type != edges[j].Type {
			return edges[i].Type < edges[j].Type
		}
		return edges[i].To < edges[j].To
	})
	return edges
}

// impactConflictIndex annotates visible effective edges with the open candidates that dispute
// them. The candidate target is deliberately not copied into any result.
func (s *Service) impactConflictIndex(ctx context.Context, graph *impactGraph,
	closure map[domain.ResourceID]*impactClosureNode) (map[domain.RelationshipKey][]string, error) {
	fromSet := make(map[domain.ResourceID]struct{})
	for _, edge := range graph.edges {
		if _, present := closure[edge.FromResourceID]; !present {
			continue
		}
		if _, present := closure[edge.ToResourceID]; !present {
			continue
		}
		fromSet[edge.FromResourceID] = struct{}{}
	}
	fromIDs := make([]domain.ResourceID, 0, len(fromSet))
	for id := range fromSet {
		fromIDs = append(fromIDs, id)
	}
	sort.Slice(fromIDs, func(i, j int) bool { return fromIDs[i] < fromIDs[j] })
	if len(fromIDs) == 0 {
		return map[domain.RelationshipKey][]string{}, nil
	}
	candidates, truncated, err := s.store.ResourceGraph().ListOpenConflicts(ctx, fromIDs,
		domain.MaxImpactNodes)
	if err != nil {
		return nil, fmt.Errorf("read relationship conflicts: %w", err)
	}
	if truncated {
		return nil, app.NewAuthError(app.AuthCodeDependencyUnavailable,
			"the relationship conflict queue is too large to annotate the resource graph")
	}
	index := make(map[domain.RelationshipKey][]string)
	for _, candidate := range candidates {
		key := domain.RelationshipKey{
			From: candidate.FromResourceID,
			To:   candidate.CurrentToResourceID,
			Type: candidate.Type,
		}
		if _, present := graph.edges[key]; !present {
			continue
		}
		if _, present := closure[candidate.FromResourceID]; !present {
			continue
		}
		index[key] = append(index[key], candidate.ID)
	}
	for key := range index {
		sort.Strings(index[key])
	}
	return index, nil
}

// graphEdge copies one stored edge into the caller-facing provenance shape.
func graphEdge(edge domain.Relationship,
	conflicts map[domain.RelationshipKey][]string) app.GraphEdge {
	out := app.GraphEdge{
		From:       edge.FromResourceID,
		To:         edge.ToResourceID,
		Type:       edge.Type,
		Source:     edge.Source,
		Visibility: edge.Visibility,
		Confidence: edge.Confidence,
		ObservedAt: edge.ObservedAt,
	}
	if edge.ConfirmedAt != nil {
		confirmed := *edge.ConfirmedAt
		out.ConfirmedAt = &confirmed
	}
	if ids := conflicts[edge.Key()]; len(ids) > 0 {
		out.Conflicted = true
		out.OpenConflictIDs = append([]string(nil), ids...)
	}
	return out
}

// graphResource copies one stored projection into the caller-facing resource shape.
func graphResource(resource persistence.GraphResource) app.GraphResource {
	out := app.GraphResource{
		ID:          resource.ResourceID,
		Kind:        resource.Kind,
		DisplayName: resource.DisplayName,
		Visibility:  resource.Visibility,
	}
	if resource.NodeID != nil {
		nodeID := *resource.NodeID
		out.NodeID = &nodeID
	}
	return out
}

// dependencyNodeLess orders a query page by depth and then stable identity.
func dependencyNodeLess(left, right app.DependencyNode) bool {
	if left.Depth != right.Depth {
		return left.Depth < right.Depth
	}
	return left.Resource.ID < right.Resource.ID
}

// normalizeImpactResourceIDs validates, deduplicates and sorts a target list.
func normalizeImpactResourceIDs(ids []domain.ResourceID) ([]domain.ResourceID, error) {
	unique := make([]domain.ResourceID, 0, len(ids))
	seen := make(map[domain.ResourceID]struct{}, len(ids))
	for _, id := range ids {
		trimmed := strings.TrimSpace(id)
		if trimmed == "" {
			return nil, app.NewAuthError(app.AuthCodeValidationFailed,
				"a resource id must not be empty")
		}
		if _, duplicate := seen[trimmed]; duplicate {
			continue
		}
		seen[trimmed] = struct{}{}
		unique = append(unique, trimmed)
	}
	sort.Slice(unique, func(i, j int) bool { return unique[i] < unique[j] })
	return unique, nil
}

// normalizeImpactTypes validates and sorts a relationship-type filter.
func normalizeImpactTypes(types []domain.RelationshipType) ([]domain.RelationshipType, error) {
	unique := make([]domain.RelationshipType, 0, len(types))
	seen := make(map[domain.RelationshipType]struct{}, len(types))
	for _, kind := range types {
		if !domain.IsKnownRelationshipType(kind) {
			return nil, app.NewAuthError(app.AuthCodeValidationFailed,
				"an undeclared relationship type was requested")
		}
		if _, duplicate := seen[kind]; duplicate {
			continue
		}
		seen[kind] = struct{}{}
		unique = append(unique, kind)
	}
	sort.Slice(unique, func(i, j int) bool { return unique[i] < unique[j] })
	return unique, nil
}

// normalizeImpactLimit applies the documented page default and ceiling.
func normalizeImpactLimit(limit int) int {
	if limit <= 0 {
		return domain.DefaultImpactLimit
	}
	if limit > domain.MaxImpactLimit {
		return domain.MaxImpactLimit
	}
	return limit
}

// encodeImpactCursor encodes the (depth, identity) continuation tuple.
func encodeImpactCursor(depth int, id domain.ResourceID) string {
	raw := strconv.Itoa(depth) + impactCursorSeparator + id
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// decodeImpactCursor reads a continuation tuple. An empty cursor means "from the beginning" and
// returns a negative depth so the caller can distinguish it from a real depth-zero cursor.
func decodeImpactCursor(cursor string) (int, domain.ResourceID, error) {
	if strings.TrimSpace(cursor) == "" {
		return -1, "", nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, "", fmt.Errorf("the cursor is not valid")
	}
	parts := strings.Split(string(decoded), impactCursorSeparator)
	if len(parts) != 2 {
		return 0, "", fmt.Errorf("the cursor is not valid")
	}
	depth, err := strconv.Atoi(parts[0])
	if err != nil || depth < 0 {
		return 0, "", fmt.Errorf("the cursor is not valid")
	}
	if parts[1] == "" {
		return 0, "", fmt.Errorf("the cursor is not valid")
	}
	return depth, parts[1], nil
}

// requireImpactRead enforces the human read permission and records the refusal.
func (s *Service) requireImpactRead(ctx context.Context, actor app.Actor) error {
	if err := requireGraphRead(actor); err != nil {
		s.recordDenial(ctx, actor, "permission_not_granted")
		return err
	}
	return nil
}

// recordDenial writes a redacted authz.denied event.
//
// The target list is empty on purpose: an event that named the denied resource would turn the
// audit reader into a second path for confirming that an out-of-scope identity exists.
func (s *Service) recordDenial(ctx context.Context, actor app.Actor, reason string) {
	if s.denials == nil {
		return
	}
	if err := s.denials.RecordDenial(ctx, actor, nil, reason); err != nil {
		s.logger.Warn("resource graph denial audit failed",
			slog.String("reason", reason), slog.String("error", err.Error()))
	}
}
