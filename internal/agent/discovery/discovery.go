// Package discovery turns observed host resources into Resource Graph entries.
//
// Issue #17 discovers Docker containers and the Compose projects and services they belong
// to. The package is deliberately separate from the Docker adapter: the adapter answers
// "what is on this host", while this package answers "what identity and lifecycle state does
// that observation have".
//
// # Discovery never adopts
//
// A discovered Compose project starts as `discovered` and is not managed. Managing a project
// changes what the Control Plane is willing to do with it, so it requires a human decision.
// Nothing in this package can promote a project on its own: the only way into `managed` is
// an explicit operator action recorded by the Control Plane.
//
// # Identity is stable, display is not
//
// A container's Resource ID is derived from the Docker container ID, and a Compose project's
// from its project name and node. Renaming a container changes its display name only, so a
// rename is not a delete plus a create. That is what keeps history attached to one identity.
package discovery

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// State is the discovery lifecycle state of a discovered resource.
//
// It is the domain's state, which is itself the contract enum. The lifecycle lives in
// internal/domain because the Agent and the Control Plane must agree on it: the Agent derives
// the state it reports, and the Control Plane resolves a trigger. Two copies would let them
// disagree, and that divergence is exactly a project becoming managed without a decision.
type State = domain.DiscoveryState

// Discovery states, aliased so this package reads locally.
const (
	// StateDiscovered reports a resource found by the Agent and not yet reviewed.
	//
	// It is the default for every new project, so an Agent can never make something managed
	// by reporting it.
	StateDiscovered = domain.DiscoveryStateDiscovered
	// StateManaged reports a project a human confirmed.
	StateManaged = domain.DiscoveryStateManaged
	// StateIgnored reports a project a human chose to exclude.
	//
	// An ignored project is still reported, because "this project exists and was
	// deliberately excluded" is a fact an operator needs.
	StateIgnored = domain.DiscoveryStateIgnored
	// StateSystem reports a project that belongs to the platform itself.
	StateSystem = domain.DiscoveryStateSystem
)

// IsKnownState reports whether the value is a declared discovery state.
func IsKnownState(state State) bool { return domain.IsKnownDiscoveryState(state) }

// Apply returns the single legal target state for a trigger.
func Apply(from State, trigger string) (State, error) {
	return domain.ApplyDiscoveryTrigger(from, trigger)
}

// RequiresOperator reports whether a transition needs a human decision.
func RequiresOperator(from State, trigger string) bool {
	return domain.DiscoveryTransitionRequiresOperator(from, trigger)
}

// IsAutoPromotable reports whether an Agent may reach the target state by reporting it.
func IsAutoPromotable(state State) bool {
	return domain.IsAutoPromotableDiscoveryState(state)
}

// Transition is one legal discovery-state change.
type Transition = domain.DiscoveryTransition

// Transitions is the complete discovery state machine.
var Transitions = domain.DiscoveryTransitions

// ProjectRef identifies one Compose project on one node.
//
// Project names are only unique per node: two hosts can both run a project called "shop", so
// the node is part of the identity rather than an attribute.
type ProjectRef struct {
	NodeID  domain.NodeID
	Project string
}

// Resource is one discovered graph entry with its identity and lifecycle state.
type Resource struct {
	// ID is the stable Resource UUID.
	ID domain.ResourceID
	// Kind is the contract resource kind.
	Kind contract.ResourceKind
	// NodeID owns the resource.
	NodeID domain.NodeID
	// DisplayName is the current human-readable label. It is metadata and may change.
	DisplayName string
	// Visibility is the contract relationship visibility.
	Visibility contract.ResourceVisibility
	// State is the discovery lifecycle state.
	State State
	// Provenance records where the observation came from.
	Provenance domain.ResourceProvenance
}

// Project is one discovered Compose project with its services.
type Project struct {
	Resource
	// ServiceNames are the Compose service names observed in this project, sorted.
	ServiceNames []string
	// WorkingDir is the project working directory label, or empty.
	WorkingDir string
	// ConfigFiles are the Compose file references the label named.
	ConfigFiles []string
	// ContainerIDs are the containers that belong to this project, sorted.
	ContainerIDs []string
}

// Result is one complete discovery observation.
type Result struct {
	// Containers are the discovered container resources, sorted by ID.
	Containers []Resource
	// Projects are the discovered Compose projects, sorted by name.
	Projects []Project
	// Services are the discovered Compose service resources, sorted by project then name.
	Services []Resource
	// Relationships are the typed directed edges implied by this observation, sorted by
	// (from, type, to). Discovery reports `unverified` edges from agent_discovery; it cannot
	// confirm one, and it cannot overwrite an administrator's correction.
	Relationships []domain.RelationshipObservation
	// Incomplete reports that a collector failed, so the snapshot is partial.
	//
	// A partial snapshot never means "these resources are gone": it means "these are the
	// resources that were read", which is why the flag travels with the report.
	Incomplete bool
}

// Derive builds the discovered resources from one container observation.
//
// The function is pure: it takes observed containers and the current per-project states and
// returns the resources. No clock, no network and no storage are involved, so the identity
// and lifecycle rules are testable without any host.
func Derive(nodeID domain.NodeID, containers []adapters.ContainerState, known ProjectStates,
	now domain.Timestamp) Result {
	result := Result{}
	if nodeID == "" {
		return result
	}

	edges := newRelationshipSet(now)
	nodeResourceID := domain.ResourceID(nodeID)
	projects := make(map[string]*projectBuilder)
	containers = append([]adapters.ContainerState(nil), containers...)
	sort.Slice(containers, func(i, j int) bool { return containers[i].ID < containers[j].ID })

	seenContainerIDs := make(map[string]struct{}, len(containers))
	for _, container := range containers {
		id := strings.TrimSpace(container.ID)
		if id == "" {
			continue
		}
		if _, duplicate := seenContainerIDs[id]; duplicate {
			continue
		}
		seenContainerIDs[id] = struct{}{}

		containerID := ContainerResourceID(nodeID, id)
		result.Containers = append(result.Containers, Resource{
			ID:          containerID,
			Kind:        contract.ResourceKindContainer,
			NodeID:      nodeID,
			DisplayName: containerDisplayName(container),
			// A discovered resource is `unverified`: the Agent observed it, but no human has
			// confirmed the edge. Promotion to `active` is a Control Plane decision.
			Visibility: contract.ResourceVisibilityUnverified,
			State:      StateDiscovered,
			Provenance: provenance(now),
		})

		// The containment tree and the runtime placement are both declared edge types. They
		// are not redundant: `contains` is the ownership hierarchy, `runs_on` is where the
		// process actually runs. Reporting both keeps impact analysis from having to infer one
		// from the other.
		edges.add(nodeResourceID, containerID, domain.RelationshipTypeContains)
		edges.add(containerID, nodeResourceID, domain.RelationshipTypeRunsOn)

		project := strings.TrimSpace(container.ComposeProject)
		if project == "" {
			continue
		}
		service := strings.TrimSpace(container.ComposeService)
		if service != "" {
			edges.add(ServiceResourceID(nodeID, project, service), containerID,
				domain.RelationshipTypeContains)
		}
		builder, exists := projects[project]
		if !exists {
			builder = &projectBuilder{name: project}
			projects[project] = builder
		}
		builder.add(container, id)
	}

	projectNames := make([]string, 0, len(projects))
	for name := range projects {
		projectNames = append(projectNames, name)
	}
	sort.Strings(projectNames)

	for _, name := range projectNames {
		builder := projects[name]
		state := known.State(ProjectRef{NodeID: nodeID, Project: name})
		if !IsKnownState(state) || IsAutoPromotable(state) {
			// A project the Control Plane has never seen, or one reported as discovered, is
			// discovered. The Agent cannot report anything else into existence.
			state = StateDiscovered
		}

		services := builder.serviceNames()
		projectID := ProjectResourceID(nodeID, name)
		edges.add(nodeResourceID, projectID, domain.RelationshipTypeContains)
		projectResource := Resource{
			ID:          projectID,
			Kind:        contract.ResourceKindComposeProject,
			NodeID:      nodeID,
			DisplayName: name,
			Visibility:  contract.ResourceVisibilityUnverified,
			State:       state,
			Provenance:  provenance(now),
		}
		result.Projects = append(result.Projects, Project{
			Resource:     projectResource,
			ServiceNames: services,
			WorkingDir:   builder.workingDir,
			ConfigFiles:  builder.configFiles,
			ContainerIDs: builder.containerIDs(),
		})

		for _, service := range services {
			serviceID := ServiceResourceID(nodeID, name, service)
			edges.add(projectID, serviceID, domain.RelationshipTypeContains)
			edges.add(nodeResourceID, serviceID, domain.RelationshipTypeContains)
			edges.add(serviceID, nodeResourceID, domain.RelationshipTypeRunsOn)
			result.Services = append(result.Services, Resource{
				ID:          serviceID,
				Kind:        contract.ResourceKindComposeService,
				NodeID:      nodeID,
				DisplayName: name + "/" + service,
				Visibility:  contract.ResourceVisibilityUnverified,
				State:       state,
				Provenance:  provenance(now),
			})
		}
	}

	result.Relationships = edges.list()
	return result
}

// relationshipSet deduplicates and deterministically orders the edges of one observation.
//
// Deduplication matters because two containers can name the same Compose service or a project
// can be observed through several containers; the same typed edge must appear once.
type relationshipSet struct {
	now   domain.Timestamp
	edges map[domain.RelationshipKey]domain.RelationshipObservation
}

// newRelationshipSet returns an empty set that stamps every edge with one observation instant.
func newRelationshipSet(now domain.Timestamp) *relationshipSet {
	return &relationshipSet{
		now:   now,
		edges: make(map[domain.RelationshipKey]domain.RelationshipObservation),
	}
}

// add records one Agent-discovered edge.
func (s *relationshipSet) add(from, to domain.ResourceID, kind domain.RelationshipType) {
	if from == "" || to == "" || from == to {
		return
	}
	key := domain.RelationshipKey{From: from, To: to, Type: kind}
	if _, exists := s.edges[key]; exists {
		return
	}
	s.edges[key] = domain.RelationshipObservation{
		FromResourceID: from,
		ToResourceID:   to,
		Type:           kind,
		Source:         domain.RelationshipSourceAgentDiscovery,
		Visibility:     domain.RelationshipVisibilityUnverified,
		ObservedAt:     s.now,
	}
}

// list returns the edges sorted by (from, type, to).
func (s *relationshipSet) list() []domain.RelationshipObservation {
	out := make([]domain.RelationshipObservation, 0, len(s.edges))
	for _, edge := range s.edges {
		out = append(out, edge)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].FromResourceID != out[j].FromResourceID {
			return out[i].FromResourceID < out[j].FromResourceID
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].ToResourceID < out[j].ToResourceID
	})
	return out
}

// projectBuilder accumulates one project's observations.
type projectBuilder struct {
	name        string
	services    map[string]struct{}
	containers  map[string]struct{}
	workingDir  string
	configFiles []string
}

func (b *projectBuilder) add(container adapters.ContainerState, containerID string) {
	if b.services == nil {
		b.services = make(map[string]struct{})
		b.containers = make(map[string]struct{})
	}
	b.containers[containerID] = struct{}{}
	if service := strings.TrimSpace(container.ComposeService); service != "" {
		b.services[service] = struct{}{}
	}
	// The first non-empty value wins: every container in a project reports the same
	// working directory and file list, but a container started before a `docker compose`
	// upgrade can be missing the label, so the empty one must not erase the value.
	if b.workingDir == "" {
		b.workingDir = strings.TrimSpace(container.ComposeWorkingDir)
	}
	if len(b.configFiles) == 0 {
		b.configFiles = append([]string(nil), container.ComposeConfigFiles...)
	}
}

// serviceNames returns the sorted service names, always non-nil for a real project.
func (b *projectBuilder) serviceNames() []string {
	names := make([]string, 0, len(b.services))
	for name := range b.services {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// containerIDs returns the sorted container IDs.
func (b *projectBuilder) containerIDs() []string {
	ids := make([]string, 0, len(b.containers))
	for id := range b.containers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// provenance is the observation provenance for one discovery cycle.
func provenance(now domain.Timestamp) domain.ResourceProvenance {
	return domain.ResourceProvenance{
		Source:     contract.RelationshipSourceAgentDiscovery,
		ObservedAt: now,
	}
}

// containerDisplayName builds a bounded, unambiguous label.
//
// The contract caps display names at 256 characters. Truncating rather than failing keeps a
// hostile or accidental long name from rejecting the whole snapshot; the stable Resource ID
// is unaffected, so the resource keeps its identity.
func containerDisplayName(container adapters.ContainerState) string {
	name := strings.TrimSpace(container.Name)
	if name == "" {
		name = strings.TrimSpace(container.ID)
	}
	if name == "" {
		name = "container"
	}
	if image := strings.TrimSpace(container.Image); image != "" {
		name += " (" + image + ")"
	}
	return truncate(name, 256)
}

// truncate shortens a value to at most limit characters on a rune boundary.
func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

// ContainerResourceID derives the stable Resource UUID for a container.
//
// Deriving it from the daemon's container ID is what makes a rename a metadata change: the
// ID stays the same, so history and relationships follow the container instead of orphaning.
// The node is part of the derivation because container IDs are only unique per daemon.
func ContainerResourceID(nodeID domain.NodeID, containerID string) domain.ResourceID {
	return derivedID("container", nodeID, containerID)
}

// ProjectResourceID derives the stable Resource UUID for a Compose project.
//
// The project name is only unique per node, so the node participates in the identity.
func ProjectResourceID(nodeID domain.NodeID, project string) domain.ResourceID {
	return derivedID("compose_project", nodeID, project)
}

// ServiceResourceID derives the stable Resource UUID for a Compose service.
func ServiceResourceID(nodeID domain.NodeID, project, service string) domain.ResourceID {
	return derivedID("compose_service", nodeID, project, service)
}

// derivedID builds a deterministic UUID in the name-based shape from the identity parts.
//
// A name-based UUID is used rather than a random one so the same observation always yields
// the same resource: a restart, a second Agent or a re-collection produces the same ID
// instead of a duplicate resource. The separator is a NUL byte, which cannot appear in a
// node ID, a project name or a container ID, so two different tuples cannot collide by
// concatenation.
func derivedID(kind string, parts ...string) domain.ResourceID {
	digest := sha256.New()
	digest.Write([]byte("fleetops-discovery\x00"))
	digest.Write([]byte(kind))
	for _, part := range parts {
		digest.Write([]byte{0})
		digest.Write([]byte(part))
	}
	sum := digest.Sum(nil)

	// Format as a version-5-style UUID so the value satisfies the contract's `format: uuid`
	// while remaining a pure function of the identity parts.
	var raw [16]byte
	copy(raw[:], sum[:16])
	raw[6] = (raw[6] & 0x0f) | 0x50
	raw[8] = (raw[8] & 0x3f) | 0x80

	hexed := make([]byte, 32)
	hex.Encode(hexed, raw[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hexed[0:8], hexed[8:12], hexed[12:16], hexed[16:20], hexed[20:32])
}

// ProjectStates answers the discovery state of a project as last decided by a human.
//
// It is an interface rather than a map so the Agent can keep the decision in its local
// store, and a test can present a table. The Agent never derives a managed state itself.
type ProjectStates interface {
	// State returns the state the Control Plane last confirmed for the project, or
	// StateDiscovered when it has none.
	State(ref ProjectRef) State
}

// MapStates is the in-memory ProjectStates used by tests and by the Agent's cache.
type MapStates map[ProjectRef]State

// State implements ProjectStates.
func (m MapStates) State(ref ProjectRef) State {
	if state, found := m[ref]; found {
		return state
	}
	return StateDiscovered
}

// Set records one decided state. It reports false for an undeclared value.
func (m MapStates) Set(ref ProjectRef, state State) bool {
	if !IsKnownState(state) {
		return false
	}
	m[ref] = state
	return true
}
