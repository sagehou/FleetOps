package disasterrecovery

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// StoreStateSource builds the application-state half of a batch from the Control Plane's
// authoritative projections.
//
// It reads exactly what a restore has to know how to recreate: the node configuration, the public
// Agent identities, the credential references, the configuration fingerprints and the effective
// Resource Graph edges. It never reads a secret value: Agent credentials are stored as hashes and
// are referenced by identity, and drift payloads are intentionally omitted.
type StoreStateSource struct {
	store persistence.Store
}

// NewStoreStateSource validates the store and returns the production state source.
func NewStoreStateSource(store persistence.Store) (*StoreStateSource, error) {
	if store == nil {
		return nil, newErrorf(domain.DRCodeInvalidConfiguration,
			"a store is required to produce application-state snapshots")
	}
	return &StoreStateSource{store: store}, nil
}

// statePageLimit bounds one page of per-node reads. A host with more identities, drift records or
// edges than one page still gets a complete shard; the source pages until the repository reports
// no more.
const statePageLimit = 200

// Snapshot builds the state document for one batch.
func (s *StoreStateSource) Snapshot(ctx context.Context, batchID string, now time.Time) (StateDocument, error) {
	if strings.TrimSpace(batchID) == "" {
		return StateDocument{}, newErrorf(domain.DRCodeInvalidConfiguration,
			"a batch id is required for an application-state snapshot")
	}
	applied, _, err := s.store.SchemaVersion(ctx)
	if err != nil {
		return StateDocument{}, fmt.Errorf("read schema version for application-state snapshot: %w", err)
	}
	nodes, err := s.listNodes(ctx)
	if err != nil {
		return StateDocument{}, err
	}
	shards := make([]StateShard, 0, len(nodes))
	for index := range nodes {
		shard, err := s.nodeShard(ctx, nodes[index])
		if err != nil {
			return StateDocument{}, fmt.Errorf("application-state shard for node %s: %w", nodes[index].ID, err)
		}
		shards = append(shards, shard)
	}
	return StateDocument{
		Version:       StateDocumentVersion,
		BatchID:       batchID,
		CreatedAt:     now.UTC().Format(time.RFC3339Nano),
		SchemaVersion: applied,
		Shards:        shards,
	}, nil
}

func (s *StoreStateSource) listNodes(ctx context.Context) ([]domain.Node, error) {
	nodes := make([]domain.Node, 0, statePageLimit)
	cursor := ""
	for pages := 0; ; pages++ {
		if pages >= maxStatePages {
			return nil, fmt.Errorf("application-state node listing exceeded %d pages", maxStatePages)
		}
		page, err := s.store.Nodes().ListNodes(ctx, persistence.NodeFilter{Unrestricted: true},
			persistence.Page{Cursor: cursor, Limit: statePageLimit})
		if err != nil {
			return nil, fmt.Errorf("list nodes for application-state snapshot: %w", err)
		}
		nodes = append(nodes, page.Items...)
		if !page.HasMore || page.NextCursor == "" {
			return nodes, nil
		}
		cursor = page.NextCursor
	}
}

func (s *StoreStateSource) nodeShard(ctx context.Context, node domain.Node) (StateShard, error) {
	shard := StateShard{
		NodeID:          node.ID,
		DisplayName:     node.DisplayName,
		Hostname:        node.Hostname,
		Status:          string(node.Status()),
		AgentRegistered: node.AgentRegistered,
		Tags:            append([]string(nil), node.Tags...),
		Platform:        platformRef(node.Platform),
		ClockSync:       clockSyncRef(node.ClockSync),
	}
	if node.NodeGroupID != nil {
		shard.NodeGroupID = *node.NodeGroupID
	}
	identities, err := s.identities(ctx, node.ID)
	if err != nil {
		return StateShard{}, err
	}
	shard.AgentIdentities = identities
	for _, identity := range identities {
		credentials, err := s.credentials(ctx, identity.ID)
		if err != nil {
			return StateShard{}, err
		}
		shard.Credentials = append(shard.Credentials, credentials...)
	}
	fingerprints, err := s.drifts(ctx, node.ID)
	if err != nil {
		return StateShard{}, err
	}
	shard.ConfigFingerprints = fingerprints
	resources, relationships, err := s.relationships(ctx, node.ID)
	if err != nil {
		return StateShard{}, err
	}
	shard.Resources = resources
	shard.Relationships = relationships
	return shard, nil
}

func (s *StoreStateSource) identities(ctx context.Context, nodeID domain.NodeID) ([]StateIdentityRef, error) {
	refs := make([]StateIdentityRef, 0, 4)
	cursor := ""
	for pages := 0; ; pages++ {
		if pages >= maxStatePages {
			return nil, fmt.Errorf("application-state identity listing exceeded %d pages", maxStatePages)
		}
		page, err := s.store.Agents().ListAgentIdentities(ctx,
			persistence.AgentFilter{NodeID: &nodeID, Unrestricted: true},
			persistence.Page{Cursor: cursor, Limit: statePageLimit})
		if err != nil {
			return nil, fmt.Errorf("list agent identities for node %s: %w", nodeID, err)
		}
		for _, identity := range page.Items {
			refs = append(refs, identityRef(identity))
		}
		if !page.HasMore || page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	sort.SliceStable(refs, func(i, j int) bool { return refs[i].ID < refs[j].ID })
	return refs, nil
}

func (s *StoreStateSource) credentials(ctx context.Context,
	agentID domain.AgentIdentityID) ([]StateCredentialRef, error) {
	records, err := s.store.Credentials().ListCredentials(ctx, agentID)
	if err != nil {
		return nil, fmt.Errorf("list credential references for agent %s: %w", agentID, err)
	}
	refs := make([]StateCredentialRef, 0, len(records))
	for _, record := range records {
		refs = append(refs, credentialRef(record))
	}
	sort.SliceStable(refs, func(i, j int) bool { return refs[i].ID < refs[j].ID })
	return refs, nil
}

func (s *StoreStateSource) drifts(ctx context.Context, nodeID domain.NodeID) ([]StateConfigRef, error) {
	refs := make([]StateConfigRef, 0, 4)
	cursor := ""
	for pages := 0; ; pages++ {
		if pages >= maxStatePages {
			return nil, fmt.Errorf("application-state drift listing exceeded %d pages", maxStatePages)
		}
		page, err := s.store.Drift().ListDrifts(ctx,
			persistence.DriftFilter{NodeID: &nodeID, Unrestricted: true},
			persistence.Page{Cursor: cursor, Limit: statePageLimit})
		if err != nil {
			return nil, fmt.Errorf("list drifts for node %s: %w", nodeID, err)
		}
		for _, record := range page.Items {
			refs = append(refs, configRef(record))
		}
		if !page.HasMore || page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].Kind != refs[j].Kind {
			return refs[i].Kind < refs[j].Kind
		}
		return refs[i].ResourceKey < refs[j].ResourceKey
	})
	return refs, nil
}

func (s *StoreStateSource) relationships(ctx context.Context,
	nodeID domain.NodeID) ([]StateResourceRef, []StateRelationshipRef, error) {
	relationships := make([]StateRelationshipRef, 0, 8)
	resourceIDs := make(map[domain.ResourceID]struct{})
	cursor := ""
	for pages := 0; ; pages++ {
		if pages >= maxStatePages {
			return nil, nil, fmt.Errorf("application-state relationship listing exceeded %d pages",
				maxStatePages)
		}
		page, err := s.store.ResourceGraph().ListRelationships(ctx,
			persistence.RelationshipFilter{NodeID: &nodeID, Unrestricted: true},
			persistence.Page{Cursor: cursor, Limit: statePageLimit})
		if err != nil {
			return nil, nil, fmt.Errorf("list relationships for node %s: %w", nodeID, err)
		}
		for _, edge := range page.Items {
			relationships = append(relationships, relationshipRef(edge))
			resourceIDs[edge.FromResourceID] = struct{}{}
			resourceIDs[edge.ToResourceID] = struct{}{}
		}
		if !page.HasMore || page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	ids := make([]domain.ResourceID, 0, len(resourceIDs))
	for resourceID := range resourceIDs {
		ids = append(ids, resourceID)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	refs := make([]StateResourceRef, 0, len(ids))
	for start := 0; start < len(ids); start += statePageLimit {
		end := start + statePageLimit
		if end > len(ids) {
			end = len(ids)
		}
		graph, err := s.store.ResourceGraph().GraphResources(ctx, ids[start:end])
		if err != nil {
			return nil, nil, fmt.Errorf("read resource identity for node %s: %w", nodeID, err)
		}
		for _, resource := range graph {
			refs = append(refs, resourceRef(resource))
		}
	}
	sort.SliceStable(relationships, func(i, j int) bool {
		if relationships[i].FromResourceID != relationships[j].FromResourceID {
			return relationships[i].FromResourceID < relationships[j].FromResourceID
		}
		if relationships[i].ToResourceID != relationships[j].ToResourceID {
			return relationships[i].ToResourceID < relationships[j].ToResourceID
		}
		return relationships[i].Type < relationships[j].Type
	})
	return refs, relationships, nil
}

const maxStatePages = 1000

func platformRef(info domain.PlatformInfo) *StatePlatform {
	if info.OS == "" && info.Kernel == "" && info.Architecture == "" && info.Virtualization == "" {
		return nil
	}
	return &StatePlatform{
		OS:             info.OS,
		OSVersion:      info.OSVersion,
		Kernel:         info.Kernel,
		Architecture:   info.Architecture,
		Virtualization: info.Virtualization,
	}
}

func clockSyncRef(state domain.ClockSyncState) *StateClockSync {
	if state.Confidence == "" && !state.Synchronized {
		return nil
	}
	return &StateClockSync{
		Synchronized:  state.Synchronized,
		OffsetSeconds: state.OffsetSeconds,
		Confidence:    state.Confidence,
	}
}

func identityRef(identity domain.AgentIdentity) StateIdentityRef {
	ref := StateIdentityRef{
		ID:                   identity.ID,
		DisplayName:          identity.DisplayName,
		KeyAlgorithm:         string(identity.KeyAlgorithm),
		PublicKeyFingerprint: identity.PublicKeyFingerprint,
		Status:               string(identity.Status()),
		OwningUserID:         string(identity.OwningUserID),
		AgentVersion:         identity.AgentVersion,
		LastSeenAt:           formatInstantPtr(identity.LastSeenAt),
		RevokedAt:            formatInstantPtr(identity.RevokedAt),
		RevocationReason:     identity.RevocationReason,
	}
	for _, capability := range identity.Capabilities {
		ref.Capabilities = append(ref.Capabilities, string(capability.Kind))
	}
	for _, scope := range identity.EffectiveScope {
		ref.EffectiveScope = append(ref.EffectiveScope, StateScopeRef{Type: string(scope.Type), ID: scope.ID})
	}
	return ref
}

func credentialRef(record domain.AgentCredential) StateCredentialRef {
	return StateCredentialRef{
		ID:               record.ID,
		Kind:             string(record.Kind),
		Name:             record.Name,
		Status:           string(record.Status),
		ClientID:         record.ClientID,
		Issuer:           record.Issuer,
		ExpiresAt:        formatInstantPtr(record.ExpiresAt),
		CreatedAt:        formatInstant(record.CreatedAt),
		RevokedAt:        formatInstantPtr(record.RevokedAt),
		RevocationReason: record.RevocationReason,
	}
}

func configRef(record domain.DriftRecord) StateConfigRef {
	return StateConfigRef{
		Kind:               record.Kind,
		ResourceKey:        record.ResourceKey,
		ResourceID:         stringPtrValue(record.ResourceID),
		DisplayName:        record.DisplayName,
		State:              string(record.State),
		ChangeType:         record.ChangeType,
		Classification:     record.Classification,
		Severity:           string(record.Severity),
		FingerprintVersion: record.FingerprintVersion,
		DiffDigest:         record.DiffDigest,
		FieldCount:         record.FieldCount,
		LastDetectedAt:     formatInstant(record.LastDetectedAt),
	}
}

func resourceRef(resource persistence.GraphResource) StateResourceRef {
	return StateResourceRef{
		ResourceID:  resource.ResourceID,
		Kind:        string(resource.Kind),
		NodeID:      stringPtrValue(resource.NodeID),
		NodeGroupID: stringPtrValue(resource.NodeGroupID),
		DisplayName: resource.DisplayName,
		Visibility:  string(resource.Visibility),
	}
}

func relationshipRef(edge domain.Relationship) StateRelationshipRef {
	return StateRelationshipRef{
		FromResourceID: edge.FromResourceID,
		ToResourceID:   edge.ToResourceID,
		Type:           string(edge.Type),
		Visibility:     string(edge.Visibility),
		Source:         string(edge.Source),
		Confidence:     edge.Confidence,
		ObservedAt:     formatInstant(edge.ObservedAt),
		ConfirmedAt:    formatInstantPtr(edge.ConfirmedAt),
	}
}

func formatInstant(value domain.Timestamp) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func formatInstantPtr(value *domain.Timestamp) string {
	if value == nil || value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func stringPtrValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
