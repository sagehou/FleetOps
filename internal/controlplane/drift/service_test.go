package drift_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controldrift "github.com/sagehou/FleetOps/internal/controlplane/drift"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	coredrift "github.com/sagehou/FleetOps/internal/drift"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

var driftNow = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

type driftFixture struct {
	service *controldrift.Service
	store   *sqlitestore.Store
	owner   app.Actor
	node    domain.Node
}

func newDriftFixture(t *testing.T) *driftFixture {
	t.Helper()
	ctx := context.Background()
	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	ownerID := domain.UserID("21111111-1111-4111-8111-111111111111")
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: ownerID, Username: "owner", DisplayName: "Owner", Status: persistence.UserStatusActive,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	nodeID := domain.NodeID("22222222-2222-4222-8222-222222222222")
	node, err := domain.NewNode(nodeID, "drift-node", driftNow)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	stored, err := store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		t.Fatalf("read node: %v", err)
	}
	agentID := domain.AgentIdentityID("23333333-3333-4333-8333-333333333333")
	identity, err := domain.NewAgentIdentity(agentID, nodeID, "drift-fingerprint",
		contract.AgentKeyAlgorithmMLDsaX65, driftNow)
	if err != nil {
		t.Fatalf("build agent identity: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, ownerID); err != nil {
		t.Fatalf("create agent identity: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", driftNow); err != nil {
		t.Fatalf("activate agent identity: %v", err)
	}
	if err := store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("store active agent identity: %v", err)
	}
	service, err := controldrift.New(controldrift.Config{Store: store})
	if err != nil {
		t.Fatalf("build drift service: %v", err)
	}
	return &driftFixture{
		service: service,
		store:   store,
		owner: app.Actor{
			Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: ownerID, DisplayName: "owner"},
			Role:      domain.RoleOwner,
			Scopes:    []domain.ResourceScope{domain.InstanceScope()},
		},
		node: stored,
	}
}

func (f *driftFixture) ingest(t *testing.T, eventID string, change coredrift.Change) {
	t.Helper()
	payload := change.Payload(1, 5*time.Minute)
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("encode payload: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(encoded, &raw); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	resourceID := change.ResourceID
	event := domain.Event{
		ID:         eventID,
		Type:       contract.EventTypeConfigDriftDetected,
		Severity:   contract.SeverityWarning,
		OccurredAt: driftNow,
		NodeID:     &f.node.ID,
		ResourceID: &resourceID,
		Source:     "agent_drift",
		Payload:    raw,
	}
	_, err = f.store.Telemetry().ApplyEventReport(context.Background(), domain.EventReport{
		BatchID: "batch-" + eventID,
		NodeID:  f.node.ID,
		AgentID: domain.AgentIdentityID("23333333-3333-4333-8333-333333333333"),
		Events:  []domain.Event{event},
	}, driftNow)
	if err != nil {
		t.Fatalf("ingest drift event: %v", err)
	}
}

func driftChange(image string) coredrift.Change {
	return coredrift.Change{
		Kind:           coredrift.KindDockerContainer,
		Key:            "container-1",
		ResourceID:     "24444444-4444-4444-8444-444444444444",
		DisplayName:    "api-1",
		Type:           coredrift.ChangeModified,
		Classification: coredrift.ClassificationUnplanned,
		Fields: []coredrift.FieldChange{{
			Field: "image", Change: coredrift.ChangeModified, Before: "nginx:1.27", After: image,
		}},
		DiffDigest: "sha256:" + image,
	}
}

func TestDriftServiceReadsBackUnderTheCallersScope(t *testing.T) {
	t.Parallel()
	f := newDriftFixture(t)
	f.ingest(t, "event-service-1", driftChange("nginx:1.28"))

	result, err := f.service.ListDrifts(context.Background(), f.owner,
		app.DriftFilter{NodeID: &f.node.ID}, app.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("list drift: %v", err)
	}
	if len(result.Items) != 1 || result.Items[0].ResourceKey != "container-1" {
		t.Fatalf("items = %+v, want the container record", result.Items)
	}
	record, err := f.service.GetDrift(context.Background(), f.owner, f.node.ID,
		string(coredrift.KindDockerContainer), "container-1")
	if err != nil {
		t.Fatalf("get drift: %v", err)
	}
	if record.State != domain.DriftStateActive {
		t.Fatalf("state = %s, want active", record.State)
	}
	summaries, err := f.service.SummarizeDrifts(context.Background(), f.owner,
		app.DriftFilter{NodeID: &f.node.ID})
	if err != nil {
		t.Fatalf("summarise drift: %v", err)
	}
	if len(summaries) != 1 || summaries[0].Kind != string(coredrift.KindDockerContainer) {
		t.Fatalf("summaries = %+v, want one container bucket", summaries)
	}
}

func TestDriftServiceIsDenyByDefault(t *testing.T) {
	t.Parallel()
	f := newDriftFixture(t)
	f.ingest(t, "event-deny", driftChange("nginx:1.28"))
	unprivileged := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: "no-role"},
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
	}
	assertDenied := func(t *testing.T, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("an unprivileged caller was allowed")
		}
		var authErr *app.AuthError
		if !asAuthError(err, &authErr) || authErr.Code != app.AuthCodePermissionDenied {
			t.Fatalf("error = %v, want permission_denied", err)
		}
	}
	_, err := f.service.ListDrifts(context.Background(), unprivileged,
		app.DriftFilter{NodeID: &f.node.ID}, app.PageRequest{Limit: 10})
	assertDenied(t, err)
	_, err = f.service.SummarizeDrifts(context.Background(), unprivileged, app.DriftFilter{})
	assertDenied(t, err)
	_, err = f.service.GetDrift(context.Background(), unprivileged, f.node.ID,
		string(coredrift.KindDockerContainer), "container-1")
	assertDenied(t, err)

	agentActor := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent"},
		Role:      domain.RoleOwner,
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
	}
	_, err = f.service.ListDrifts(context.Background(), agentActor, app.DriftFilter{}, app.PageRequest{Limit: 10})
	assertDenied(t, err)
}

func TestDriftServiceRefusesANodeOutsideTheScope(t *testing.T) {
	t.Parallel()
	f := newDriftFixture(t)
	f.ingest(t, "event-scope", driftChange("nginx:1.28"))
	otherNode := domain.NodeID("25555555-5555-4555-8555-555555555555")
	nodeScoped := f.owner
	nodeScoped.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: f.node.ID}}
	_, err := f.service.ListDrifts(context.Background(), nodeScoped,
		app.DriftFilter{NodeID: &otherNode}, app.PageRequest{Limit: 10})
	if err == nil {
		t.Fatal("a node filter outside the caller's scope was accepted")
	}
	var authErr *app.AuthError
	if !asAuthError(err, &authErr) || authErr.Code != app.AuthCodeNotFound {
		t.Fatalf("error = %v, want not_found", err)
	}
}

func TestDriftServiceNodeVisibilityBeforePaging(t *testing.T) {
	t.Parallel()
	f := newDriftFixture(t)
	missing := domain.NodeID("25555555-5555-4555-8555-555555555555")
	group := f.owner
	group.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: "other-group"}}
	for _, tc := range []struct {
		actor app.Actor
		id    domain.NodeID
	}{{group, f.node.ID}, {group, missing}, {f.owner, missing}} {
		_, err := f.service.ListDrifts(t.Context(), tc.actor, app.DriftFilter{NodeID: &tc.id}, app.PageRequest{})
		authErr, ok := app.AsAuthError(err)
		if !ok || authErr.Code != app.AuthCodeNotFound {
			t.Fatalf("hidden or missing node returned %v", err)
		}
	}
	result, err := f.service.ListDrifts(t.Context(), f.owner, app.DriftFilter{NodeID: &f.node.ID}, app.PageRequest{})
	if err != nil || len(result.Items) != 0 {
		t.Fatalf("visible node without drift: %v, %d records", err, len(result.Items))
	}
}

func TestDriftServiceRefusesUndeclaredFilterValues(t *testing.T) {
	t.Parallel()
	f := newDriftFixture(t)
	for _, cursor := range []string{"!", "YQ", "Hx8"} {
		_, err := f.service.ListDrifts(t.Context(), f.owner, app.DriftFilter{}, app.PageRequest{Cursor: cursor})
		authErr, ok := app.AsAuthError(err)
		if !ok || authErr.Code != app.AuthCodeValidationFailed {
			t.Fatalf("invalid cursor returned %v", err)
		}
	}
	for _, filter := range []app.DriftFilter{
		{Kinds: []string{"unknown_kind"}},
		{States: []domain.DriftState{"unknown_state"}},
		{Classifications: []string{"unknown_classification"}},
	} {
		_, err := f.service.ListDrifts(context.Background(), f.owner, filter, app.PageRequest{Limit: 10})
		if err == nil {
			t.Fatalf("filter %+v was accepted", filter)
		}
	}
}

// asAuthError is errors.As, kept as a helper so the assertions above stay one line each.
func asAuthError(err error, target **app.AuthError) bool {
	return errors.As(err, target)
}

func TestDriftEventRoutesToTheNotificationPipeline(t *testing.T) {
	t.Parallel()
	var found bool
	for _, route := range domain.DefaultNotificationRoutes() {
		if route.EventType == contract.EventTypeConfigDriftDetected &&
			route.Kind == domain.NotificationKindAlert {
			found = true
			if !route.Admit(contract.SeverityWarning) {
				t.Error("a warning drift event is filtered by the notification route")
			}
			if route.Admit(contract.SeverityInfo) {
				t.Error("an expected (info) drift event would page an operator")
			}
		}
	}
	if !found {
		t.Fatal("config.drift_detected has no notification route")
	}
}
