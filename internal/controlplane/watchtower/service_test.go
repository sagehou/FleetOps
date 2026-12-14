package watchtower_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlwatchtower "github.com/sagehou/FleetOps/internal/controlplane/watchtower"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	shared "github.com/sagehou/FleetOps/internal/watchtower"
)

const (
	serviceUserID = "b1111111-1111-4111-8111-111111111111"
	serviceNodeID = domain.NodeID("b2222222-2222-4222-8222-222222222222")
	serviceAgent  = domain.AgentIdentityID("b3333333-3333-4333-8333-333333333333")
)

func serviceStore(t *testing.T) *sqlitestore.Store {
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
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID:       serviceUserID,
		Username: "watchtower-viewer",
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	node, err := domain.NewNode(serviceNodeID, "watchtower-host", time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	identity, err := domain.NewAgentIdentity(serviceAgent, serviceNodeID, "fingerprint-watchtower",
		contract.AgentKeyAlgorithmMLDsaX65, time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("construct agent: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, serviceUserID); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("activate agent: %v", err)
	}
	if err := store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("store agent: %v", err)
	}
	return store
}

func seedWatchtowerProjection(t *testing.T, store *sqlitestore.Store) {
	t.Helper()
	ctx := context.Background()
	scan := time.Date(2026, 12, 13, 10, 5, 0, 0, time.UTC)
	observation, err := shared.MarshalObservation(shared.ObservationPayload{
		Version:     shared.PayloadVersion,
		State:       shared.StateAvailable,
		Detail:      shared.DetailWatchtowerFound,
		CollectedAt: scan,
		Instances: []shared.Instance{{
			ContainerID:    "watchtower-container",
			Name:           "watchtower",
			Image:          "containrrr/watchtower:1.7.1",
			Version:        "1.7.1",
			VersionKnown:   true,
			Status:         "running",
			Health:         "healthy",
			LastActivityAt: &scan,
			LastScanAt:     &scan,
		}},
	})
	if err != nil {
		t.Fatalf("marshal observation: %v", err)
	}
	node := serviceNodeID
	if _, err := store.Telemetry().ApplyEventReport(ctx, domain.EventReport{
		BatchID: "service-observation-batch",
		NodeID:  serviceNodeID,
		AgentID: serviceAgent,
		Events: []domain.Event{{
			ID:         "service-observation-event",
			Type:       contract.EventTypeWatchtowerObserved,
			Severity:   contract.SeverityInfo,
			OccurredAt: scan,
			NodeID:     &node,
			Source:     shared.EventSource,
			Payload:    observation,
		}},
	}, scan.Add(time.Minute)); err != nil {
		t.Fatalf("apply observation: %v", err)
	}
	update, err := shared.MarshalUpdate(shared.UpdatePayload{
		Version:                     shared.PayloadVersion,
		UpdateID:                    "c1111111-1111-4111-8111-111111111111",
		WatchtowerContainerID:       "watchtower-container",
		ContainerKey:                "compose:shop/web",
		ContainerResourceID:         "c2222222-2222-4222-8222-222222222222",
		PreviousContainerResourceID: "c3333333-3333-4333-8333-333333333333",
		ContainerName:               "web",
		ComposeProject:              "shop",
		ComposeService:              "web",
		Image:                       "nginx:1.27",
		PreviousDigest:              "sha256:old",
		ImageDigest:                 "sha256:new",
		Outcome:                     shared.OutcomeSucceeded,
		ScanAt:                      scan,
		ObservedAt:                  scan,
	})
	if err != nil {
		t.Fatalf("marshal update: %v", err)
	}
	if _, err := store.Telemetry().ApplyEventReport(ctx, domain.EventReport{
		BatchID: "service-update-batch",
		NodeID:  serviceNodeID,
		AgentID: serviceAgent,
		Events: []domain.Event{{
			ID:         "service-update-event",
			Type:       contract.EventTypeWatchtowerUpdateDetected,
			Severity:   contract.SeverityInfo,
			OccurredAt: scan,
			NodeID:     &node,
			Source:     shared.EventSource,
			Payload:    update,
		}},
	}, scan.Add(time.Minute)); err != nil {
		t.Fatalf("apply update: %v", err)
	}
}

func readActor() app.Actor {
	return app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: serviceUserID},
		Permissions: []domain.Permission{domain.PermissionResourcesRead},
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
	}
}

func TestWatchtowerReadBackReturnsStatusInstancesAndUpdates(t *testing.T) {
	t.Parallel()

	store := serviceStore(t)
	seedWatchtowerProjection(t, store)
	service, err := controlwatchtower.New(controlwatchtower.Config{Store: store})
	if err != nil {
		t.Fatalf("build service: %v", err)
	}
	ctx := context.Background()
	actor := readActor()
	status, err := service.GetStatus(ctx, actor, serviceNodeID)
	if err != nil {
		t.Fatalf("get status: %v", err)
	}
	if status.State != shared.StateAvailable || status.InstanceCount != 1 {
		t.Errorf("status = %+v", status)
	}
	instances, err := service.ListInstances(ctx, actor, serviceNodeID)
	if err != nil {
		t.Fatalf("list instances: %v", err)
	}
	if len(instances) != 1 || instances[0].ContainerID != "watchtower-container" {
		t.Errorf("instances = %+v", instances)
	}
	nodeID := serviceNodeID
	result, err := service.ListUpdates(ctx, actor, app.WatchtowerFilter{NodeID: &nodeID},
		app.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("list updates: %v", err)
	}
	if len(result.Items) != 1 {
		t.Fatalf("updates = %d, want 1", len(result.Items))
	}
	update := result.Items[0]
	if update.PreviousDigest != "sha256:old" || update.ImageDigest != "sha256:new" {
		t.Errorf("digests = %q -> %q", update.PreviousDigest, update.ImageDigest)
	}
	if update.AuditSequence < 1 {
		t.Error("the read-back update has no audit sequence")
	}
}

func TestWatchtowerReadBackRequiresHumanScopeAndPermission(t *testing.T) {
	t.Parallel()

	store := serviceStore(t)
	seedWatchtowerProjection(t, store)
	service, err := controlwatchtower.New(controlwatchtower.Config{Store: store})
	if err != nil {
		t.Fatalf("build service: %v", err)
	}
	ctx := context.Background()

	agentActor := readActor()
	agentActor.Principal.Kind = contract.PrincipalKindAgent
	if _, err := service.GetStatus(ctx, agentActor, serviceNodeID); !isDenied(err) {
		t.Errorf("agent read error = %v, want permission_denied", err)
	}

	viewer := readActor()
	viewer.Permissions = []domain.Permission{}
	if _, err := service.GetStatus(ctx, viewer, serviceNodeID); !isDenied(err) {
		t.Errorf("permissionless read error = %v, want permission_denied", err)
	}

	outsider := readActor()
	outsider.Scopes = []domain.ResourceScope{{
		Type: contract.ScopeTypeNode,
		ID:   "d1111111-1111-4111-8111-111111111111",
	}}
	if _, err := service.GetStatus(ctx, outsider, serviceNodeID); !isNotFound(err) {
		t.Errorf("out-of-scope read error = %v, want not_found", err)
	}

	// A node that has never reported is not the same fact as a reported `not_installed`.
	emptyStore := serviceStore(t)
	emptyService, err := controlwatchtower.New(controlwatchtower.Config{Store: emptyStore})
	if err != nil {
		t.Fatalf("build empty service: %v", err)
	}
	if _, err := emptyService.GetStatus(ctx, readActor(), serviceNodeID); !isNotFound(err) {
		t.Errorf("unreported node error = %v, want not_found", err)
	}
}

func isDenied(err error) bool {
	var authErr *app.AuthError
	return errors.As(err, &authErr) && authErr.Code == app.AuthCodePermissionDenied
}

func isNotFound(err error) bool {
	var authErr *app.AuthError
	return errors.As(err, &authErr) && authErr.Code == app.AuthCodeNotFound
}
