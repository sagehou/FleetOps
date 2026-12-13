package sqlitestore_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/fstest"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/packages"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/migrate"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

func packageStateFixture(nodeID domain.NodeID, collectedAt time.Time,
	candidate string) domain.PackageUpdateState {
	return domain.PackageUpdateState{
		NodeID:  nodeID,
		Manager: "apt",
		Distribution: domain.PackageDistribution{
			ID: "ubuntu", Version: "24.04", Like: []string{"debian"},
		},
		Supported:   true,
		State:       domain.PackageAvailabilityAvailable,
		Detail:      "collected",
		CollectedAt: collectedAt,
		ReceivedAt:  collectedAt.Add(time.Minute),
		Updates: []domain.PackageUpdate{{
			Name: "libssl3", Architecture: "amd64", CurrentVersion: "3.0.2-1",
			CandidateVersion: candidate, Repository: "Ubuntu:24.04/noble-security",
			Security: true, SecuritySource: "repository", Kind: domain.PackageUpdateKindLibrary,
		}},
		Disk:              domain.PackageDisk{Known: true, Path: "/", FreeBytes: 10, TotalBytes: 20},
		MetadataCacheOnly: true,
	}
}

func packageEvent(t *testing.T, nodeID domain.NodeID, agentID domain.AgentIdentityID, eventID, batchID string,
	state domain.PackageUpdateState) domain.EventReport {
	t.Helper()
	payload, err := packages.PayloadFromState(state)
	if err != nil {
		t.Fatalf("PayloadFromState: %v", err)
	}
	raw, err := packages.MarshalPayload(payload)
	if err != nil {
		t.Fatalf("MarshalPayload: %v", err)
	}
	node := nodeID
	return domain.EventReport{
		BatchID: batchID,
		NodeID:  nodeID,
		AgentID: agentID,
		Events: []domain.Event{{
			ID:         domain.EventID(eventID),
			Type:       contract.EventTypePackageUpdatesDetected,
			Severity:   contract.SeverityInfo,
			OccurredAt: state.CollectedAt,
			NodeID:     &node,
			Source:     packages.EventSource,
			Payload:    raw,
		}},
	}
}

func TestPackageUpdateStateRoundTrips(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	const nodeID = domain.NodeID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	seedTelemetryNode(t, store, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", nodeID,
		"cccccccc-cccc-4ccc-8ccc-cccccccccccc")
	collectedAt := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	state := packageStateFixture(nodeID, collectedAt, "3.0.2-2")
	if err := store.Packages().SavePackageUpdateState(ctx, state); err != nil {
		t.Fatalf("SavePackageUpdateState: %v", err)
	}
	read, err := store.Packages().GetPackageUpdateState(ctx, nodeID)
	if err != nil {
		t.Fatalf("GetPackageUpdateState: %v", err)
	}
	if read.NodeID != nodeID || read.Manager != "apt" || len(read.Updates) != 1 {
		t.Fatalf("state = %+v", read)
	}
	if read.Updates[0].CandidateVersion != "3.0.2-2" || !read.Updates[0].Security {
		t.Errorf("update = %+v", read.Updates[0])
	}
	if !read.CollectedAt.Equal(collectedAt) || !read.ReceivedAt.Equal(state.ReceivedAt) {
		t.Errorf("timestamps = %s/%s", read.CollectedAt, read.ReceivedAt)
	}
}

func TestPackageProjectionIsIdempotentAndKeepsTheNewestObservation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	const (
		userID  = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
		nodeID  = domain.NodeID("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
		agentID = domain.AgentIdentityID("ffffffff-ffff-4fff-8fff-ffffffffffff")
	)
	seedTelemetryNode(t, store, userID, nodeID, agentID)
	base := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	first := packageStateFixture(nodeID, base, "3.0.2-2")
	report := packageEvent(t, nodeID, agentID, "event-1", "batch-1", first)
	if _, err := store.Telemetry().ApplyEventReport(ctx, report, base.Add(time.Minute)); err != nil {
		t.Fatalf("ApplyEventReport first: %v", err)
	}
	if _, err := store.Telemetry().ApplyEventReport(ctx, report, base.Add(2*time.Minute)); err != nil {
		t.Fatalf("ApplyEventReport replay: %v", err)
	}
	state, err := store.Packages().GetPackageUpdateState(ctx, nodeID)
	if err != nil {
		t.Fatalf("GetPackageUpdateState: %v", err)
	}
	if state.Updates[0].CandidateVersion != "3.0.2-2" {
		t.Errorf("candidate after replay = %q", state.Updates[0].CandidateVersion)
	}

	newer := packageStateFixture(nodeID, base.Add(time.Hour), "3.0.2-3")
	newerReport := packageEvent(t, nodeID, agentID, "event-2", "batch-2", newer)
	if _, err := store.Telemetry().ApplyEventReport(ctx, newerReport, base.Add(time.Hour+time.Minute)); err != nil {
		t.Fatalf("ApplyEventReport newer: %v", err)
	}
	state, err = store.Packages().GetPackageUpdateState(ctx, nodeID)
	if err != nil {
		t.Fatalf("GetPackageUpdateState newer: %v", err)
	}
	if state.Updates[0].CandidateVersion != "3.0.2-3" {
		t.Errorf("candidate after newer = %q", state.Updates[0].CandidateVersion)
	}

	older := packageStateFixture(nodeID, base.Add(-time.Hour), "3.0.2-9")
	olderReport := packageEvent(t, nodeID, agentID, "event-3", "batch-3", older)
	if _, err := store.Telemetry().ApplyEventReport(ctx, olderReport, base.Add(-time.Hour+time.Minute)); err != nil {
		t.Fatalf("ApplyEventReport older: %v", err)
	}
	state, err = store.Packages().GetPackageUpdateState(ctx, nodeID)
	if err != nil {
		t.Fatalf("GetPackageUpdateState older: %v", err)
	}
	if state.Updates[0].CandidateVersion != "3.0.2-3" {
		t.Errorf("a stale event replaced the current state: %q", state.Updates[0].CandidateVersion)
	}
	if state.Truncated {
		t.Error("a non-truncated update list was stored as truncated")
	}
}

func TestPackageMigrationPreservesExistingEvents(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	full, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	preFiles := fstest.MapFS{}
	for _, migration := range full.Migrations() {
		if migration.Version > 17 {
			continue
		}
		preFiles[fmt.Sprintf("pre/%04d_pre.sql", migration.Version)] = &fstest.MapFile{
			Data: []byte(migration.Statements),
		}
	}
	preSet, err := migrate.Load(preFiles, "pre")
	if err != nil {
		t.Fatalf("build pre-0020 set: %v", err)
	}

	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             directory + "/data/controlplane.sqlite",
		BackupDirectory:  directory + "/backups",
		RestoreWorkspace: directory + "/restore",
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = store.Close() }()
	if _, err := preSet.Apply(ctx, store.Database().Writer(), migrate.Options{}); err != nil {
		t.Fatalf("apply pre-0020 set: %v", err)
	}

	const (
		userID  = "21212121-2121-4121-8121-212121212121"
		nodeID  = domain.NodeID("22222222-2222-4222-8222-222222222222")
		agentID = domain.AgentIdentityID("23232323-2323-4323-8323-232323232323")
	)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: userID, Username: "migration-owner", DisplayName: "Migration Owner",
		Status: persistence.UserStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	node, err := domain.NewNode(nodeID, "migration-host", now)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	identity, err := domain.NewAgentIdentity(string(agentID), nodeID, "migration-fingerprint",
		contract.AgentKeyAlgorithmMLDsaX65, now)
	if err != nil {
		t.Fatalf("build agent: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", now); err != nil {
		t.Fatalf("activate agent: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, userID); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	eventNode := nodeID
	preEvent := domain.Event{
		ID:         "event-before-0020",
		Type:       contract.EventTypeNodeEnrolled,
		Severity:   contract.SeverityInfo,
		OccurredAt: now,
		NodeID:     &eventNode,
		Source:     "test",
		Payload:    map[string]any{},
	}
	if _, err := store.Telemetry().ApplyEventReport(ctx, domain.EventReport{
		BatchID: "batch-before-0020", NodeID: nodeID, AgentID: agentID,
		Events: []domain.Event{preEvent},
	}, now); err != nil {
		t.Fatalf("store pre-0020 event: %v", err)
	}

	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate through 0020: %v", err)
	}
	var preserved int
	if err := store.Database().Reader().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM events WHERE event_id = ?", preEvent.ID).Scan(&preserved); err != nil {
		t.Fatalf("read preserved event: %v", err)
	}
	if preserved != 1 {
		t.Errorf("pre-0020 events after rebuild = %d, want 1", preserved)
	}

	state := packageStateFixture(nodeID, now.Add(time.Hour), "3.0.2-2")
	packageReport := packageEvent(t, nodeID, agentID, "event-package-after-0020",
		"batch-package-after-0020", state)
	if _, err := store.Telemetry().ApplyEventReport(ctx, packageReport, now.Add(time.Hour+time.Minute)); err != nil {
		t.Fatalf("store package event after 0020: %v", err)
	}
	if _, err := store.Packages().GetPackageUpdateState(ctx, nodeID); err != nil {
		t.Fatalf("read package state after 0020: %v", err)
	}
}

func TestPackageProjectionRefusesAnInvalidPayload(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	const (
		userID  = "12121212-1212-4212-8212-121212121212"
		nodeID  = domain.NodeID("13131313-1313-4313-8313-131313131313")
		agentID = domain.AgentIdentityID("14141414-1414-4414-8414-141414141414")
	)
	seedTelemetryNode(t, store, userID, nodeID, agentID)
	collectedAt := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	node := nodeID
	report := domain.EventReport{
		BatchID: "batch-bad",
		NodeID:  nodeID,
		AgentID: agentID,
		Events: []domain.Event{{
			ID:         "event-bad",
			Type:       contract.EventTypePackageUpdatesDetected,
			Severity:   contract.SeverityInfo,
			OccurredAt: collectedAt,
			NodeID:     &node,
			Source:     packages.EventSource,
			Payload:    map[string]any{"version": "1"},
		}},
	}
	if _, err := store.Telemetry().ApplyEventReport(ctx, report, collectedAt.Add(time.Minute)); err == nil {
		t.Fatal("an invalid package payload was accepted")
	}
	if _, err := store.Packages().GetPackageUpdateState(ctx, nodeID); !errors.Is(err, persistence.ErrNotFound) {
		t.Errorf("state after a refused payload = %v, want not found", err)
	}
}
