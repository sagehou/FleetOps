package telemetry_test

import (
	"context"
	"testing"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/collector"
	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

func packageUpdates() *adapters.FakePackages {
	return &adapters.FakePackages{SnapshotValue: adapters.PackageSnapshot{
		Manager: "apt",
		Distribution: adapters.PackageDistribution{
			ID: "ubuntu", Version: "24.04", Like: []string{"debian"},
		},
		Supported: true,
		Updates: []adapters.PackageUpdate{
			{
				Name: "libssl3", Architecture: "amd64", CurrentVersion: "3.0.2-1",
				CandidateVersion: "3.0.2-2", Repository: "Ubuntu:24.04/noble-security",
				Security: true, SecuritySource: "repository", Kind: "library",
			},
			{
				Name: "linux-image-6.8.0-31-generic", Architecture: "amd64",
				CurrentVersion: "6.8.0-31.31", CandidateVersion: "6.8.0-35.35",
				Repository: "Ubuntu:24.04/noble-updates", Kind: "kernel",
			},
		},
		RebootRequired: true, RebootRequiredSource: "reboot_required_file",
		Disk:              adapters.PackageDisk{Known: true, Path: "/", FreeBytes: 10 << 30, TotalBytes: 40 << 30},
		MetadataCacheOnly: true,
	}}
}

func newPackageFixture(t *testing.T, fake *adapters.FakePackages,
	configure func(*agenttelemetry.Config)) *agentFixture {
	t.Helper()
	return newAgentFixture(t, func(c *agenttelemetry.Config) {
		built, err := collector.NewPackageCollector(collector.PackageConfig{
			Updates: fake,
			Limit:   16,
			Now:     c.Now,
		})
		if err != nil {
			t.Fatalf("build package collector: %v", err)
		}
		c.Packages = built
		if configure != nil {
			configure(c)
		}
	})
}

func TestPackageCollectionPublishesTheVersionedEvent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newPackageFixture(t, packageUpdates(), nil)
	if err := f.manager.CollectPackages(ctx); err != nil {
		t.Fatalf("CollectPackages: %v", err)
	}
	if err := f.manager.FlushOutbox(ctx); err != nil {
		t.Fatalf("FlushOutbox: %v", err)
	}
	reports := f.up.eventCalls()
	if len(reports) != 1 || len(reports[0].Events) != 1 {
		t.Fatalf("event reports = %+v", reports)
	}
	event := reports[0].Events[0]
	if event.Type != generated.EventType(contract.EventTypePackageUpdatesDetected) {
		t.Errorf("event type = %q", event.Type)
	}
	if event.Source != "agent.packages" {
		t.Errorf("event source = %q", event.Source)
	}
	if event.NodeID == nil {
		t.Error("event has no node id")
	}
	if event.Payload["version"] != "1" || event.Payload["manager"] != "apt" ||
		event.Payload["state"] != "available" || event.Payload["detail"] != "collected" {
		t.Errorf("payload = %+v", event.Payload)
	}
	updates, ok := event.Payload["updates"].([]any)
	if !ok || len(updates) != 2 {
		t.Fatalf("payload updates = %#v", event.Payload["updates"])
	}
	first, ok := updates[0].(map[string]any)
	if !ok || first["name"] != "libssl3" || first["security"] != true {
		t.Errorf("first payload update = %#v", updates[0])
	}
	if event.Payload["reboot_required"] != true {
		t.Errorf("reboot_required = %#v", event.Payload["reboot_required"])
	}
}

func TestPackageInventoryReportsResourcesAndCollectorStatus(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newPackageFixture(t, packageUpdates(), nil)
	if err := f.manager.CollectInventory(ctx); err != nil {
		t.Fatalf("CollectInventory: %v", err)
	}
	if err := f.manager.FlushOutbox(ctx); err != nil {
		t.Fatalf("FlushOutbox: %v", err)
	}
	inventories := f.up.inventoryCalls()
	if len(inventories) != 1 {
		t.Fatalf("inventory reports = %d", len(inventories))
	}
	report := inventories[0]
	kinds := make(map[generated.ResourceKind]int)
	for _, resource := range report.Resources {
		kinds[resource.Kind]++
	}
	if kinds[generated.ResourceKindPackage] != 2 {
		t.Errorf("package resources = %d, want 2", kinds[generated.ResourceKindPackage])
	}
	if kinds[generated.ResourceKindNode] != 1 {
		t.Errorf("node resources = %d, want 1", kinds[generated.ResourceKindNode])
	}
	if report.Incomplete != nil && *report.Incomplete {
		t.Error("a complete package collection marked the snapshot incomplete")
	}
	foundPackageCollector := false
	for _, collectorStatus := range report.Collectors {
		if collectorStatus.Collector == "packages" {
			foundPackageCollector = true
			if collectorStatus.State != generated.CollectorAvailabilityAvailable {
				t.Errorf("package collector state = %q", collectorStatus.State)
			}
		}
	}
	if !foundPackageCollector {
		t.Error("the package collector status is missing from the inventory")
	}
}

func TestPackageInventoryIsIncompleteWhenUnavailable(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newPackageFixture(t, &adapters.FakePackages{
		DetectErr: adapters.ErrCapabilityRestricted,
		SnapshotValue: adapters.PackageSnapshot{
			Manager: "apt", Distribution: adapters.PackageDistribution{ID: "ubuntu"}, Supported: true,
		},
	}, nil)
	if err := f.manager.CollectInventory(ctx); err != nil {
		t.Fatalf("CollectInventory: %v", err)
	}
	if err := f.manager.FlushOutbox(ctx); err != nil {
		t.Fatalf("FlushOutbox: %v", err)
	}
	report := f.up.inventoryCalls()[0]
	if report.Incomplete == nil || !*report.Incomplete {
		t.Error("a restricted package collector did not mark the snapshot incomplete")
	}
	for _, resource := range report.Resources {
		if resource.Kind == generated.ResourceKindPackage {
			t.Errorf("a restricted collector contributed package %q", resource.DisplayName)
		}
	}
	statusFound := false
	for _, collectorStatus := range report.Collectors {
		if collectorStatus.Collector == "packages" {
			statusFound = true
			if collectorStatus.State != generated.CollectorAvailabilityRestricted {
				t.Errorf("package collector state = %q, want restricted", collectorStatus.State)
			}
		}
	}
	if !statusFound {
		t.Error("the restricted package collector status is missing")
	}
}

func TestPackageMetricsReportAggregates(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newPackageFixture(t, packageUpdates(), nil)
	if err := f.manager.CollectPackages(ctx); err != nil {
		t.Fatalf("CollectPackages: %v", err)
	}
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	batches := f.up.metricCalls()
	if len(batches) != 1 {
		t.Fatalf("accepted batches = %d", len(batches))
	}
	values := make(map[string]float64)
	for _, sample := range batches[0].Samples {
		if sample.Category != nil {
			t.Errorf("package sample %q carries a contract category", sample.SeriesKey)
		}
		if sample.StateValue != nil && sample.SeriesKey == "package.availability" {
			if *sample.StateValue != "available" {
				t.Errorf("availability = %q", *sample.StateValue)
			}
		}
		values[sample.SeriesKey] = sample.Value
	}
	if values["package.updates.available"] != 2 {
		t.Errorf("updates.available = %v", values["package.updates.available"])
	}
	if values["package.updates.security"] != 1 {
		t.Errorf("updates.security = %v", values["package.updates.security"])
	}
	if values["package.reboot_required"] != 1 {
		t.Errorf("reboot_required = %v", values["package.reboot_required"])
	}
	if values["package.disk.free_bytes"] != float64(10<<30) {
		t.Errorf("disk.free_bytes = %v", values["package.disk.free_bytes"])
	}
}

func TestPackageStateIsExposedForHealth(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newPackageFixture(t, packageUpdates(), nil)
	if _, ok := f.manager.PackageState(); ok {
		t.Fatal("a package state exists before the first collection")
	}
	if err := f.manager.CollectPackages(ctx); err != nil {
		t.Fatalf("CollectPackages: %v", err)
	}
	state, ok := f.manager.PackageState()
	if !ok {
		t.Fatal("no package state after collection")
	}
	if state.State != adapters.CapabilityStateAvailable || state.Updates != 2 ||
		state.Security != 1 || !state.RebootRequired || !state.Supported {
		t.Errorf("state = %+v", state)
	}
}

func TestPackageCollectionUsesOneDetectionForInventoryAndEvent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fake := packageUpdates()
	f := newPackageFixture(t, fake, nil)
	if err := f.manager.CollectPackages(ctx); err != nil {
		t.Fatalf("CollectPackages: %v", err)
	}
	if err := f.manager.CollectInventory(ctx); err != nil {
		t.Fatalf("CollectInventory: %v", err)
	}
	if fake.Detects != 1 {
		t.Errorf("adapter detections = %d, want one cached detection shared by both paths", fake.Detects)
	}
	if err := f.manager.FlushOutbox(ctx); err != nil {
		t.Fatalf("FlushOutbox: %v", err)
	}
	if len(f.up.eventCalls()) != 1 {
		t.Errorf("event reports = %d, want one", len(f.up.eventCalls()))
	}
	if len(f.up.inventoryCalls()) != 1 {
		t.Errorf("inventory reports = %d, want one", len(f.up.inventoryCalls()))
	}
}
