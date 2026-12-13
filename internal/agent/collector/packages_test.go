package collector_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/collector"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

var packageNow = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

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
		Disk:              adapters.PackageDisk{Known: true, Path: "/", FreeBytes: 10, TotalBytes: 20},
		MetadataCacheOnly: true,
	}}
}

func newPackageCollector(t *testing.T, fake *adapters.FakePackages) *collector.PackageCollector {
	t.Helper()
	built, err := collector.NewPackageCollector(collector.PackageConfig{
		Updates: fake,
		Limit:   16,
		Now:     func() time.Time { return packageNow },
	})
	if err != nil {
		t.Fatalf("build collector: %v", err)
	}
	return built
}

func TestPackageCollectorReportsNormalizedUpdates(t *testing.T) {
	t.Parallel()

	inventory, err := newPackageCollector(t, packageUpdates()).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if !inventory.Available() || inventory.Detail != "collected" {
		t.Fatalf("inventory = %+v", inventory)
	}
	if len(inventory.Updates) != 2 {
		t.Fatalf("updates = %d", len(inventory.Updates))
	}
	if inventory.Updates[0].Name != "libssl3" || !inventory.Updates[0].Security {
		t.Errorf("first update = %+v", inventory.Updates[0])
	}
	if !inventory.RequiresReboot() || inventory.KernelCount() != 1 {
		t.Errorf("reboot/kernel = %t/%d", inventory.RequiresReboot(), inventory.KernelCount())
	}
	if !inventory.Disk.Known || inventory.Disk.FreeBytes != 10 {
		t.Errorf("disk = %+v", inventory.Disk)
	}
}

func TestPackageCollectorDistinguishesTheFourStates(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		err        error
		wantState  adapters.CapabilityState
		wantDetail string
	}{
		{"absent", adapters.ErrCapabilityUnavailable, adapters.CapabilityStateUnavailable, "package_manager_absent"},
		{"restricted", adapters.ErrCapabilityRestricted, adapters.CapabilityStateRestricted, "package_manager_restricted"},
		{"denied", adapters.ErrPermissionDenied, adapters.CapabilityStatePermissionDenied, "package_manager_permission_denied"},
		{"failed", adapters.ErrQueryFailed, adapters.CapabilityStateFailed, "package_query_failed"},
		{"locked", adapters.ErrPackageManagerLocked, adapters.CapabilityStateFailed, "package_manager_locked"},
		{"metadata", adapters.ErrPackageMetadataUnavailable, adapters.CapabilityStateFailed, "package_metadata_unavailable"},
		{"timeout", adapters.ErrPackageQueryTimeout, adapters.CapabilityStateFailed, "package_query_timeout"},
		{"output", adapters.ErrPackageOutputTooLarge, adapters.CapabilityStateFailed, "package_output_too_large"},
		{"unknown", errors.New("something else"), adapters.CapabilityStateFailed, "package_query_failed"},
	}
	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			fake := &adapters.FakePackages{
				DetectErr:     testCase.err,
				SnapshotValue: adapters.PackageSnapshot{Manager: "apt", Supported: true},
			}
			inventory, err := newPackageCollector(t, fake).Collect(context.Background())
			if err != nil {
				t.Fatalf("Collect returned %v, want the state as the result", err)
			}
			if inventory.State != testCase.wantState || inventory.Detail != testCase.wantDetail {
				t.Errorf("state/detail = %q/%q, want %q/%q",
					inventory.State, inventory.Detail, testCase.wantState, testCase.wantDetail)
			}
			if inventory.Available() || inventory.Empty() {
				t.Errorf("non-available inventory reports available/empty")
			}
			if len(inventory.Updates) != 0 {
				t.Errorf("non-available inventory carries %d updates", len(inventory.Updates))
			}
		})
	}
}

func TestPackageCollectorDistinguishesEmptyFromFailure(t *testing.T) {
	t.Parallel()

	fake := &adapters.FakePackages{SnapshotValue: adapters.PackageSnapshot{
		Manager: "apt", Distribution: adapters.PackageDistribution{ID: "ubuntu"}, Supported: true,
	}}
	inventory, err := newPackageCollector(t, fake).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if !inventory.Available() || !inventory.Empty() {
		t.Errorf("inventory = %+v, want available and empty", inventory)
	}
}

func TestPackageCollectorMarksAnUnsupportedDistribution(t *testing.T) {
	t.Parallel()

	fake := &adapters.FakePackages{SnapshotValue: adapters.PackageSnapshot{
		Manager: "apt", Distribution: adapters.PackageDistribution{ID: "plan9"}, Supported: false,
		Updates: []adapters.PackageUpdate{{
			Name: "pkg", Architecture: "amd64", CurrentVersion: "1", CandidateVersion: "2",
			Repository: "repo", Kind: "application",
		}},
	}}
	inventory, err := newPackageCollector(t, fake).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if !inventory.Available() || inventory.Supported || inventory.Detail != "unsupported_distribution" {
		t.Errorf("inventory = %+v", inventory)
	}
}

func TestPackageCollectorRejectsInvalidAndDuplicateUpdates(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		updates []adapters.PackageUpdate
	}{
		{"empty version", []adapters.PackageUpdate{{
			Name: "pkg", CurrentVersion: "", CandidateVersion: "2", Kind: "application",
		}}},
		{"duplicate", []adapters.PackageUpdate{
			{Name: "pkg", Architecture: "amd64", CurrentVersion: "1", CandidateVersion: "2", Kind: "application"},
			{Name: "pkg", Architecture: "amd64", CurrentVersion: "1", CandidateVersion: "3", Kind: "application"},
		}},
		{"unknown kind", []adapters.PackageUpdate{{
			Name: "pkg", CurrentVersion: "1", CandidateVersion: "2", Kind: "mystery",
		}}},
	}
	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			fake := &adapters.FakePackages{SnapshotValue: adapters.PackageSnapshot{
				Manager: "apt", Distribution: adapters.PackageDistribution{ID: "ubuntu"},
				Supported: true, Updates: testCase.updates,
			}}
			inventory, err := newPackageCollector(t, fake).Collect(context.Background())
			if err != nil {
				t.Fatalf("Collect: %v", err)
			}
			if inventory.State != adapters.CapabilityStateFailed || inventory.Detail != "invalid_package_update" {
				t.Errorf("inventory = %+v", inventory)
			}
		})
	}
}

func TestPackageCollectorHonoursLimitAndTruncation(t *testing.T) {
	t.Parallel()

	updates := make([]adapters.PackageUpdate, 0, 5)
	for index := 0; index < 5; index++ {
		updates = append(updates, adapters.PackageUpdate{
			Name: "pkg-" + string(rune('a'+index)), Architecture: "amd64",
			CurrentVersion: "1", CandidateVersion: "2", Kind: "application",
		})
	}
	fake := &adapters.FakePackages{SnapshotValue: adapters.PackageSnapshot{
		Manager: "apt", Distribution: adapters.PackageDistribution{ID: "ubuntu"},
		Supported: true, Updates: updates,
	}}
	built, err := collector.NewPackageCollector(collector.PackageConfig{
		Updates: fake, Limit: 2, Now: func() time.Time { return packageNow },
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	inventory, err := built.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(inventory.Updates) != 2 || !inventory.Truncated {
		t.Errorf("updates = %d, truncated = %t; want 2/true", len(inventory.Updates), inventory.Truncated)
	}
	if fake.Limits[0] != 2 {
		t.Errorf("adapter limit = %d, want 2", fake.Limits[0])
	}
}

func TestPackageCollectorResourcesUseStableIdentity(t *testing.T) {
	t.Parallel()

	inventory, err := newPackageCollector(t, packageUpdates()).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	nodeID := domain.NodeID("11111111-1111-5111-8111-111111111111")
	first := inventory.Resources(nodeID, packageNow)
	second := inventory.Resources(nodeID, packageNow.Add(time.Hour))
	if len(first) != 2 || len(second) != 2 {
		t.Fatalf("resources = %d/%d", len(first), len(second))
	}
	if first[0].ID != second[0].ID {
		t.Errorf("resource id changed: %s vs %s", first[0].ID, second[0].ID)
	}
	if first[0].Kind != contract.ResourceKindPackage || first[0].DisplayName != "libssl3" {
		t.Errorf("resource = %+v", first[0])
	}
	if first[0].Provenance.Source != contract.RelationshipSourceAgentDiscovery {
		t.Errorf("provenance = %+v", first[0].Provenance)
	}
	otherNode := inventory.Resources(domain.NodeID("22222222-2222-5222-8222-222222222222"), packageNow)
	if first[0].ID == otherNode[0].ID {
		t.Error("the same package on two nodes has one resource id")
	}
}

func TestPackageCollectorStopsOnCancellation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := newPackageCollector(t, packageUpdates()).Collect(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}
