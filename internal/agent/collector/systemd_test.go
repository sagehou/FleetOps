package collector_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/collector"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// systemdFixture is a collection instant and a scope used by these tests.
var systemdNow = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// newSystemdCollector builds a collector over the fake adapter.
func newSystemdCollector(t *testing.T, fake *adapters.FakeSystemd) *collector.SystemdCollector {
	t.Helper()
	built, err := collector.NewSystemdCollector(collector.SystemdConfig{
		Units: fake,
		Scope: adapters.UnitScope{Patterns: []string{"nginx.*", "certbot.*"}, Limit: 32},
		Now:   func() time.Time { return systemdNow },
	})
	if err != nil {
		t.Fatalf("build collector: %v", err)
	}
	return built
}

// TestSystemdCollectorReportsUnitState proves the typed units survive collection unchanged, so a
// reported value is the host's value and not a normalised guess.
func TestSystemdCollectorReportsUnitState(t *testing.T) {
	t.Parallel()

	fake := &adapters.FakeSystemd{Units: []adapters.UnitState{
		{
			Name: "nginx.service", Kind: "service", ActiveState: "active", SubState: "running",
			LoadState: "loaded", UnitFileState: "enabled",
			LastTrigger: systemdNow.Add(-time.Hour),
		},
		{
			Name: "certbot.timer", Kind: "timer", ActiveState: "active", SubState: "waiting",
			LoadState: "loaded", UnitFileState: "enabled",
			NextTrigger: systemdNow.Add(30 * time.Minute),
		},
	}}
	inventory, err := newSystemdCollector(t, fake).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if !inventory.Available() {
		t.Fatalf("state = %q, want available", inventory.State)
	}
	if len(inventory.Units) != 2 {
		t.Fatalf("units = %d, want 2", len(inventory.Units))
	}
	if inventory.Units[0].ActiveState != "active" || inventory.Units[0].SubState != "running" {
		t.Errorf("service = %+v, want active/running", inventory.Units[0])
	}
	if inventory.Units[1].NextTrigger.IsZero() {
		t.Error("timer has no next trigger")
	}
}

// TestSystemdCollectorDistinguishesTheFourStates proves each host condition becomes a distinct
// observable state, and that only "available" is treated as a complete answer.
func TestSystemdCollectorDistinguishesTheFourStates(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		err        error
		wantState  adapters.CapabilityState
		wantDetail string
	}{
		{"absent", adapters.ErrCapabilityUnavailable, adapters.CapabilityStateUnavailable, "systemd_absent"},
		{"container", adapters.ErrCapabilityRestricted, adapters.CapabilityStateRestricted, "systemd_restricted"},
		{"denied", adapters.ErrPermissionDenied, adapters.CapabilityStatePermissionDenied, "systemd_permission_denied"},
		{"failed", adapters.ErrQueryFailed, adapters.CapabilityStateFailed, "systemd_query_failed"},
		// An unrecognised error must never be guessed as "the host has none".
		{"unknown", errors.New("something else"), adapters.CapabilityStateFailed, "systemd_query_failed"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			fake := &adapters.FakeSystemd{Err: testCase.err}
			inventory, err := newSystemdCollector(t, fake).Collect(context.Background())
			if err != nil {
				t.Fatalf("Collect returned %v, want the state as the result", err)
			}
			if inventory.State != testCase.wantState {
				t.Errorf("state = %q, want %q", inventory.State, testCase.wantState)
			}
			if inventory.Detail != testCase.wantDetail {
				t.Errorf("detail = %q, want %q", inventory.Detail, testCase.wantDetail)
			}
			if inventory.Available() {
				t.Error("a failed collection reports itself as available")
			}
			if inventory.Empty() {
				t.Error("a failed collection reports itself as empty, which claims the host runs nothing")
			}
			if len(inventory.Units) != 0 {
				t.Errorf("units = %v, want none for a non-available state", inventory.Units)
			}
		})
	}
}

// TestSystemdCollectorDistinguishesAnEmptyHostFromAFailure proves the one distinction the Issue
// exists for: no units found is a complete answer, and it never looks like a failure.
func TestSystemdCollectorDistinguishesAnEmptyHostFromAFailure(t *testing.T) {
	t.Parallel()

	fake := &adapters.FakeSystemd{Units: []adapters.UnitState{}}
	inventory, err := newSystemdCollector(t, fake).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if !inventory.Available() {
		t.Fatalf("state = %q, want available", inventory.State)
	}
	if !inventory.Empty() {
		t.Error("an available collection with no units does not report itself as empty")
	}
}

// TestSystemdCollectorHonoursTheRegisteredScope proves the collector asks only for what was
// registered, so a query stays bounded by configuration.
func TestSystemdCollectorHonoursTheRegisteredScope(t *testing.T) {
	t.Parallel()

	fake := &adapters.FakeSystemd{}
	if _, err := newSystemdCollector(t, fake).Collect(context.Background()); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(fake.Scopes) != 1 {
		t.Fatalf("scopes = %d, want one call", len(fake.Scopes))
	}
	scope := fake.Scopes[0]
	if len(scope.Patterns) != 2 || scope.Patterns[0] != "nginx.*" {
		t.Errorf("scope patterns = %v, want the registered patterns", scope.Patterns)
	}
	if scope.Limit != 32 {
		t.Errorf("scope limit = %d, want 32", scope.Limit)
	}
}

// TestSystemdCollectorKeepsALongRangeSchedule proves a schedule legitimately further out than a
// day survives collection.
//
// A weekly or monthly timer points days or weeks ahead; a symmetric future bound would silently
// zero every one of them, which is a quieter version of the bug this Issue exists to prevent.
func TestSystemdCollectorKeepsALongRangeSchedule(t *testing.T) {
	t.Parallel()

	scheduled := systemdNow.Add(30 * 24 * time.Hour)
	fake := &adapters.FakeSystemd{Units: []adapters.UnitState{{
		Name: "monthly.timer", Kind: "timer", ActiveState: "active", SubState: "waiting",
		LastTrigger: systemdNow.Add(-24 * time.Hour),
		NextTrigger: scheduled,
	}}}
	inventory, err := newSystemdCollector(t, fake).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(inventory.Units) != 1 {
		t.Fatalf("units = %d, want the unit reported", len(inventory.Units))
	}
	unit := inventory.Units[0]
	if !unit.NextTrigger.Equal(scheduled) {
		t.Errorf("next trigger = %s, want the reported schedule %s",
			unit.NextTrigger, scheduled)
	}
	if !unit.LastTrigger.Equal(systemdNow.Add(-24 * time.Hour)) {
		t.Errorf("last trigger = %s, want the reported activation", unit.LastTrigger)
	}
}

// TestSystemdCollectorDropsAnImpossibleTriggerInstant proves a value no host can mean is dropped
// while the unit itself is still reported.
func TestSystemdCollectorDropsAnImpossibleTriggerInstant(t *testing.T) {
	t.Parallel()

	fake := &adapters.FakeSystemd{Units: []adapters.UnitState{{
		Name: "broken-clock.timer", Kind: "timer", ActiveState: "active", SubState: "waiting",
		// A last activation cannot be in the future: that is a host clock problem, not evidence.
		LastTrigger: systemdNow.Add(48 * time.Hour),
		// A schedule before the Unix epoch is equally impossible.
		NextTrigger: time.Unix(0, 0).UTC().Add(-time.Hour),
	}}}
	inventory, err := newSystemdCollector(t, fake).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(inventory.Units) != 1 {
		t.Fatalf("units = %d, want the unit still reported", len(inventory.Units))
	}
	unit := inventory.Units[0]
	if !unit.LastTrigger.IsZero() {
		t.Errorf("last trigger = %s, want a future instant dropped", unit.LastTrigger)
	}
	if !unit.NextTrigger.IsZero() {
		t.Errorf("next trigger = %s, want a pre-epoch instant dropped", unit.NextTrigger)
	}
}

// TestSystemdCollectorRejectsAnAdapterContractViolation proves a unit the adapter should never
// have returned is reported as a failed cycle, not silently dropped.
func TestSystemdCollectorRejectsAnAdapterContractViolation(t *testing.T) {
	t.Parallel()

	cases := []adapters.UnitState{
		{Name: "nginx.service", Kind: "socket"},
		{Name: "nginx.timer", Kind: "service"},
		{Name: "", Kind: "service"},
	}
	for _, unit := range cases {
		fake := &adapters.FakeSystemd{Units: []adapters.UnitState{unit}}
		inventory, err := newSystemdCollector(t, fake).Collect(context.Background())
		if err != nil {
			t.Fatalf("Collect: %v", err)
		}
		if inventory.State != adapters.CapabilityStateFailed {
			t.Errorf("unit %+v produced state %q, want failed", unit, inventory.State)
		}
	}
}

// TestSystemdCollectorMapsResourcesWithStableIdentity proves every unit becomes a
// `systemd_unit` resource whose identity survives a re-collection.
func TestSystemdCollectorMapsResourcesWithStableIdentity(t *testing.T) {
	t.Parallel()

	units := []adapters.UnitState{{
		Name: "nginx.service", Kind: "service", ActiveState: "active", SubState: "running",
		LoadState: "loaded", UnitFileState: "enabled",
	}}
	first, err := newSystemdCollector(t, &adapters.FakeSystemd{Units: units}).
		Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	const nodeID = "dddddddd-dddd-dddd-dddd-dddddddddddd"
	resources := first.Resources(nodeID, systemdNow)
	if len(resources) != 1 {
		t.Fatalf("resources = %d, want 1", len(resources))
	}
	resource := resources[0]
	if resource.Kind != contract.ResourceKindSystemdUnit {
		t.Errorf("kind = %q, want %q", resource.Kind, contract.ResourceKindSystemdUnit)
	}
	if resource.NodeID == nil || *resource.NodeID != nodeID {
		t.Errorf("node = %v, want %s", resource.NodeID, nodeID)
	}
	if resource.DisplayName != "nginx.service" {
		t.Errorf("display name = %q, want the unit name", resource.DisplayName)
	}
	if resource.Visibility != contract.ResourceVisibilityActive {
		t.Errorf("visibility = %q, want active", resource.Visibility)
	}
	if resource.Provenance.Source != contract.RelationshipSourceAgentDiscovery {
		t.Errorf("source = %q, want agent_discovery", resource.Provenance.Source)
	}
	if !resource.Provenance.ObservedAt.Equal(systemdNow) {
		t.Errorf("observed at = %s, want %s", resource.Provenance.ObservedAt, systemdNow)
	}

	// A rediscovered unit must keep its identity, or every cycle would create a duplicate.
	again, err := newSystemdCollector(t, &adapters.FakeSystemd{Units: units}).
		Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect again: %v", err)
	}
	second := again.Resources(nodeID, systemdNow.Add(time.Hour))
	if second[0].ID != resource.ID {
		t.Errorf("resource id changed between collections: %s != %s", second[0].ID, resource.ID)
	}

	// The same unit on another node is a different resource.
	other := "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
	if otherResources := first.Resources(other, systemdNow); otherResources[0].ID == resource.ID {
		t.Error("the same unit on two nodes produced one resource id")
	}
}

// TestSystemdCollectorProducesNoResourcesWhenNotAvailable proves an unanswerable collector
// contributes nothing, so a snapshot cannot claim the node has no units.
func TestSystemdCollectorProducesNoResourcesWhenNotAvailable(t *testing.T) {
	t.Parallel()

	for _, err := range []error{
		adapters.ErrCapabilityUnavailable, adapters.ErrCapabilityRestricted,
		adapters.ErrPermissionDenied, adapters.ErrQueryFailed,
	} {
		fake := &adapters.FakeSystemd{Err: err}
		inventory, collectErr := newSystemdCollector(t, fake).Collect(context.Background())
		if collectErr != nil {
			t.Fatalf("Collect: %v", collectErr)
		}
		if resources := inventory.Resources("dddddddd-dddd-dddd-dddd-dddddddddddd", systemdNow); len(resources) != 0 {
			t.Errorf("state %q produced %d resources, want none", inventory.State, len(resources))
		}
	}
}

// TestSystemdCollectorReturnsCancellationAsAnError proves a cancelled context is not turned into
// an availability report.
func TestSystemdCollectorReturnsCancellationAsAnError(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := newSystemdCollector(t, &adapters.FakeSystemd{}).Collect(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}

// TestNewSystemdCollectorRequiresAScope proves an unbounded collector cannot be constructed.
func TestNewSystemdCollectorRequiresAScope(t *testing.T) {
	t.Parallel()

	if _, err := collector.NewSystemdCollector(collector.SystemdConfig{
		Units: &adapters.FakeSystemd{},
	}); err == nil {
		t.Error("NewSystemdCollector accepted an empty scope")
	}
	if _, err := collector.NewSystemdCollector(collector.SystemdConfig{
		Scope: adapters.UnitScope{Patterns: []string{"nginx.*"}},
	}); err == nil {
		t.Error("NewSystemdCollector accepted a nil adapter")
	}
}
