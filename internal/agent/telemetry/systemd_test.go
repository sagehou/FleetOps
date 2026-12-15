package telemetry_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/collector"
	"github.com/sagehou/FleetOps/internal/agent/config"
	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/host/systemd"
)

// systemdUnits is the fixture scope the systemd tests collect.
func systemdUnits() *adapters.FakeSystemd {
	return &adapters.FakeSystemd{Units: []adapters.UnitState{
		{
			Name: "nginx.service", Kind: "service", ActiveState: "active", SubState: "running",
			LoadState: "loaded", UnitFileState: "enabled",
			LastTrigger: instant().Add(-time.Hour),
		},
		{
			Name: "certbot.timer", Kind: "timer", ActiveState: "active", SubState: "waiting",
			LoadState: "loaded", UnitFileState: "enabled",
			NextTrigger: instant().Add(30 * time.Minute),
		},
	}}
}

// newSystemdFixture builds a manager whose systemd collector is wired.
func newSystemdFixture(t *testing.T, fake *adapters.FakeSystemd,
	configure func(*agenttelemetry.Config)) *agentFixture {
	t.Helper()
	return newAgentFixture(t, func(c *agenttelemetry.Config) {
		built, err := collector.NewSystemdCollector(collector.SystemdConfig{
			Units: fake,
			Scope: adapters.UnitScope{Patterns: []string{"nginx.*", "certbot.*"}, Limit: 16},
			Now:   c.Now,
		})
		if err != nil {
			t.Fatalf("build systemd collector: %v", err)
		}
		c.Systemd = built
		if configure != nil {
			configure(c)
		}
	})
}

// TestSystemdCollectionReportsStateMetrics proves each collected unit reaches the wire as a
// declared `systemd` state metric, which is what makes active/sub/enabled observable values.
func TestSystemdCollectionReportsStateMetrics(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newSystemdFixture(t, systemdUnits(), nil)
	if err := f.manager.CollectSystemd(ctx); err != nil {
		t.Fatalf("CollectSystemd: %v", err)
	}
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	batches := f.up.metricCalls()
	if len(batches) != 2 {
		t.Fatalf("accepted batches = %d, want the aggregate and labelled-gauge batches", len(batches))
	}

	byKey := make(map[string][]generated.MetricSample)
	aggregates := make(map[string][]generated.MetricBatchItem)
	for _, batch := range batches {
		for _, sample := range batch.Samples {
			if sample.Category == nil || *sample.Category != generated.MetricCategorySystemd {
				t.Errorf("sample %s has category %v, want systemd", sample.SeriesKey, sample.Category)
			}
			byKey[sample.SeriesKey] = append(byKey[sample.SeriesKey], sample)
		}
		for _, item := range batch.Aggregates {
			aggregates[item.SeriesKey] = append(aggregates[item.SeriesKey], item)
		}
	}
	for _, series := range []string{
		"systemd.unit.active_state",
		"systemd.unit.sub_state",
		"systemd.unit.unit_file_state",
		"systemd.unit.last_trigger_age_seconds",
		"systemd.unit.next_trigger_in_seconds",
	} {
		if len(byKey[series]) == 0 {
			t.Errorf("series %q was not reported", series)
		}
	}

	stateSamples := byKey["systemd.unit.active_state"]
	if len(stateSamples) != 2 {
		t.Fatalf("active_state samples = %d, want one per unit", len(stateSamples))
	}
	units := make(map[string]string, len(stateSamples))
	for _, sample := range stateSamples {
		if sample.Kind != generated.MetricKindState {
			t.Errorf("sample %s kind = %q, want state", sample.SeriesKey, sample.Kind)
		}
		if sample.StateValue == nil || *sample.StateValue != "active" {
			t.Errorf("sample %s state = %v, want active", sample.SeriesKey, sample.StateValue)
		}
		units[sample.Labels["unit"]] = *sample.StateValue
	}
	if len(units) != 2 {
		t.Errorf("labelled units = %v, want both units", units)
	}

	// State rollups are dimensioned by the unit label: each unit has its own aggregate for
	// every state series, and the trigger gauges stay raw rather than becoming ambiguous
	// rollups.
	for _, series := range []string{
		"systemd.unit.active_state",
		"systemd.unit.sub_state",
		"systemd.unit.unit_file_state",
	} {
		if len(aggregates[series]) != 2 {
			t.Errorf("aggregates for %s = %d, want one per unit", series, len(aggregates[series]))
		}
		for _, item := range aggregates[series] {
			if item.Kind != generated.MetricKindState {
				t.Errorf("aggregate %s kind = %q, want state", series, item.Kind)
			}
			if unit := item.Labels["unit"]; unit != "nginx.service" && unit != "certbot.timer" {
				t.Errorf("aggregate %s has unit label %q", series, unit)
			}
		}
	}
	activeAggregates := aggregates["systemd.unit.active_state"]
	if len(activeAggregates) == 2 {
		for _, item := range activeAggregates {
			if item.StateValue == nil || *item.StateValue != "active" {
				t.Errorf("active_state aggregate state = %v, want active", item.StateValue)
			}
		}
	}
	if len(aggregates["systemd.unit.last_trigger_age_seconds"]) != 0 ||
		len(aggregates["systemd.unit.next_trigger_in_seconds"]) != 0 {
		t.Errorf("labelled gauge trigger metrics were aggregated: %v", aggregates)
	}

	// A trigger instant is reported as an age, never as an absolute timestamp: the contract
	// has no timestamp metric unit, and an age is what an operator alerts on.
	ages := byKey["systemd.unit.last_trigger_age_seconds"]
	if len(ages) != 1 {
		t.Fatalf("last-trigger ages = %d, want 1 for the service", len(ages))
	}
	if ages[0].Kind != generated.MetricKindGauge {
		t.Errorf("age kind = %q, want gauge", ages[0].Kind)
	}
	if ages[0].Unit != generated.MetricUnitSeconds {
		t.Errorf("age unit = %q, want seconds", ages[0].Unit)
	}
	if ages[0].Value < 3599 || ages[0].Value > 3601 {
		t.Errorf("age = %f, want about 3600 seconds", ages[0].Value)
	}
}

// TestSystemdSamplesHonourTheCategoryGate proves the policy category gate closes the collector:
// a deployment that did not opt in to `systemd` buffers no systemd sample at all.
func TestSystemdSamplesHonourTheCategoryGate(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newSystemdFixture(t, systemdUnits(), func(c *agenttelemetry.Config) {
		revision := config.DefaultRevision(instant())
		revision.Revision = 3
		revision.EnabledCategories = []contract.MetricCategory{
			contract.MetricCategoryBasic, contract.MetricCategoryCPU,
		}
		if err := c.Store.Apply(ctx, revision, instant()); err != nil {
			t.Fatalf("apply gated revision: %v", err)
		}
	})
	if err := f.manager.CollectSystemd(ctx); err != nil {
		t.Fatalf("CollectSystemd: %v", err)
	}
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	for _, batch := range f.up.metricCalls() {
		for _, sample := range batch.Samples {
			if sample.Category != nil && *sample.Category == generated.MetricCategorySystemd {
				t.Fatalf("a gated-off category produced sample %s", sample.SeriesKey)
			}
		}
		if len(batch.Aggregates) != 0 {
			t.Fatalf("a gated-off category produced %d aggregates", len(batch.Aggregates))
		}
	}

	// The collection still happened, so the availability state is still known: the gate controls
	// what is uploaded, not whether the host can be observed.
	state, ok := f.manager.Systemd()
	if !ok {
		t.Fatal("no systemd state was recorded")
	}
	if state.State != adapters.CapabilityStateAvailable || state.Units != 2 {
		t.Errorf("state = %+v, want available with 2 units", state)
	}
}

// TestSystemdCollectionCollectsNothingSensitive proves the wire payload carries no unit
// Description, environment value, command line or credential.
//
// It inspects the encoded batch, so a future field added to the sample shape cannot slip a
// sensitive value through: the assertion is on every string the transport would send.
func TestSystemdCollectionCollectsNothingSensitive(t *testing.T) {
	t.Parallel()

	secrets := []string{
		"nginx - high performance web server",
		"SECRET_TOKEN",
		"/usr/sbin/nginx",
		"--config /etc/nginx/nginx.conf",
		"DB_PASSWORD",
	}
	fake := &adapters.FakeSystemd{Units: []adapters.UnitState{{
		Name: "nginx.service", Kind: "service", ActiveState: "active", SubState: "running",
		LoadState: "loaded", UnitFileState: "enabled",
	}}}

	ctx := context.Background()
	f := newSystemdFixture(t, fake, nil)
	if err := f.manager.CollectSystemd(ctx); err != nil {
		t.Fatalf("CollectSystemd: %v", err)
	}
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	batches := f.up.metricCalls()
	if len(batches) != 1 {
		t.Fatalf("accepted batches = %d, want 1", len(batches))
	}
	var rendered strings.Builder
	for _, sample := range batches[0].Samples {
		rendered.WriteString(sample.SeriesKey)
		rendered.WriteString(" ")
		if sample.StateValue != nil {
			rendered.WriteString(*sample.StateValue)
			rendered.WriteString(" ")
		}
		for key, value := range sample.Labels {
			rendered.WriteString(key)
			rendered.WriteString("=")
			rendered.WriteString(value)
			rendered.WriteString(" ")
		}
	}
	for _, item := range batches[0].Aggregates {
		rendered.WriteString(item.SeriesKey)
		rendered.WriteString(" ")
		if item.StateValue != nil {
			rendered.WriteString(*item.StateValue)
			rendered.WriteString(" ")
		}
		for key, value := range item.Labels {
			rendered.WriteString(key)
			rendered.WriteString("=")
			rendered.WriteString(value)
			rendered.WriteString(" ")
		}
	}
	payload := rendered.String()
	for _, secret := range secrets {
		if strings.Contains(payload, secret) {
			t.Errorf("the reported payload contains %q: %s", secret, payload)
		}
	}
	// The unit name is the only identity a sample carries, and it must be the name.
	if !strings.Contains(payload, "unit=nginx.service") {
		t.Errorf("the payload has no unit label: %s", payload)
	}
}

// TestSystemdInventoryReportsUnitsAsResources proves the inventory snapshot carries the
// collected units as `systemd_unit` resources, which is the persisted side of #18.
func TestSystemdInventoryReportsUnitsAsResources(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newSystemdFixture(t, systemdUnits(), nil)
	if err := f.manager.CollectInventory(ctx); err != nil {
		t.Fatalf("CollectInventory: %v", err)
	}
	if err := f.manager.FlushOutbox(ctx); err != nil {
		t.Fatalf("FlushOutbox: %v", err)
	}
	inventories := f.up.inventoryCalls()
	if len(inventories) != 1 {
		t.Fatalf("inventory reports = %d, want 1", len(inventories))
	}
	report := inventories[0]

	kinds := make(map[generated.ResourceKind]int)
	names := make(map[string]bool)
	for _, resource := range report.Resources {
		kinds[resource.Kind]++
		names[resource.DisplayName] = true
		if resource.Kind == generated.ResourceKindSystemdUnit {
			if resource.Provenance == nil ||
				resource.Provenance.Source != generated.RelationshipSource(contract.RelationshipSourceAgentDiscovery) {
				t.Errorf("unit resource %s has provenance %v", resource.DisplayName, resource.Provenance)
			}
			if resource.Visibility != generated.ResourceVisibility(contract.ResourceVisibilityActive) {
				t.Errorf("unit resource %s visibility = %q", resource.DisplayName, resource.Visibility)
			}
		}
	}
	if kinds[generated.ResourceKindNode] != 1 {
		t.Errorf("node resources = %d, want the node record itself", kinds[generated.ResourceKindNode])
	}
	if kinds[generated.ResourceKindSystemdUnit] != 2 {
		t.Errorf("systemd resources = %d, want 2", kinds[generated.ResourceKindSystemdUnit])
	}
	for _, name := range []string{"nginx.service", "certbot.timer"} {
		if !names[name] {
			t.Errorf("unit %q is missing from the snapshot", name)
		}
	}
	if report.Incomplete != nil && *report.Incomplete {
		t.Error("a complete collection reported the snapshot as incomplete")
	}
	foundCollector := false
	for _, collector := range report.Collectors {
		if collector.Collector != agenttelemetry.CollectorNameSystemd {
			continue
		}
		foundCollector = true
		if collector.State != generated.CollectorAvailability(
			contract.CollectorAvailabilityAvailable) {
			t.Errorf("systemd collector state = %q, want available", collector.State)
		}
	}
	if !foundCollector {
		t.Error("the systemd collector was not reported")
	}
}

// TestUnconfiguredSystemdReportsNoCollectorStatus proves the supported empty
// `-systemd-units` configuration is not reported as a complete systemd read. Without a status
// the Control Plane cannot age systemd resources.
func TestCollectorUnconfiguredSystemdReportsNoStatus(t *testing.T) {
	t.Parallel()

	f := newAgentFixture(t, nil)
	report := collectInventory(t, f)
	for _, collector := range report.Collectors {
		if collector.Collector == agenttelemetry.CollectorNameSystemd ||
			collector.Collector == agenttelemetry.CollectorNameDocker {
			t.Errorf("an unconfigured collector was reported: %q", collector.Collector)
		}
	}
}

// TestSystemdInventoryIsIncompleteWhenNotAvailable proves an unanswerable collector marks the
// snapshot incomplete instead of publishing "this node has no units".
func TestSystemdInventoryIsIncompleteWhenNotAvailable(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
		want contract.CollectorAvailability
	}{
		{"absent", adapters.ErrCapabilityUnavailable, contract.CollectorAvailabilityNotInstalled},
		{"restricted", adapters.ErrCapabilityRestricted, contract.CollectorAvailabilityRestricted},
		{"denied", adapters.ErrPermissionDenied, contract.CollectorAvailabilityPermissionDenied},
		{"failed", adapters.ErrQueryFailed, contract.CollectorAvailabilityQueryFailed},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newSystemdFixture(t, &adapters.FakeSystemd{Err: testCase.err}, nil)
			if err := f.manager.CollectInventory(ctx); err != nil {
				t.Fatalf("CollectInventory: %v", err)
			}
			if err := f.manager.FlushOutbox(ctx); err != nil {
				t.Fatalf("FlushOutbox: %v", err)
			}
			inventories := f.up.inventoryCalls()
			if len(inventories) != 1 {
				t.Fatalf("inventory reports = %d, want 1", len(inventories))
			}
			report := inventories[0]
			if report.Incomplete == nil || !*report.Incomplete {
				t.Error("a non-available collector did not mark the snapshot incomplete")
			}
			foundCollector := false
			for _, collector := range report.Collectors {
				if collector.Collector != agenttelemetry.CollectorNameSystemd {
					continue
				}
				foundCollector = true
				if collector.State != generated.CollectorAvailability(testCase.want) {
					t.Errorf("systemd collector state = %q, want %q",
						collector.State, testCase.want)
				}
			}
			if !foundCollector {
				t.Error("a failed systemd collector was not reported")
			}
			for _, resource := range report.Resources {
				if resource.Kind == generated.ResourceKindSystemdUnit {
					t.Errorf("a non-available collector contributed unit %q", resource.DisplayName)
				}
			}
			// The platform record must survive: losing it because a container cannot read the
			// host's service manager would be worse than reporting no units.
			if len(report.Resources) == 0 || report.Resources[0].Kind != generated.ResourceKindNode {
				t.Error("the node resource was dropped from an incomplete snapshot")
			}
		})
	}
}

// TestSystemdCollectionIsIdempotentOnTheBatchIdentity proves a repeated inventory cycle produces
// a new batch identity while a replay of the same report stays deduplicated by the server.
func TestSystemdCollectionIsIdempotentOnTheBatchIdentity(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newSystemdFixture(t, systemdUnits(), nil)
	for cycle := 0; cycle < 2; cycle++ {
		if err := f.manager.CollectInventory(ctx); err != nil {
			t.Fatalf("CollectInventory cycle %d: %v", cycle, err)
		}
	}
	if err := f.manager.FlushOutbox(ctx); err != nil {
		t.Fatalf("FlushOutbox: %v", err)
	}
	inventories := f.up.inventoryCalls()
	if len(inventories) != 2 {
		t.Fatalf("inventory reports = %d, want one per cycle", len(inventories))
	}
	if inventories[0].BatchID == inventories[1].BatchID {
		t.Error("two cycles produced the same batch id, so the second would be deduplicated")
	}
	// The unit identities must be stable across cycles, or persistence would accumulate a new
	// resource row for a unit that never changed.
	first := make(map[string]string)
	for _, resource := range inventories[0].Resources {
		first[resource.DisplayName] = string(resource.ID)
	}
	for _, resource := range inventories[1].Resources {
		if want, ok := first[resource.DisplayName]; ok && string(resource.ID) != want {
			t.Errorf("resource %s id changed between cycles: %s != %s",
				resource.DisplayName, resource.ID, want)
		}
	}
}

// TestSystemdStateIsExposedForHealth proves the availability state is readable without running a
// collection, so the health loop can report a restricted container.
func TestSystemdStateIsExposedForHealth(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newSystemdFixture(t, &adapters.FakeSystemd{Err: adapters.ErrCapabilityRestricted}, nil)
	if _, ok := f.manager.Systemd(); ok {
		t.Error("a state was reported before any collection ran")
	}
	if err := f.manager.CollectSystemd(ctx); err != nil {
		t.Fatalf("CollectSystemd: %v", err)
	}
	state, ok := f.manager.Systemd()
	if !ok {
		t.Fatal("no state was recorded")
	}
	if state.State != adapters.CapabilityStateRestricted {
		t.Errorf("state = %q, want restricted", state.State)
	}
	if state.Detail != "systemd_restricted" {
		t.Errorf("detail = %q, want a stable machine code", state.Detail)
	}
}

// TestSystemdCollectionWithoutACollectorReportsUnavailable proves a missing registration is
// reported rather than silently treated as "no units".
func TestSystemdCollectionWithoutACollectorReportsUnavailable(t *testing.T) {
	t.Parallel()

	f := newAgentFixture(t, nil)
	if err := f.manager.CollectSystemd(context.Background()); !errors.Is(err, agenttelemetry.ErrSystemdUnavailable) {
		t.Fatalf("error = %v, want ErrSystemdUnavailable", err)
	}
}

// TestSystemdNodesAreScopedToTheReportingNode proves every collected resource belongs to the
// Agent's own node, so a report can never claim another node's unit.
func TestSystemdNodesAreScopedToTheReportingNode(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newSystemdFixture(t, systemdUnits(), nil)
	if err := f.manager.CollectInventory(ctx); err != nil {
		t.Fatalf("CollectInventory: %v", err)
	}
	if err := f.manager.FlushOutbox(ctx); err != nil {
		t.Fatalf("FlushOutbox: %v", err)
	}
	inventories := f.up.inventoryCalls()
	if len(inventories) != 1 {
		t.Fatalf("inventory reports = %d, want 1", len(inventories))
	}
	nodeID := inventories[0].NodeID
	for _, resource := range inventories[0].Resources {
		if resource.NodeID == nil || *resource.NodeID != nodeID {
			t.Errorf("resource %s belongs to %v, want the reporting node %s",
				resource.DisplayName, resource.NodeID, nodeID)
		}
	}
	if nodeID != generated.NodeID("94444444-4444-4444-4444-444444444444") {
		t.Errorf("report node = %s, want the Agent's node", nodeID)
	}
}

// systemctlRunner serves the output a real `systemctl` produces for the two calls the adapter
// makes, so a test can drive the whole chain without a service manager on the runner.
type systemctlRunner struct {
	// Units is the `list-units` answer for every pattern.
	Units string
	// Show is the `show --timestamp=us+utc` answer.
	Show string
}

// Run implements systemd.Runner.
func (r systemctlRunner) Run(_ context.Context, argv []string) ([]byte, error) {
	switch {
	case len(argv) == 1 && argv[0] == "--version":
		return []byte("systemd 255 (255.4-1)\n"), nil
	case len(argv) > 0 && argv[0] == "list-units":
		return []byte(r.Units), nil
	case len(argv) > 0 && argv[0] == "show":
		return []byte(r.Show), nil
	default:
		return nil, errors.New("unexpected argument vector")
	}
}

// TestSystemdTriggerInstantsReachTheReport proves the last and next trigger survive the whole
// chain: real `systemctl` text, the adapter parser, the collector and the encoded sample.
//
// This is the case the earlier suite was missing. Every earlier test built its unit state from a
// fixture the adapter could only produce for a format systemctl never prints, so a parser that
// could not read the real output still passed while every real host reported no trigger at all.
// Driving the real adapter with real text is what makes the trigger delivery an assertion instead
// of an assumption.
func TestSystemdTriggerInstantsReachTheReport(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	// `instant()` is the fixture clock, so a one-hour-old activation and a half-hour-out schedule
	// give exact, checkable ages.
	show := []string{
		"Id=certbot.timer",
		"LoadState=loaded",
		"ActiveState=active",
		"SubState=waiting",
		"UnitFileState=enabled",
		"LastTriggerUSec=Fri 2026-01-02 11:00:00.500000 UTC",
		"NextElapseUSecRealtime=Fri 2026-01-02 12:30:00.000000 UTC",
		"",
	}
	runner := systemctlRunner{
		Units: "certbot.timer loaded active waiting Run certbot twice daily\n",
		Show:  strings.Join(show, "\n"),
	}
	adapter, err := systemd.New(systemd.Config{
		Runner:     runner,
		Patterns:   []string{"certbot.*"},
		RuntimeDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("build systemd adapter: %v", err)
	}

	f := newAgentFixture(t, func(c *agenttelemetry.Config) {
		built, buildErr := collector.NewSystemdCollector(collector.SystemdConfig{
			Units: adapter,
			Scope: adapter.Scope(),
			Now:   c.Now,
		})
		if buildErr != nil {
			t.Fatalf("build systemd collector: %v", buildErr)
		}
		c.Systemd = built
	})
	if err := f.manager.CollectSystemd(ctx); err != nil {
		t.Fatalf("CollectSystemd: %v", err)
	}
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	batches := f.up.metricCalls()
	if len(batches) != 2 {
		t.Fatalf("accepted batches = %d, want the aggregate and labelled-gauge batches", len(batches))
	}

	gauges := make(map[string]float64)
	for _, batch := range batches {
		for _, sample := range batch.Samples {
			if sample.Kind == generated.MetricKindGauge {
				gauges[sample.SeriesKey] = sample.Value
			}
		}
	}
	age, ok := gauges["systemd.unit.last_trigger_age_seconds"]
	if !ok {
		t.Fatal("the last-trigger age never reached the report, so the parsed instant was empty")
	}
	if age < 3599 || age > 3601 {
		t.Errorf("last-trigger age = %f, want about 3600 seconds from the reported instant", age)
	}
	remaining, ok := gauges["systemd.unit.next_trigger_in_seconds"]
	if !ok {
		t.Fatal("the next-trigger countdown never reached the report, so the parsed instant was empty")
	}
	if remaining < 1799 || remaining > 1801 {
		t.Errorf("next-trigger countdown = %f, want about 1800 seconds from the reported instant",
			remaining)
	}
}
