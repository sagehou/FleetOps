package telemetry

import (
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/collector"
	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/drift"
)

func TestSystemdFingerprintIgnoresRuntimeStateAndTimestamps(t *testing.T) {
	t.Parallel()
	nodeID := "node-1"
	base := collector.SystemdInventory{
		State: adapters.CapabilityStateAvailable,
		Units: []collector.SystemdUnit{{
			Name:          "nginx.service",
			Kind:          "service",
			ActiveState:   "active",
			SubState:      "running",
			LoadState:     "loaded",
			UnitFileState: "enabled",
			LastTrigger:   time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC),
		}},
	}
	changedRuntime := base
	changedRuntime.Units = []collector.SystemdUnit{{
		Name:          "nginx.service",
		Kind:          "service",
		ActiveState:   "inactive",
		SubState:      "dead",
		LoadState:     "loaded",
		UnitFileState: "enabled",
		LastTrigger:   time.Date(2026, 12, 13, 11, 0, 0, 0, time.UTC),
	}}
	first := systemdObservation(nodeID, base)
	second := systemdObservation(nodeID, changedRuntime)
	if len(first.Items) != 1 || len(second.Items) != 1 {
		t.Fatalf("observations = %+v and %+v, want one unit each", first, second)
	}
	if first.Items[0].Digest != second.Items[0].Digest {
		t.Fatalf("runtime state or trigger time changed the configuration digest")
	}

	changedConfig := base
	changedConfig.Units = []collector.SystemdUnit{{
		Name:          "nginx.service",
		Kind:          "service",
		ActiveState:   "active",
		SubState:      "running",
		LoadState:     "loaded",
		UnitFileState: "disabled",
	}}
	third := systemdObservation(nodeID, changedConfig)
	if first.Items[0].Digest == third.Items[0].Digest {
		t.Fatal("enablement state did not change the configuration digest")
	}
}

func TestAgentConfigFingerprintTreatsRevisionAsExpected(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	first, err := agentConfigObservation(config.DefaultRevision(at))
	if err != nil {
		t.Fatalf("first observation: %v", err)
	}
	if !first.Expected || first.Kind != drift.KindAgentConfig || !first.Complete {
		t.Fatalf("observation = %+v, want a complete expected agent_config observation", first)
	}
	if len(first.Items) != 1 {
		t.Fatalf("items = %d, want one", len(first.Items))
	}
	changed := config.DefaultRevision(at)
	changed.CollectionInterval = 2 * time.Minute
	second, err := agentConfigObservation(changed)
	if err != nil {
		t.Fatalf("second observation: %v", err)
	}
	if first.Items[0].Digest == second.Items[0].Digest {
		t.Fatal("an accepted collection cadence did not change the configuration digest")
	}
	if _, changedSo := drift.Compare(&first.Items[0], &second.Items[0]); !changedSo {
		t.Fatal("the accepted configuration change was not detected")
	}
}
