package state_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/drift"
)

func driftFingerprint(t *testing.T, enabled string) drift.Fingerprint {
	t.Helper()
	fingerprint, err := drift.Compute(drift.KindSystemdUnit, "nginx.service", map[string]drift.Field{
		"unit_file_state": drift.NewField(enabled, false),
	})
	if err != nil {
		t.Fatalf("compute fingerprint: %v", err)
	}
	return fingerprint
}

func TestDriftStoreSurvivesRestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	db, err := state.Open(ctx, dir)
	if err != nil {
		t.Fatalf("open agent state: %v", err)
	}
	store, err := state.NewDriftStore(db)
	if err != nil {
		t.Fatalf("build drift store: %v", err)
	}
	baseline := driftFingerprint(t, "enabled")
	if err := store.SaveFingerprint(ctx, baseline); err != nil {
		t.Fatalf("save baseline: %v", err)
	}
	pending := drift.Pending{
		Fingerprint: driftFingerprint(t, "disabled"),
		Change: drift.Change{
			Kind:           drift.KindSystemdUnit,
			Key:            "nginx.service",
			Type:           drift.ChangeModified,
			Classification: drift.ClassificationUnplanned,
			DiffDigest:     "sha256:episode",
		},
		FirstSeen:   time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
		LastSeen:    time.Date(2026, 12, 13, 10, 1, 0, 0, time.UTC),
		Occurrences: 2,
		Alerted:     true,
	}
	if err := store.SavePending(ctx, pending); err != nil {
		t.Fatalf("save pending: %v", err)
	}
	if err := store.MarkKindInitialized(ctx, drift.KindSystemdUnit, pending.LastSeen); err != nil {
		t.Fatalf("mark initialized: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close agent state: %v", err)
	}

	reopened, err := state.Open(ctx, dir)
	if err != nil {
		t.Fatalf("reopen agent state: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	reloaded, err := state.NewDriftStore(reopened)
	if err != nil {
		t.Fatalf("rebuild drift store: %v", err)
	}
	baselines, err := reloaded.LoadFingerprints(ctx)
	if err != nil {
		t.Fatalf("load baselines: %v", err)
	}
	if got := baselines[baseline.KeyOf()].Digest; got != baseline.Digest {
		t.Fatalf("reloaded baseline digest = %q, want %q", got, baseline.Digest)
	}
	episodes, err := reloaded.LoadPending(ctx)
	if err != nil {
		t.Fatalf("load pending: %v", err)
	}
	reloadedEpisode, found := episodes[pending.Fingerprint.KeyOf()]
	if !found {
		t.Fatal("the pending episode did not survive the restart")
	}
	if !reloadedEpisode.Alerted || reloadedEpisode.Occurrences != 2 {
		t.Fatalf("reloaded episode = %+v, want the announced episode", reloadedEpisode)
	}
	initialized, err := reloaded.KindInitialized(ctx, drift.KindSystemdUnit)
	if err != nil {
		t.Fatalf("read kind initialized: %v", err)
	}
	if !initialized {
		t.Fatal("the initialized marker did not survive the restart")
	}
}

func TestDriftStoreIsIdempotentAndReplacesValues(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := state.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("open agent state: %v", err)
	}
	defer func() { _ = db.Close() }()
	store, err := state.NewDriftStore(db)
	if err != nil {
		t.Fatalf("build drift store: %v", err)
	}
	first := driftFingerprint(t, "enabled")
	second := driftFingerprint(t, "disabled")
	for _, fingerprint := range []drift.Fingerprint{first, first, second, second} {
		if err := store.SaveFingerprint(ctx, fingerprint); err != nil {
			t.Fatalf("save fingerprint: %v", err)
		}
	}
	baselines, err := store.LoadFingerprints(ctx)
	if err != nil {
		t.Fatalf("load baselines: %v", err)
	}
	if len(baselines) != 1 {
		t.Fatalf("baselines = %d, want one row", len(baselines))
	}
	if got := baselines[second.KeyOf()].Digest; got != second.Digest {
		t.Fatalf("stored digest = %q, want %q", got, second.Digest)
	}
	if err := store.DeleteFingerprint(ctx, second.KeyOf()); err != nil {
		t.Fatalf("delete baseline: %v", err)
	}
	baselines, err = store.LoadFingerprints(ctx)
	if err != nil {
		t.Fatalf("load after delete: %v", err)
	}
	if len(baselines) != 0 {
		t.Fatalf("baseline survived deletion")
	}
}
