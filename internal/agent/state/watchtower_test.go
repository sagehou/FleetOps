package state_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/state"
	agentwatchtower "github.com/sagehou/FleetOps/internal/agent/watchtower"
)

func watchtowerPriorFixture() agentwatchtower.PriorState {
	base := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	scan := base.Add(5 * time.Minute)
	return agentwatchtower.PriorState{
		Instances: map[string]agentwatchtower.InstanceState{
			"watchtower-container": {
				ContainerID:    "watchtower-container",
				Name:           "watchtower",
				Running:        true,
				FirstSeenAt:    base,
				LastActivityAt: scan,
				LastScanAt:     scan,
				LogCursor:      scan,
				Format:         "logrus_text_v1",
				Version:        "1.7.1",
				VersionKnown:   true,
				State:          "available",
				Detail:         "watchtower_found",
			},
		},
		Containers: map[string]agentwatchtower.ContainerImage{
			"compose:shop/web": {
				Key:            "compose:shop/web",
				ContainerID:    "web-new",
				ResourceID:     "11111111-1111-4111-8111-111111111111",
				Name:           "web",
				Image:          "nginx:1.27",
				Digest:         "sha256:bbbb",
				ComposeProject: "shop",
				ComposeService: "web",
				LastUpdateKey:  "update-key",
				LastSeenAt:     scan,
			},
		},
		Alerts: map[string]agentwatchtower.AlertState{
			"update_failed|watchtower-container|compose:shop/web": {
				Key:          "update_failed|watchtower-container|compose:shop/web",
				Active:       true,
				Since:        scan,
				LastEventID:  "22222222-2222-4222-8222-222222222222",
				LastUpdateID: "33333333-3333-4333-8333-333333333333",
				ResourceID:   "11111111-1111-4111-8111-111111111111",
				Reason:       "unhealthy_after_update",
			},
		},
		LastObservationKey: "observation-key",
	}
}

func TestWatchtowerStoreSurvivesRestart(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)
	store, err := state.NewWatchtowerStore(db)
	if err != nil {
		t.Fatalf("build store: %v", err)
	}
	prior := watchtowerPriorFixture()
	if err := store.Save(ctx, prior); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded, err := store.Load(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !sameWatchtowerState(t, loaded, prior) {
		t.Fatalf("loaded state differs from the saved state:\n got %+v\nwant %+v", loaded, prior)
	}

	path := db.Path()
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	reopened, err := state.Open(ctx, filepath.Dir(path))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	reopenedStore, err := state.NewWatchtowerStore(reopened)
	if err != nil {
		t.Fatalf("build reopened store: %v", err)
	}
	afterRestart, err := reopenedStore.Load(ctx)
	if err != nil {
		t.Fatalf("load after restart: %v", err)
	}
	if !sameWatchtowerState(t, afterRestart, prior) {
		t.Fatalf("state after restart differs:\n got %+v\nwant %+v", afterRestart, prior)
	}
}

// sameWatchtowerState compares the encoded value: a time.Time carries an internal location
// pointer that reflect.DeepEqual treats as significant, while the JSON the store actually
// round-trips is the value this test should compare.
func sameWatchtowerState(t *testing.T, left, right agentwatchtower.PriorState) bool {
	t.Helper()
	leftJSON, err := json.Marshal(left)
	if err != nil {
		t.Fatalf("encode left state: %v", err)
	}
	rightJSON, err := json.Marshal(right)
	if err != nil {
		t.Fatalf("encode right state: %v", err)
	}
	return string(leftJSON) == string(rightJSON)
}

func TestWatchtowerStoreRejectsACorruptIdentity(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)
	store, err := state.NewWatchtowerStore(db)
	if err != nil {
		t.Fatalf("build store: %v", err)
	}
	if err := store.Save(ctx, watchtowerPriorFixture()); err != nil {
		t.Fatalf("save: %v", err)
	}
	if _, err := db.SQL().ExecContext(ctx, `
UPDATE agent_watchtower_state
   SET value_json = '{}'
 WHERE scope = 'container'`); err != nil {
		t.Fatalf("corrupt row: %v", err)
	}
	if _, err := store.Load(ctx); err == nil {
		t.Fatal("a container row whose stored identity disagrees with its key was accepted")
	}
}
