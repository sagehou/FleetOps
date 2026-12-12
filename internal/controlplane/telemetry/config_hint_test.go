package telemetry_test

import (
	"context"
	"errors"
	"testing"
	"time"

	controltelemetry "github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
)

// fakeConfigRevision is a controllable effective configuration token.
type fakeConfigRevision struct {
	revision int64
	err      error
}

// CurrentConfigRevision implements controltelemetry.ConfigRevisionSource.
func (f *fakeConfigRevision) CurrentConfigRevision(context.Context, domain.NodeID) (int64, error) {
	return f.revision, f.err
}

// TestHeartbeatCarriesConfigRevisionHint proves the control-channel change signal.
func TestHeartbeatCarriesConfigRevisionHint(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	source := &fakeConfigRevision{revision: 7}
	f := newFixture(t, nil, func(config *controltelemetry.Config) {
		config.ConfigRevisions = source
	})

	ack, err := f.service.SubmitHeartbeat(ctx, f.agentActor(), f.heartbeat(instant()))
	if err != nil {
		t.Fatalf("submit heartbeat: %v", err)
	}
	if ack.ConfigRevision != 7 || !ack.ConfigChanged {
		t.Errorf("ack = revision %d changed %v, want 7/true", ack.ConfigRevision, ack.ConfigChanged)
	}

	// The Agent has now applied revision 7; the next acknowledgement is not a change.
	caughtUp := f.heartbeat(instant().Add(time.Minute))
	caughtUp.ConfigRevision = 7
	ack, err = f.service.SubmitHeartbeat(ctx, f.agentActor(), caughtUp)
	if err != nil {
		t.Fatalf("submit caught-up heartbeat: %v", err)
	}
	if ack.ConfigRevision != 7 || ack.ConfigChanged {
		t.Errorf("caught-up ack = revision %d changed %v, want 7/false", ack.ConfigRevision, ack.ConfigChanged)
	}

	// A policy edit advances the token and asks for a fetch again.
	source.revision = 8
	next := f.heartbeat(instant().Add(2 * time.Minute))
	next.ConfigRevision = 7
	ack, err = f.service.SubmitHeartbeat(ctx, f.agentActor(), next)
	if err != nil {
		t.Fatalf("submit changed heartbeat: %v", err)
	}
	if ack.ConfigRevision != 8 || !ack.ConfigChanged {
		t.Errorf("changed ack = revision %d changed %v, want 8/true", ack.ConfigRevision, ack.ConfigChanged)
	}
}

// TestHeartbeatConfigRevisionFailureDoesNotRecordTheHeartbeat keeps the request atomic.
func TestHeartbeatConfigRevisionFailureDoesNotRecordTheHeartbeat(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	source := &fakeConfigRevision{err: errors.New("policy store unavailable")}
	f := newFixture(t, nil, func(config *controltelemetry.Config) {
		config.ConfigRevisions = source
	})
	if _, err := f.service.SubmitHeartbeat(ctx, f.agentActor(), f.heartbeat(instant())); err == nil {
		t.Fatal("a configuration revision failure must fail the request")
	}
	var count int
	if err := f.store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM agent_heartbeats`).Scan(&count); err != nil {
		t.Fatalf("count heartbeats: %v", err)
	}
	if count != 0 {
		t.Errorf("a failed request recorded %d heartbeats, want 0", count)
	}
}
