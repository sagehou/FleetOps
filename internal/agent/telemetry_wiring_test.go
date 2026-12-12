package agent_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/api/generated"
)

// recordingUploader records the heartbeat and acknowledges everything.
type recordingUploader struct {
	heartbeats chan generated.HeartbeatRequest
}

// SubmitHeartbeat implements telemetry.Uploader.
func (u *recordingUploader) SubmitHeartbeat(_ context.Context, heartbeat generated.HeartbeatRequest) (generated.HeartbeatResponse, error) {
	select {
	case u.heartbeats <- heartbeat:
	default:
	}
	return generated.HeartbeatResponse{
		ServerTime:                time.Now().UTC(),
		ConfigRevision:            heartbeat.ConfigRevision,
		NextHeartbeatAfterSeconds: 60,
	}, nil
}

// SubmitMetricBatch implements telemetry.Uploader.
func (u *recordingUploader) SubmitMetricBatch(_ context.Context, batch generated.MetricBatch) (generated.MetricBatchAck, error) {
	return generated.MetricBatchAck{
		BatchID: batch.BatchID, Accepted: true, AcceptedSamples: int64(len(batch.Samples)),
	}, nil
}

// SubmitEvents implements telemetry.Uploader.
func (u *recordingUploader) SubmitEvents(_ context.Context, report generated.EventReport) (generated.EventReportAck, error) {
	return generated.EventReportAck{BatchID: report.BatchID}, nil
}

// SubmitInventory implements telemetry.Uploader.
func (u *recordingUploader) SubmitInventory(_ context.Context, report generated.InventoryReport) (generated.InventoryAck, error) {
	return generated.InventoryAck{BatchID: report.BatchID, Accepted: true}, nil
}

// TestTelemetryHeartbeatUsesTheStoredIdentityAndHint proves the runtime wires the Agent's
// durable identity into the heartbeat and applies the server's scheduling hint.
func TestTelemetryHeartbeatUsesTheStoredIdentityAndHint(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()

	db, err := state.Open(ctx, directory)
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	identity := state.AgentIdentity{
		AgentIdentityID: "a1111111-1111-1111-1111-111111111111",
		NodeID:          "b1111111-1111-1111-1111-111111111111",
		KeyAlgorithm:    generated.AgentKeyAlgorithmMLDsaX65,
		EnrolledAt:      testNow.Format(time.RFC3339),
		UpdatedAt:       testNow.Format(time.RFC3339),
	}
	if err := state.NewIdentityStore(db).Save(ctx, identity); err != nil {
		t.Fatalf("save identity: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close state: %v", err)
	}

	uploader := &recordingUploader{heartbeats: make(chan generated.HeartbeatRequest, 1)}
	runtime, err := agent.New(ctx, agent.Options{
		DataDir:  directory,
		Logger:   testLogger(),
		Uploader: uploader,
	})
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- runtime.Run(runCtx) }()

	select {
	case heartbeat := <-uploader.heartbeats:
		if string(heartbeat.AgentID) != identity.AgentIdentityID {
			t.Errorf("heartbeat agent = %s, want %s", heartbeat.AgentID, identity.AgentIdentityID)
		}
	case <-time.After(5 * time.Second):
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("runtime after a missing heartbeat: %v", err)
		}
		t.Fatal("the runtime never sent a heartbeat")
	}

	deadline := time.Now().Add(2 * time.Second)
	for runtime.Config().Active().HeartbeatInterval != time.Minute {
		if time.Now().After(deadline) {
			cancel()
			if err := <-done; err != nil {
				t.Fatalf("runtime after an unapplied hint: %v", err)
			}
			t.Fatalf("heartbeat interval = %s, want the acknowledged hint 1m",
				runtime.Config().Active().HeartbeatInterval)
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the runtime did not stop after cancellation")
	}
}
