package telemetry_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/state"
	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// instant is the fixed test epoch for this package.
func instant() time.Time {
	return time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
}

// fakeNow is a controllable wall clock.
type fakeNow struct {
	mu  sync.Mutex
	now time.Time
}

// Now returns the current fake instant.
func (c *fakeNow) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the fake clock forward.
func (c *fakeNow) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// fakeUploader records reports and can fail a class of delivery on demand.
type fakeUploader struct {
	mu sync.Mutex

	metricAttempts []generated.MetricBatch
	metricBatches  []generated.MetricBatch
	eventReports   []generated.EventReport
	inventories    []generated.InventoryReport
	heartbeats     []generated.HeartbeatRequest

	metricError    error
	eventError     error
	inventoryError error
	heartbeatAck   generated.HeartbeatResponse
	// inventoryDecisions is returned with every inventory acknowledgement, standing in for the
	// states the Control Plane decided.
	inventoryDecisions []generated.ProjectDecision
}

// SubmitHeartbeat implements Uploader.
func (f *fakeUploader) SubmitHeartbeat(_ context.Context, heartbeat generated.HeartbeatRequest) (generated.HeartbeatResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.heartbeats = append(f.heartbeats, heartbeat)
	return f.heartbeatAck, nil
}

// SubmitMetricBatch implements Uploader.
func (f *fakeUploader) SubmitMetricBatch(_ context.Context, batch generated.MetricBatch) (generated.MetricBatchAck, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.metricAttempts = append(f.metricAttempts, batch)
	if f.metricError != nil {
		return generated.MetricBatchAck{}, f.metricError
	}
	f.metricBatches = append(f.metricBatches, batch)
	return generated.MetricBatchAck{
		BatchID:         batch.BatchID,
		Accepted:        true,
		AcceptedSamples: int64(len(batch.Samples)),
		ServerTime:      time.Now().UTC(),
	}, nil
}

// SubmitEvents implements Uploader.
func (f *fakeUploader) SubmitEvents(_ context.Context, report generated.EventReport) (generated.EventReportAck, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.eventError != nil {
		return generated.EventReportAck{}, f.eventError
	}
	f.eventReports = append(f.eventReports, report)
	ids := make([]generated.EventID, 0, len(report.Events))
	for _, event := range report.Events {
		ids = append(ids, event.ID)
	}
	return generated.EventReportAck{
		BatchID:          report.BatchID,
		AcceptedEventIds: ids,
		ServerTime:       time.Now().UTC(),
	}, nil
}

// SubmitInventory implements Uploader.
func (f *fakeUploader) SubmitInventory(_ context.Context, report generated.InventoryReport) (generated.InventoryAck, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.inventoryError != nil {
		return generated.InventoryAck{}, f.inventoryError
	}
	f.inventories = append(f.inventories, report)
	return generated.InventoryAck{
		BatchID:           report.BatchID,
		Accepted:          true,
		ServerTime:        time.Now().UTC(),
		DiscoveryProjects: append([]generated.ProjectDecision(nil), f.inventoryDecisions...),
	}, nil
}

// setInventoryDecisions changes the decisions returned with subsequent acknowledgements.
func (f *fakeUploader) setInventoryDecisions(decisions ...generated.ProjectDecision) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inventoryDecisions = append([]generated.ProjectDecision(nil), decisions...)
}

// setMetricError changes the metric failure between phases of a test.
func (f *fakeUploader) setMetricError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.metricError = err
}

// metricTries reports every offered batch, including rejected attempts.
func (f *fakeUploader) metricTries() []generated.MetricBatch {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]generated.MetricBatch(nil), f.metricAttempts...)
}

// metricCalls reports how many batches were accepted.
func (f *fakeUploader) metricCalls() []generated.MetricBatch {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]generated.MetricBatch(nil), f.metricBatches...)
}

// eventCalls reports how many event reports were accepted.
func (f *fakeUploader) eventCalls() []generated.EventReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]generated.EventReport(nil), f.eventReports...)
}

// inventoryCalls reports the inventory snapshots the transport accepted.
func (f *fakeUploader) inventoryCalls() []generated.InventoryReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]generated.InventoryReport(nil), f.inventories...)
}

// agentFixture is one manager with a real Agent database and outbox.
type agentFixture struct {
	manager *agenttelemetry.Manager
	outbox  *state.Outbox
	clock   *fakeNow
	metrics *adapters.FakeMetrics
	osHost  *adapters.FakeOS
	up      *fakeUploader
	// db is the real Agent database, so a test can reach the discovery decision store the
	// production wiring uses.
	db *state.DB
	// projects is the durable discovery decision store, wired exactly as the runtime wires it.
	projects *state.DiscoveryStates
}

// newAgentFixture builds the manager with a temporary local database and a fake uploader.
func newAgentFixture(t *testing.T, configure func(*agenttelemetry.Config)) *agentFixture {
	t.Helper()
	uploader := &fakeUploader{heartbeatAck: generated.HeartbeatResponse{
		ServerTime:                instant(),
		NextHeartbeatAfterSeconds: 120,
	}}
	fixture := newAgentFixtureWithUploader(t, uploader, configure)
	fixture.up = uploader
	return fixture
}

// newAgentFixtureWithUploader builds the manager with a caller-supplied transport.
func newAgentFixtureWithUploader(t *testing.T, uploader agenttelemetry.Uploader, configure func(*agenttelemetry.Config)) *agentFixture {
	t.Helper()
	ctx := context.Background()
	clock := &fakeNow{now: instant()}
	db, err := state.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("open agent state: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := db.Close(); closeErr != nil {
			t.Errorf("close agent state: %v", closeErr)
		}
	})
	outbox, err := state.NewOutbox(db, state.OutboxOptions{
		MaxBytes:  8 << 20,
		MaxItems:  100,
		Retention: 7 * 24 * time.Hour,
		Now:       clock.Now,
	})
	if err != nil {
		t.Fatalf("build outbox: %v", err)
	}
	configStore, err := config.NewStore(ctx, state.NewRevisionStore(db), clock.Now())
	if err != nil {
		t.Fatalf("build config store: %v", err)
	}
	metrics := &adapters.FakeMetrics{SampleValue: hostMetrics(clock.Now())}
	osHost := &adapters.FakeOS{InfoValue: adapters.OSInfo{
		Name:           "linux",
		Version:        "6.0",
		Kernel:         "6.1",
		Arch:           "amd64",
		Virtualization: "kvm",
		UptimeSeconds:  100,
	}}
	managerConfig := agenttelemetry.Config{
		AgentID:      domain.AgentIdentityID("93333333-3333-3333-3333-333333333333"),
		NodeID:       domain.NodeID("94444444-4444-4444-4444-444444444444"),
		AgentVersion: "test-agent",
		Store:        configStore,
		Outbox:       outbox,
		Uploader:     uploader,
		Metrics:      metrics,
		OS:           osHost,
		Now:          clock.Now,
	}
	if configure != nil {
		configure(&managerConfig)
	}
	// Wire the durable discovery decision store the same way the runtime does, so a test can
	// exercise the production assembly instead of hand-setting a cache.
	projectStates, err := state.NewDiscoveryStates(ctx, db)
	if err != nil {
		t.Fatalf("load discovery project states: %v", err)
	}
	if managerConfig.Projects == nil {
		managerConfig.Projects = projectStates
	}
	if managerConfig.ProjectDecisions == nil {
		managerConfig.ProjectDecisions = projectStates
	}
	manager, err := agenttelemetry.NewManager(managerConfig)
	if err != nil {
		t.Fatalf("build manager: %v", err)
	}
	return &agentFixture{
		manager:  manager,
		outbox:   outbox,
		clock:    clock,
		metrics:  metrics,
		osHost:   osHost,
		db:       db,
		projects: projectStates,
	}
}

// hostMetrics is a complete synthetic host sample.
func hostMetrics(at time.Time) adapters.HostMetrics {
	return adapters.HostMetrics{
		Provenance:       adapters.Provenance{Source: "fake", CollectedAt: at},
		CPUPercent:       12.5,
		MemoryUsedBytes:  100,
		MemoryTotalBytes: 200,
		Load1:            0.1,
		Load5:            0.2,
		Load15:           0.3,
		UptimeSeconds:    100,
		Disks: []adapters.DiskUsage{{
			MountPoint:  "/",
			TotalBytes:  1000,
			UsedBytes:   500,
			TotalInodes: 100,
			UsedInodes:  10,
		}},
		Networks: []adapters.NetworkCounters{{Interface: "eth0", RxBytes: 1, TxBytes: 2}},
	}
}

// TestCollectBatchesAndDeletesAfterAcknowledgement proves one acknowledged batch leaves no
// local copy behind.
func TestCollectBatchesAndDeletesAfterAcknowledgement(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newAgentFixture(t, nil)
	if err := f.manager.Collect(ctx); err != nil {
		t.Fatalf("collect: %v", err)
	}
	if samples, _ := f.manager.Pending(); samples != 13 {
		t.Fatalf("pending samples = %d, want 13", samples)
	}
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("upload: %v", err)
	}
	batches := f.up.metricCalls()
	if len(batches) != 2 {
		t.Fatalf("accepted batches = %d, want the aggregate and labelled-raw batches", len(batches))
	}
	samples := 0
	aggregates := 0
	for _, batch := range batches {
		samples += len(batch.Samples)
		aggregates += len(batch.Aggregates)
	}
	if samples != 13 {
		t.Errorf("batch samples = %d, want the 13 series representatives", samples)
	}
	if aggregates != 9 {
		t.Errorf("batch aggregates = %d, want 9 rollups (7 label-free gauges and 2 labelled network counters)", aggregates)
	}
	if samples, _ := f.manager.Pending(); samples != 0 {
		t.Errorf("pending samples after upload = %d, want 0", samples)
	}
	stats, err := f.outbox.Stats(ctx)
	if err != nil {
		t.Fatalf("outbox stats: %v", err)
	}
	if stats.Items != 0 {
		t.Errorf("outbox still holds %d items after acknowledgement", stats.Items)
	}
}

// TestRetryReusesTheSameBatchID proves a failed delivery is retried with the unchanged batch
// payload, which is what lets the server deduplicate it.
func TestRetryReusesTheSameBatchID(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newAgentFixture(t, func(config *agenttelemetry.Config) {
		// Remove jitter so the two retries share one next-attempt instant and the outbox
		// order is deterministic; the assertion is about identity, not scheduling.
		config.Rand = func() float64 { return 0.5 }
	})
	f.up.setMetricError(agenttelemetry.ErrRetryable)
	if err := f.manager.Collect(ctx); err != nil {
		t.Fatalf("collect: %v", err)
	}
	if err := f.manager.Upload(ctx); !errors.Is(err, agenttelemetry.ErrRetryable) {
		t.Fatalf("upload with a retryable failure returned %v", err)
	}
	stats, err := f.outbox.Stats(ctx)
	if err != nil {
		t.Fatalf("outbox stats: %v", err)
	}
	if stats.Items != 2 {
		t.Fatalf("outbox items after failed delivery = %d, want 2 (aggregate and raw)", stats.Items)
	}

	// Wait out the first backoff, then deliver successfully.
	f.clock.Advance(6 * time.Second)
	f.up.setMetricError(nil)
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("second upload: %v", err)
	}
	batches := f.up.metricCalls()
	if len(batches) != 2 {
		t.Fatalf("accepted batches = %d, want 2", len(batches))
	}
	tries := f.up.metricTries()
	if len(tries) != 4 {
		t.Fatalf("offered batches = %d, want two failed and two successful attempts", len(tries))
	}
	if tries[0].BatchID != tries[2].BatchID || tries[1].BatchID != tries[3].BatchID {
		t.Errorf("a retry changed a batch id: %s/%s then %s/%s",
			tries[0].BatchID, tries[1].BatchID, tries[2].BatchID, tries[3].BatchID)
	}
	stats, err = f.outbox.Stats(ctx)
	if err != nil {
		t.Fatalf("outbox stats: %v", err)
	}
	if stats.Items != 0 {
		t.Errorf("outbox items after retry = %d, want 0", stats.Items)
	}
}

// TestCriticalEventIsDeliveredImmediately proves critical events bypass the event cadence and
// that ordinary events wait for the loop.
func TestCriticalEventIsDeliveredImmediately(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newAgentFixture(t, nil)
	critical := domain.Event{
		ID:         "event-critical",
		Type:       contract.EventTypeNodeRecovered,
		Severity:   contract.SeverityCritical,
		OccurredAt: instant(),
		Source:     "agent",
		Payload:    map[string]any{"reason": "test"},
	}
	if err := f.manager.PublishEvent(ctx, critical); err != nil {
		t.Fatalf("publish critical event: %v", err)
	}
	if reports := f.up.eventCalls(); len(reports) != 1 {
		t.Fatalf("critical event reports = %d, want immediate delivery", len(reports))
	}

	ordinary := critical
	ordinary.ID = "event-ordinary"
	ordinary.Severity = contract.SeverityInfo
	if err := f.manager.PublishEvent(ctx, ordinary); err != nil {
		t.Fatalf("publish ordinary event: %v", err)
	}
	if reports := f.up.eventCalls(); len(reports) != 1 {
		t.Fatalf("ordinary event was delivered before the event loop: %d reports", len(reports))
	}
	if err := f.manager.FlushOutbox(ctx); err != nil {
		t.Fatalf("flush outbox: %v", err)
	}
	if reports := f.up.eventCalls(); len(reports) != 2 {
		t.Fatalf("event reports after flush = %d, want 2", len(reports))
	}
}

// TestMetricBufferDropsOldestWhenFull proves the in-memory bound keeps the newest samples.
func TestMetricBufferDropsOldestWhenFull(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.MaxBufferedSamples = 2
	})
	for index := 0; index < 3; index++ {
		if err := f.manager.Collect(ctx); err != nil {
			t.Fatalf("collect %d: %v", index, err)
		}
	}
	samples, _ := f.manager.Pending()
	if samples != 2 {
		t.Fatalf("buffered samples = %d, want the 2-sample bound", samples)
	}
}

// TestOfflineBufferRetentionBoundary proves buffered telemetry survives until seven days and
// is then evicted.
func TestOfflineBufferRetentionBoundary(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newAgentFixture(t, nil)
	f.up.setMetricError(agenttelemetry.ErrRetryable)
	if err := f.manager.Collect(ctx); err != nil {
		t.Fatalf("collect: %v", err)
	}
	if err := f.manager.Upload(ctx); err == nil {
		t.Fatal("upload succeeded while every delivery was failing")
	}

	removed, err := f.outbox.EvictExpired(ctx, f.clock.Now().Add(7*24*time.Hour-time.Minute), 7*24*time.Hour)
	if err != nil {
		t.Fatalf("evict just inside the window: %v", err)
	}
	if removed != 0 {
		t.Fatalf("evicted %d items before seven days elapsed", removed)
	}
	removed, err = f.outbox.EvictExpired(ctx, f.clock.Now().Add(7*24*time.Hour+time.Minute), 7*24*time.Hour)
	if err != nil {
		t.Fatalf("evict past the window: %v", err)
	}
	if removed != 2 {
		t.Fatalf("evicted %d items past seven days, want the aggregate and raw batches", removed)
	}
}

// TestOversizedPayloadIsDroppedBeforeSending proves the client-side size bound is enforced
// rather than leaving the Agent to retry a report the server will always reject.
func TestOversizedPayloadIsDroppedBeforeSending(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.MaxPayloadBytes = 256
	})
	if err := f.manager.Collect(ctx); err != nil {
		t.Fatalf("collect: %v", err)
	}
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("upload: %v", err)
	}
	if batches := f.up.metricCalls(); len(batches) != 0 {
		t.Fatalf("uploader received %d oversized batches", len(batches))
	}
	if samples, _ := f.manager.Pending(); samples != 0 {
		t.Errorf("pending samples = %d, want dropped samples", samples)
	}
}

// TestHeartbeatCarriesRevisionAndReturnsHint proves the request uses the accepted revision
// and the response's scheduling hint is surfaced to the runtime.
func TestHeartbeatCarriesRevisionAndReturnsHint(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newAgentFixture(t, nil)
	ack, err := f.manager.Heartbeat(ctx)
	if err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if ack.NextHeartbeatAfterSeconds != 120 {
		t.Errorf("hint = %d, want 120", ack.NextHeartbeatAfterSeconds)
	}
	f.up.mu.Lock()
	defer f.up.mu.Unlock()
	if len(f.up.heartbeats) != 1 {
		t.Fatalf("heartbeats = %d, want 1", len(f.up.heartbeats))
	}
	if f.up.heartbeats[0].ConfigRevision != 0 {
		t.Errorf("config revision = %d, want the default revision 0", f.up.heartbeats[0].ConfigRevision)
	}
}

// TestInventoryIsQueuedDurably proves a snapshot is in the outbox before delivery.
func TestInventoryIsQueuedDurably(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newAgentFixture(t, nil)
	f.osHost.InfoValue.Name = "debian"
	if err := f.manager.CollectInventory(ctx); err != nil {
		t.Fatalf("collect inventory: %v", err)
	}
	stats, err := f.outbox.Stats(ctx)
	if err != nil {
		t.Fatalf("outbox stats: %v", err)
	}
	if stats.Items != 1 {
		t.Fatalf("outbox items = %d, want the queued snapshot", stats.Items)
	}
	if err := f.manager.FlushOutbox(ctx); err != nil {
		t.Fatalf("flush inventory: %v", err)
	}
	if stats, err = f.outbox.Stats(ctx); err != nil {
		t.Fatalf("outbox stats after flush: %v", err)
	} else if stats.Items != 0 {
		t.Errorf("outbox items after acknowledgement = %d, want 0", stats.Items)
	}
}

// TestPermanentRejectionIsRetainedWithoutAcknowledging proves a report the Control Plane
// refuses is not deleted as if it had been accepted.
func TestPermanentRejectionIsRetainedWithoutAcknowledging(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newAgentFixture(t, nil)
	f.up.setMetricError(agenttelemetry.ErrPermanent)
	if err := f.manager.Collect(ctx); err != nil {
		t.Fatalf("collect: %v", err)
	}
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("a permanent rejection must not fail the upload loop: %v", err)
	}

	tries := f.up.metricTries()
	if len(tries) != 2 {
		t.Fatalf("offered batches = %d, want the aggregate and raw batches", len(tries))
	}
	stats, err := f.outbox.Stats(ctx)
	if err != nil {
		t.Fatalf("outbox stats: %v", err)
	}
	if stats.Items != 2 || stats.Rejected != 2 {
		t.Fatalf("outbox stats = %+v, want two retained rejected rows", stats)
	}
	acknowledged, err := f.outbox.IsAcknowledged(ctx, state.KindMetricBatch, string(tries[0].BatchID))
	if err != nil {
		t.Fatalf("read acknowledgement: %v", err)
	}
	if acknowledged {
		t.Fatal("a permanently rejected report was recorded as acknowledged")
	}
	ready, err := f.outbox.NextReady(ctx, f.clock.Now().Add(24*time.Hour), 10)
	if err != nil {
		t.Fatalf("read ready deliveries: %v", err)
	}
	if len(ready) != 0 {
		t.Fatalf("rejected row is still offered for delivery: %+v", ready)
	}

	// A later loop must not retry the rejected report, and must not delete it.
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("second upload: %v", err)
	}
	if tries := f.up.metricTries(); len(tries) != 2 {
		t.Fatalf("rejected reports were retried: %d attempts", len(tries))
	}
	if stats, err = f.outbox.Stats(ctx); err != nil {
		t.Fatalf("outbox stats after second upload: %v", err)
	} else if stats.Items != 2 {
		t.Fatalf("rejected rows disappeared before retention: %+v", stats)
	}

	// Retention is the only path that removes a rejected row.
	removed, err := f.outbox.EvictExpired(ctx, f.clock.Now().Add(7*24*time.Hour+time.Minute), 7*24*time.Hour)
	if err != nil {
		t.Fatalf("evict expired rejected row: %v", err)
	}
	if removed != 2 {
		t.Fatalf("evicted %d rows, want the rejected rows after retention", removed)
	}
}

// TestRetryDelayUsesTheRevisionJitter proves the accepted revision's jitter fraction is
// applied to delivery backoff, not only to scheduler cadences.
func TestRetryDelayUsesTheRevisionJitter(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newAgentFixture(t, func(config *agenttelemetry.Config) {
		// The minimum draw gives the shortest permitted backoff: 5s - 10%.
		config.Rand = func() float64 { return 0 }
	})
	f.up.setMetricError(agenttelemetry.ErrRetryable)
	if err := f.manager.Collect(ctx); err != nil {
		t.Fatalf("collect: %v", err)
	}
	if err := f.manager.Upload(ctx); !errors.Is(err, agenttelemetry.ErrRetryable) {
		t.Fatalf("upload with a retryable failure returned %v", err)
	}

	// A fixed 5s backoff would still be waiting. The jittered delay is 4.5s, so after
	// four seconds it is not ready and after five it is.
	f.clock.Advance(4 * time.Second)
	f.up.setMetricError(nil)
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("upload before the jittered deadline: %v", err)
	}
	if tries := f.up.metricTries(); len(tries) != 2 {
		t.Fatalf("retry ran before the jittered deadline: %d attempts", len(tries))
	}
	f.clock.Advance(time.Second)
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("upload after the jittered deadline: %v", err)
	}
	if tries := f.up.metricTries(); len(tries) != 4 {
		t.Fatalf("attempts after the jittered deadline = %d, want 4", len(tries))
	}
	stats, err := f.outbox.Stats(ctx)
	if err != nil {
		t.Fatalf("outbox stats: %v", err)
	}
	if stats.Items != 0 {
		t.Fatalf("outbox items after a successful retry = %d, want 0", stats.Items)
	}
}

// TestHTTPClientNetworkFailureKeepsTheBatchAndRetries proves a real transport failure (a
// closed connection or a timeout) is treated as retryable, leaves the buffered batch in the
// outbox, and a later attempt delivers it exactly once.
func TestHTTPClientNetworkFailureKeepsTheBatchAndRetries(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		client      *http.Client
		abortFirst  func(http.ResponseWriter)
		description string
	}{
		{
			name: "connection closed before the response",
			abortFirst: func(writer http.ResponseWriter) {
				hijacker, ok := writer.(http.Hijacker)
				if !ok {
					return
				}
				connection, _, err := hijacker.Hijack()
				if err != nil {
					return
				}
				_ = connection.Close()
			},
			description: "the server closes the TCP connection without a response",
		},
		{
			name:   "response times out",
			client: &http.Client{Timeout: 25 * time.Millisecond},
			abortFirst: func(http.ResponseWriter) {
				time.Sleep(200 * time.Millisecond)
			},
			description: "the client times out waiting for the server",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			var mu sync.Mutex
			requests, accepted := 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				mu.Lock()
				requests++
				attempt := requests
				mu.Unlock()
				if attempt == 1 {
					testCase.abortFirst(writer)
					return
				}
				var batch generated.MetricBatch
				if err := json.NewDecoder(request.Body).Decode(&batch); err != nil {
					t.Errorf("decode retried batch: %v", err)
					writer.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				accepted++
				mu.Unlock()
				writer.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(writer).Encode(generated.MetricBatchAck{
					BatchID:         batch.BatchID,
					Accepted:        true,
					AcceptedSamples: int64(len(batch.Samples)),
					ServerTime:      instant(),
				})
			}))
			defer server.Close()

			client, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
				BaseURL:           server.URL,
				Signer:            &testSigner{},
				AllowInsecureHTTP: true,
				Client:            testCase.client,
			})
			if err != nil {
				t.Fatalf("build client: %v", err)
			}
			f := newAgentFixtureWithUploader(t, client, nil)
			if err := f.manager.Collect(ctx); err != nil {
				t.Fatalf("collect: %v", err)
			}
			if err := f.manager.Upload(ctx); !errors.Is(err, agenttelemetry.ErrRetryable) {
				t.Fatalf("upload over %s returned %v, want ErrRetryable", testCase.description, err)
			}
			stats, err := f.outbox.Stats(ctx)
			if err != nil {
				t.Fatalf("outbox stats: %v", err)
			}
			if stats.Items != 1 {
				t.Fatalf("outbox items after %s = %d, want the batch retained", testCase.description, stats.Items)
			}

			// Wait out the backoff and deliver against the now-working server.
			f.clock.Advance(6 * time.Second)
			if err := f.manager.Upload(ctx); err != nil {
				t.Fatalf("retry after %s: %v", testCase.description, err)
			}
			stats, err = f.outbox.Stats(ctx)
			if err != nil {
				t.Fatalf("outbox stats after retry: %v", err)
			}
			if stats.Items != 0 {
				t.Fatalf("outbox items after a successful retry = %d, want 0", stats.Items)
			}
			mu.Lock()
			defer mu.Unlock()
			if accepted != 2 {
				t.Fatalf("accepted batches = %d, want both aggregate and raw batches", accepted)
			}
			if requests != 3 {
				t.Fatalf("requests = %d, want the aborted aggregate, the raw batch and the aggregate retry", requests)
			}
		})
	}
}

// TestInventoryCarriesTheDetectedVirtualization proves the collected hypervisor reaches the
// inventory report instead of being dropped when PlatformInfo is assembled.
func TestInventoryCarriesTheDetectedVirtualization(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		value string
		want  string
	}{
		{name: "hypervisor detected", value: "kvm", want: "kvm"},
		{name: "no hypervisor", value: "", want: "none"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			f := newAgentFixture(t, nil)
			f.osHost.InfoValue.Virtualization = testCase.value
			if err := f.manager.CollectInventory(ctx); err != nil {
				t.Fatalf("collect inventory: %v", err)
			}
			if err := f.manager.FlushOutbox(ctx); err != nil {
				t.Fatalf("flush inventory: %v", err)
			}
			reports := f.up.inventoryCalls()
			if len(reports) != 1 {
				t.Fatalf("inventory reports = %d, want 1", len(reports))
			}
			platform := reports[0].Platform
			if platform == nil || platform.Virtualization == nil {
				t.Fatalf("platform virtualization is missing from the report: %+v", platform)
			}
			if *platform.Virtualization != testCase.want {
				t.Errorf("virtualization = %q, want %q", *platform.Virtualization, testCase.want)
			}
		})
	}
}

func TestRetryReusesBatchAfterTooEarly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var mu sync.Mutex
	attempts := make(map[string]int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch generated.MetricBatch
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil || batch.BatchID == "" {
			t.Error("expected a metric batch with an ID")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		id := string(batch.BatchID)
		attempts[id]++
		if attempts[id] == 1 {
			w.WriteHeader(http.StatusTooEarly)
			return
		}
		_ = json.NewEncoder(w).Encode(generated.MetricBatchAck{
			BatchID:         batch.BatchID,
			Accepted:        true,
			AcceptedSamples: int64(len(batch.Samples)),
			ServerTime:      instant(),
		})
	}))
	defer server.Close()
	signer := &testSigner{}
	client, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
		BaseURL: server.URL, Signer: signer, AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	f := newAgentFixtureWithUploader(t, client, func(cfg *agenttelemetry.Config) {
		cfg.Rand = func() float64 { return 0.5 }
	})
	if err := f.manager.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.manager.Upload(ctx); !errors.Is(err, agenttelemetry.ErrRetryable) {
		t.Fatalf("425: %v", err)
	}
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("upload during backoff: %v", err)
	}
	stats, err := f.outbox.Stats(ctx)
	if err != nil || stats.Items != 2 || stats.Rejected != 0 || signer.callsSeen() != 2 {
		t.Fatalf("expected two queued batches and no early retry: %+v, %v", stats, err)
	}
	f.clock.Advance(6 * time.Second)
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatal(err)
	}
	stats, err = f.outbox.Stats(ctx)
	if err != nil || stats.Items != 0 || signer.callsSeen() != 4 {
		t.Fatalf("expected both retries acknowledged: %+v, %v", stats, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(attempts) != 2 {
		t.Fatalf("batch identities = %d, want 2", len(attempts))
	}
	for _, count := range attempts {
		if count != 2 {
			t.Fatalf("attempts for a batch = %d, want 2", count)
		}
	}
}
