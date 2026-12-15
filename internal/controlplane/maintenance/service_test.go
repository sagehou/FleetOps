package maintenance_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/maintenance"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	"github.com/sagehou/FleetOps/internal/storage/sqliteconn"
)

const (
	testUserID  = domain.UserID("81111111-1111-1111-1111-111111111111")
	testNodeID  = domain.NodeID("82222222-2222-2222-2222-222222222222")
	testAgentID = domain.AgentIdentityID("83333333-3333-3333-3333-333333333333")
)

// testNow is the fixed epoch for retention tests.
func testNow() time.Time {
	return time.Date(2026, 1, 8, 12, 0, 0, 0, time.UTC)
}

// stepClock advances on every read so consecutive backups cannot collide on a nanosecond name.
type stepClock struct {
	mu   sync.Mutex
	now  time.Time
	step time.Duration
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(c.step)
	return c.now
}

func (c *stepClock) Advance(duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(duration)
}

type fixture struct {
	t       *testing.T
	dir     string
	store   *sqlitestore.Store
	clock   *stepClock
	service *maintenance.Service
	state   string
}

func newFixture(t *testing.T, policy maintenance.RetentionPolicy) *fixture {
	t.Helper()
	return newFixtureWithSettings(t, policy, sqliteconn.Settings{})
}

func newFixtureWithSettings(t *testing.T, policy maintenance.RetentionPolicy, settings sqliteconn.Settings) *fixture {
	t.Helper()
	dir := t.TempDir()
	store := openStoreWithSettings(t, dir, settings)
	clock := &stepClock{now: testNow(), step: time.Second}
	f := &fixture{
		t:     t,
		dir:   dir,
		store: store,
		clock: clock,
		state: filepath.Join(dir, "maintenance", "status.json"),
	}
	f.service = newService(t, store, clock, f.state, policy, nil)
	return f
}

func openStoreWithSettings(t *testing.T, dir string, settings sqliteconn.Settings) *sqlitestore.Store {
	t.Helper()
	ctx := context.Background()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(dir, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
		Settings:         settings,
		Clock:            fixedClock{now: testNow()},
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// A fixture without an account cannot own an Agent or a task; create the minimum directory
	// rows the schema's foreign keys require.
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{ID: testUserID, Username: "maintenance-owner"}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	node, err := domain.NewNode(testNodeID, "maintenance-host", testNow())
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	identity, err := domain.NewAgentIdentity(testAgentID, testNodeID, "fingerprint", contract.AgentKeyAlgorithmMLDsaX65, testNow())
	if err != nil {
		t.Fatalf("construct identity: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, testUserID); err != nil {
		t.Fatalf("create identity: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", testNow()); err != nil {
		t.Fatalf("activate identity: %v", err)
	}
	if err := store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("store active identity: %v", err)
	}
	return store
}

func newService(t *testing.T, store *sqlitestore.Store, clock domain.Clock, state string, policy maintenance.RetentionPolicy, audit maintenance.AuditRetention) *maintenance.Service {
	t.Helper()
	service, err := maintenance.New(maintenance.Config{
		Store:            store,
		Audit:            audit,
		BackupDirectory:  filepath.Join(filepath.Dir(filepath.Dir(state)), "backups"),
		RestoreWorkspace: filepath.Join(filepath.Dir(filepath.Dir(state)), "restore", "backup"),
		StatePath:        state,
		Policy:           policy,
		BackupRetain:     2,
		AuditMaxEvents:   1,
		Clock:            clock,
		Logger:           testLogger(),
	})
	if err != nil {
		t.Fatalf("build maintenance service: %v", err)
	}
	return service
}

// testLogger returns a discard logger; the service's status document is the assertion surface.
func testLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

func (f *fixture) count(ctx context.Context, query string, args ...any) int64 {
	f.t.Helper()
	var value int64
	if err := f.store.Database().Reader().QueryRowContext(ctx, query, args...).Scan(&value); err != nil {
		f.t.Fatalf("count %q: %v", query, err)
	}
	return value
}

func (f *fixture) exec(ctx context.Context, query string, args ...any) {
	f.t.Helper()
	if _, err := f.store.Database().Writer().ExecContext(ctx, query, args...); err != nil {
		f.t.Fatalf("exec %q: %v", query, err)
	}
}

func dbTime(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

// seedMetric writes one raw sample and one aggregate for the same timestamp.
func (f *fixture) seedMetric(ctx context.Context, id string, at time.Time, withAggregate bool) {
	f.t.Helper()
	minimum, maximum, average, last := 1.0, 2.0, 1.5, 2.0
	batch := domain.MetricBatch{
		BatchID: "batch-" + id,
		NodeID:  testNodeID,
		AgentID: testAgentID,
		Tier:    contract.UploadTierNormal,
		Samples: []domain.MetricSample{{
			SampleID:  id,
			SeriesKey: "system.cpu.usage_percent",
			Kind:      contract.MetricKindGauge,
			Category:  contract.MetricCategoryBasic,
			Unit:      contract.MetricUnitPercent,
			Value:     1,
			SampledAt: at,
		}},
	}
	if withAggregate {
		batch.Aggregates = []domain.MetricAggregate{{
			SeriesKey:   "system.memory.used_bytes",
			Kind:        contract.MetricKindGauge,
			Unit:        contract.MetricUnitBytes,
			WindowStart: at,
			WindowEnd:   at,
			SampleCount: 1,
			Min:         &minimum,
			Max:         &maximum,
			Avg:         &average,
			Last:        &last,
		}}
	}
	if _, err := f.store.Telemetry().ApplyMetricBatch(ctx, batch, at); err != nil {
		f.t.Fatalf("apply metric batch %s: %v", id, err)
	}
}

func (f *fixture) seedEvent(ctx context.Context, id string, at time.Time) {
	f.t.Helper()
	nodeID := testNodeID
	if _, err := f.store.Telemetry().RecordEvent(ctx, domain.Event{
		ID:         id,
		Type:       contract.EventTypeNodeRecovered,
		Severity:   contract.SeverityInfo,
		NodeID:     &nodeID,
		OccurredAt: at,
		Source:     "test",
		Payload:    map[string]any{},
	}, at); err != nil {
		f.t.Fatalf("record event %s: %v", id, err)
	}
}

func (f *fixture) seedHeartbeat(ctx context.Context, id string, at time.Time) {
	f.t.Helper()
	if _, err := f.store.Telemetry().RecordHeartbeat(ctx, domain.Heartbeat{
		AgentID:      testAgentID,
		SentAt:       at,
		AgentVersion: "test-" + id,
	}, at, nil); err != nil {
		f.t.Fatalf("record heartbeat %s: %v", id, err)
	}
}

func (f *fixture) seedTask(ctx context.Context, id string, status string, finished *time.Time, result string) {
	f.t.Helper()
	var finishedValue any
	if finished != nil {
		finishedValue = dbTime(*finished)
	}
	f.exec(ctx, `
INSERT INTO tasks (id, type, risk, status, plan_fingerprint, created_by_kind, created_by_id,
                   created_at, updated_at, finished_at, result_outcome, result_log_reference)
VALUES (?, 'test', 'low', ?, '', 'user', ?, ?, ?, ?, ?, ?)`,
		id, status, testUserID,
		dbTime(testNow().Add(-48*time.Hour)), dbTime(testNow()),
		finishedValue, result, "log-"+id)
}

func (f *fixture) seedNotification(ctx context.Context, id, state string, updated time.Time, withAttempt bool) {
	f.t.Helper()
	var nextAttempt any
	var delivered any
	if state == string(domain.NotificationPending) {
		nextAttempt = dbTime(updated.Add(time.Hour))
	} else {
		delivered = dbTime(updated)
	}
	f.exec(ctx, `
INSERT INTO notifications (id, dedup_key, kind, node_id, resource_id, event_type, severity,
                           event_id, locale, title, message, state, attempts, next_attempt_at,
                           created_at, updated_at, delivered_at, last_error_code, last_error,
                           terminal_reason)
VALUES (?, ?, 'alert', ?, '', 'node.unreachable', 'error', ?, 'en-US', 'title', 'message', ?,
        1, ?, ?, ?, ?, '', '', '')`,
		id, "dedup-"+id, testNodeID, "event-"+id, state, nextAttempt,
		dbTime(updated.Add(-time.Hour)), dbTime(updated), delivered)
	if withAttempt {
		f.exec(ctx, `
INSERT INTO notification_attempts (notification_id, attempt, attempted_at, outcome,
                                   status_code, error_code, latency_ms)
VALUES (?, 1, ?, 'delivered', 200, '', 1)`,
			id, dbTime(updated))
	}
}

func (f *fixture) seedGraph(ctx context.Context) {
	f.t.Helper()
	for _, id := range []string{"resource-a", "resource-b"} {
		f.exec(ctx, `
INSERT INTO resources (id, kind, node_id, display_name, visibility, provenance_source,
                       provenance_observed_at, provenance_confidence, snapshot_batch_id, updated_at)
VALUES (?, 'container', ?, ?, 'active', 'agent_discovery', ?, 0.5, NULL, ?)`,
			id, testNodeID, id, dbTime(testNow()), dbTime(testNow()))
	}
	f.exec(ctx, `
INSERT INTO resource_relationships (from_resource_id, to_resource_id, relationship_type, source,
                                    visibility, confidence, observed_at, last_seen_at,
                                    confirmed_at, confirmed_by, revision, miss_count, updated_at)
VALUES ('resource-a', 'resource-b', 'contains', 'agent_discovery', 'active', 0.5, ?, ?, NULL, '', 1, 0, ?)`,
		dbTime(testNow()), dbTime(testNow()), dbTime(testNow()))
	for index, at := range []time.Time{testNow().Add(-3 * time.Hour), testNow().Add(-30 * time.Minute)} {
		f.exec(ctx, `
INSERT INTO resource_relationship_history (from_resource_id, to_resource_id, relationship_type,
                                            revision, source, visibility, confidence, observed_at,
                                            last_seen_at, confirmed_at, confirmed_by, miss_count,
                                            reason, recorded_at)
VALUES ('resource-a', 'resource-b', 'contains', ?, 'agent_discovery', 'active', 0.5, ?, ?,
        NULL, '', 0, 'test', ?)`,
			index+1, dbTime(at), dbTime(at), dbTime(at))
	}
	f.exec(ctx, `
INSERT INTO log_sources (id, node_id, kind, target, display_name, created_by, created_at)
VALUES ('94444444-4444-4444-4444-444444444444', ?, 'file', 'var/log/app.log', 'app', ?, ?)`,
		testNodeID, testUserID, dbTime(testNow()))
}

// TestRetentionCategoriesExpireIndependently proves every category has its own cutoff and that
// current state is never selected.
func TestRetentionCategoriesExpireIndependently(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, maintenance.RetentionPolicy{
		MetricSamples:          time.Hour,
		MetricAggregates:       3 * time.Hour,
		Heartbeats:             time.Hour,
		Events:                 time.Hour,
		TaskResults:            4 * time.Hour,
		NotificationDeliveries: 2 * time.Hour,
		ResourceGraphHistory:   2 * time.Hour,
	})
	f.seedMetric(ctx, "metric-old", testNow().Add(-2*time.Hour), false)
	f.seedMetric(ctx, "metric-new", testNow().Add(-30*time.Minute), false)
	f.seedMetric(ctx, "aggregate-old", testNow().Add(-4*time.Hour), true)
	f.seedMetric(ctx, "aggregate-new", testNow().Add(-30*time.Minute), true)
	f.seedHeartbeat(ctx, "hb-old", testNow().Add(-2*time.Hour))
	f.seedHeartbeat(ctx, "hb-new", testNow().Add(-30*time.Minute))
	f.seedEvent(ctx, "event-old", testNow().Add(-2*time.Hour))
	f.seedEvent(ctx, "event-new", testNow().Add(-30*time.Minute))
	oldFinish := testNow().Add(-5 * time.Hour)
	newFinish := testNow().Add(-3 * time.Hour)
	f.seedTask(ctx, "a1111111-1111-1111-1111-111111111111", "succeeded", &oldFinish, "succeeded")
	f.seedTask(ctx, "b1111111-1111-1111-1111-111111111111", "succeeded", &newFinish, "succeeded")
	f.seedTask(ctx, "c1111111-1111-1111-1111-111111111111", "queued", nil, "succeeded")
	f.seedNotification(ctx, "n-old", string(domain.NotificationDelivered), testNow().Add(-3*time.Hour), true)
	f.seedNotification(ctx, "n-new", string(domain.NotificationDelivered), testNow().Add(-30*time.Minute), true)
	f.seedNotification(ctx, "n-pending", string(domain.NotificationPending), testNow().Add(-3*time.Hour), false)
	f.seedGraph(ctx)

	outcome, err := f.service.SweepRetention(ctx, testNow())
	if err != nil {
		t.Fatalf("sweep retention: %v", err)
	}
	if outcome.Run.Status != maintenance.RunSucceeded {
		t.Fatalf("run status = %q, want succeeded (%+v)", outcome.Run.Status, outcome.Run)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM metric_samples WHERE sample_id = 'metric-old'`); got != 0 {
		t.Errorf("old metric sample remains: %d", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM metric_samples WHERE sample_id = 'metric-new'`); got != 1 {
		t.Errorf("new metric sample = %d, want 1", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM metric_aggregates`); got != 1 {
		t.Errorf("aggregates = %d, want the newer one", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM agent_heartbeats WHERE sent_at = ?`, dbTime(testNow().Add(-2*time.Hour))); got != 0 {
		t.Errorf("old heartbeat remains: %d", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM events WHERE event_id = 'event-old'`); got != 0 {
		t.Errorf("old event remains: %d", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM events WHERE event_id = 'event-new'`); got != 1 {
		t.Errorf("new event = %d, want 1", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM tasks WHERE id = 'a1111111-1111-1111-1111-111111111111' AND result_outcome IS NULL`); got != 1 {
		t.Errorf("old finished task result was not cleared: %d", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM tasks WHERE id = 'b1111111-1111-1111-1111-111111111111' AND result_outcome = 'succeeded'`); got != 1 {
		t.Errorf("new finished task result was cleared: %d", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM tasks WHERE id = 'c1111111-1111-1111-1111-111111111111' AND result_outcome = 'succeeded'`); got != 1 {
		t.Errorf("unfinished task result was cleared: %d", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM notifications WHERE id = 'n-old'`); got != 0 {
		t.Errorf("old terminal notification remains: %d", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM notification_attempts WHERE notification_id = 'n-old'`); got != 0 {
		t.Errorf("old notification attempt remains: %d", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM notifications WHERE id = 'n-new'`); got != 1 {
		t.Errorf("new terminal notification = %d, want 1", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM notifications WHERE id = 'n-pending'`); got != 1 {
		t.Errorf("pending notification was deleted: %d", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM resource_relationship_history`); got != 1 {
		t.Errorf("relationship history = %d, want the newer row", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM resource_relationships`); got != 1 {
		t.Errorf("current relationship was deleted: %d", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM log_sources`); got != 1 {
		t.Errorf("log source configuration was deleted: %d", got)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM nodes WHERE id = ?`, testNodeID); got != 1 {
		t.Errorf("node was deleted: %d", got)
	}
}

// TestRetentionBatchLimitAndResume proves a large backlog is drained over ticks rather than in
// one writer-holding transaction.
func TestRetentionBatchLimitAndResume(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, maintenance.RetentionPolicy{
		MetricSamples:    time.Hour,
		BatchSize:        1,
		MaxBatchesPerRun: 1,
	})
	for index := 0; index < 5; index++ {
		f.seedMetric(ctx, fmt.Sprintf("batch-%d", index), testNow().Add(-2*time.Hour), false)
	}
	for run := 1; run <= 5; run++ {
		outcome, err := f.service.SweepRetention(ctx, testNow())
		if err != nil {
			t.Fatalf("sweep %d: %v", run, err)
		}
		if outcome.Run.Status != maintenance.RunSucceeded {
			t.Fatalf("sweep %d status = %q", run, outcome.Run.Status)
		}
		if len(outcome.Categories) != 1 {
			t.Fatalf("sweep %d categories = %+v", run, outcome.Categories)
		}
		if run < 5 && !outcome.Categories[0].Backlog {
			t.Fatalf("sweep %d did not report the remaining backlog: %+v", run, outcome.Categories[0])
		}
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM metric_samples`); got != 0 {
		t.Fatalf("metric samples after five bounded ticks = %d, want 0", got)
	}
	state, err := maintenance.LoadState(f.state)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if state.Retention.LastRun.Status != maintenance.RunSucceeded {
		t.Fatalf("recorded status = %q", state.Retention.LastRun.Status)
	}
	if state.Retention.Categories[string(persistence.RetentionMetricSamples)].Batches == 0 {
		t.Fatalf("category batch count was not recorded: %+v", state.Retention.Categories)
	}
}

// TestRetentionFailureIsRecordedAndRecovered proves a cancelled sweep leaves an explainable
// interrupted state and that the next sweep resumes from the same cutoff.
func TestRetentionFailureIsRecordedAndRecovered(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, maintenance.RetentionPolicy{MetricSamples: time.Hour})
	f.seedMetric(ctx, "cancel-old", testNow().Add(-2*time.Hour), false)

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.service.SweepRetention(cancelled, testNow()); err == nil {
		t.Fatal("cancelled sweep returned no error")
	}
	state, err := maintenance.LoadState(f.state)
	if err != nil {
		t.Fatalf("load state after cancelled run: %v", err)
	}
	if state.Retention.LastRun.Status != maintenance.RunInterrupted {
		t.Fatalf("cancelled run status = %q, want interrupted", state.Retention.LastRun.Status)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM metric_samples`); got != 1 {
		t.Fatalf("cancelled sweep deleted rows: %d remain, want 1", got)
	}

	outcome, err := f.service.SweepRetention(ctx, testNow())
	if err != nil {
		t.Fatalf("recovery sweep: %v", err)
	}
	if outcome.Run.Status != maintenance.RunSucceeded {
		t.Fatalf("recovery status = %q", outcome.Run.Status)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM metric_samples`); got != 0 {
		t.Fatalf("recovery sweep left %d metric samples, want 0", got)
	}
}

// TestStaleRunningRunMovesToPrevious proves a crash mid-run is explainable instead of being
// overwritten by the next tick's running record.
func TestStaleRunningRunMovesToPrevious(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, maintenance.RetentionPolicy{MetricSamples: time.Hour})
	stale := maintenance.State{
		Version: 1,
		Retention: maintenance.RetentionReport{
			LastRun: maintenance.RunReport{
				ID:        "stale-run",
				Kind:      maintenance.KindRetention,
				Status:    maintenance.RunRunning,
				StartedAt: testNow().Add(-time.Hour).UTC().Format(time.RFC3339Nano),
			},
			Categories: map[string]maintenance.CategoryReport{},
		},
	}
	if err := maintenance.SaveState(f.state, stale); err != nil {
		t.Fatalf("save stale state: %v", err)
	}
	f.seedMetric(ctx, "stale-data", testNow().Add(-2*time.Hour), false)
	if _, err := f.service.SweepRetention(ctx, testNow()); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	state, err := maintenance.LoadState(f.state)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if state.Retention.PreviousRun == nil || state.Retention.PreviousRun.ID != "stale-run" {
		t.Fatalf("previous run = %+v, want stale-run", state.Retention.PreviousRun)
	}
	if state.Retention.PreviousRun.Status != maintenance.RunInterrupted {
		t.Fatalf("previous run status = %q, want interrupted", state.Retention.PreviousRun.Status)
	}
	if state.Retention.LastRun.ID == "stale-run" || state.Retention.LastRun.Status != maintenance.RunSucceeded {
		t.Fatalf("last run = %+v", state.Retention.LastRun)
	}
}

// faultMaintenanceRepo fails the bounded delete with a chosen error.
type faultMaintenanceRepo struct {
	persistence.MaintenanceRepository
	err error
}

func (f faultMaintenanceRepo) DeleteRetentionBatch(context.Context, persistence.RetentionCategory, domain.Timestamp, domain.Timestamp, int) (int64, error) {
	return 0, f.err
}

// faultStore keeps the real storage but substitutes the retention repository.
type faultStore struct {
	persistence.Store
	repo persistence.MaintenanceRepository
}

func (f faultStore) Maintenance() persistence.MaintenanceRepository { return f.repo }

// TestRetentionDiskFullIsRecordedAndRecovered proves a disk-full failure is classified, leaves
// the rows in place and does not prevent the next tick from finishing.
func TestRetentionDiskFullIsRecordedAndRecovered(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, maintenance.RetentionPolicy{MetricSamples: time.Hour})
	f.seedMetric(ctx, "disk-full-data", testNow().Add(-2*time.Hour), false)
	faulty, err := maintenance.New(maintenance.Config{
		Store: faultStore{
			Store: f.store,
			repo: faultMaintenanceRepo{
				MaintenanceRepository: f.store.Maintenance(),
				err:                   persistence.ErrDiskFull,
			},
		},
		BackupDirectory:  filepath.Join(f.dir, "backups"),
		RestoreWorkspace: filepath.Join(f.dir, "restore"),
		StatePath:        f.state,
		Policy:           maintenance.RetentionPolicy{MetricSamples: time.Hour},
		Clock:            f.clock,
	})
	if err != nil {
		t.Fatalf("build faulty service: %v", err)
	}
	outcome, err := faulty.SweepRetention(ctx, testNow())
	if err == nil {
		t.Fatal("disk-full sweep returned no error")
	}
	if outcome.Run.Status != maintenance.RunFailed || outcome.Run.ErrorCode != "disk_full" {
		t.Fatalf("disk-full outcome = %+v", outcome.Run)
	}
	state, err := maintenance.LoadState(f.state)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if state.Retention.LastRun.Status != maintenance.RunFailed || state.Retention.LastRun.ErrorCode != "disk_full" {
		t.Fatalf("recorded disk-full state = %+v", state.Retention.LastRun)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM metric_samples`); got != 1 {
		t.Fatalf("disk-full sweep deleted rows: %d remain, want 1", got)
	}
	// The real store is healthy again on the next tick.
	if _, err := f.service.SweepRetention(ctx, testNow()); err != nil {
		t.Fatalf("recovery sweep: %v", err)
	}
	if got := f.count(ctx, `SELECT COUNT(*) FROM metric_samples`); got != 0 {
		t.Fatalf("recovery sweep left %d metric samples", got)
	}
}

// fakeAudit records the background audit sweep without requiring a signing key or a checkpoint.
type fakeAudit struct {
	result domain.AuditRetentionResult
	err    error
	called int
}

func (f *fakeAudit) SweepRetentionBackground(context.Context, domain.Timestamp, int64) (domain.AuditRetentionResult, error) {
	f.called++
	return f.result, f.err
}

// TestAuditRetentionIsPartOfTheRun proves audit deletion is driven by the same scheduler and
// reported in the same status document, not by a second loop with its own switch.
func TestAuditRetentionIsPartOfTheRun(t *testing.T) {
	ctx := context.Background()
	audit := &fakeAudit{result: domain.AuditRetentionResult{
		DeletedEvents:          2,
		DeletedThroughSequence: 7,
		Segments: []domain.AuditRetentionSegment{{
			ID:                   "a1111111-1111-1111-1111-111111111111",
			FirstDeletedSequence: 1,
			LastDeletedSequence:  7,
		}},
	}}
	f := newFixture(t, maintenance.RetentionPolicy{Events: time.Hour})
	f.service = newService(t, f.store, f.clock, f.state, maintenance.RetentionPolicy{Events: time.Hour}, audit)
	f.seedEvent(ctx, "audit-event", testNow().Add(-2*time.Hour))
	outcome, err := f.service.SweepRetention(ctx, testNow())
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if audit.called != 1 {
		t.Fatalf("audit sweep called %d times, want 1", audit.called)
	}
	if outcome.Audit.DeletedEvents != 2 || outcome.Audit.Segments != 1 || outcome.Audit.ThroughSequence != 7 {
		t.Fatalf("audit outcome = %+v", outcome.Audit)
	}
	state, err := maintenance.LoadState(f.state)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if state.Retention.Audit.DeletedEvents != 2 {
		t.Fatalf("stored audit result = %+v", state.Retention.Audit)
	}
}

// TestBackupProducesVerifiedRestorePointAndRetainsLastN proves a scheduled backup is restorable,
// keeps only the configured number of files and reports the latest result.
func TestBackupProducesVerifiedRestorePointAndRetainsLastN(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, maintenance.RetentionPolicy{})
	f.seedMetric(ctx, "backup-data", testNow().Add(-time.Hour), true)

	var last maintenance.BackupRun
	for index := 0; index < 3; index++ {
		run, err := f.service.RunBackup(ctx)
		if err != nil {
			t.Fatalf("backup %d: %v", index, err)
		}
		if run.Status != maintenance.RunSucceeded || !run.Verified || !run.RestoreVerified {
			t.Fatalf("backup %d = %+v, want verified and restore-verified", index, run)
		}
		if run.SHA256 == "" || len(run.SHA256) != 64 {
			t.Fatalf("backup %d digest = %q", index, run.SHA256)
		}
		if run.SchemaVersion == 0 || run.RestoreSchemaVersion != run.SchemaVersion {
			t.Fatalf("backup %d schema = %d/%d", index, run.SchemaVersion, run.RestoreSchemaVersion)
		}
		if _, err := os.Stat(run.Path); err != nil {
			t.Fatalf("backup %d file: %v", index, err)
		}
		last = run
	}
	entries, err := os.ReadDir(filepath.Join(f.dir, "backups"))
	if err != nil {
		t.Fatalf("read backups: %v", err)
	}
	files := 0
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) == ".sqlite" {
			files++
		}
	}
	if files != 2 {
		t.Fatalf("backup files = %d, want 2 after retain=2", files)
	}
	status, err := maintenance.Inspect(ctx, f.store, f.state)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if status.Backup.LastRun.ID != last.ID || status.Backup.LastRun.Status != maintenance.RunSucceeded {
		t.Fatalf("last run = %+v, want %+v", status.Backup.LastRun, last)
	}
	if status.Backup.LastSuccessful == nil || status.Backup.LastSuccessful.ID != last.ID {
		t.Fatalf("last successful = %+v", status.Backup.LastSuccessful)
	}
	if len(status.Backup.Retained) != 3 {
		t.Fatalf("retained history = %d, want the three attempts", len(status.Backup.Retained))
	}
	if status.BackupFiles != 2 {
		t.Fatalf("backup files on disk = %d, want 2", status.BackupFiles)
	}
	if status.Database.SizeBytes == 0 || status.Database.SchemaVersion != status.Database.LatestVersion {
		t.Fatalf("database status = %+v", status.Database)
	}
	if status.Database.HealthState != string(contract.HealthStateOk) {
		t.Fatalf("health state = %q, want ok", status.Database.HealthState)
	}
}

// TestBackupFailureKeepsPreviousRestorePoint proves a failed attempt is reported without deleting
// the last good snapshot or its status.
func TestBackupFailureKeepsPreviousRestorePoint(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, maintenance.RetentionPolicy{})
	first, err := f.service.RunBackup(ctx)
	if err != nil {
		t.Fatalf("first backup: %v", err)
	}
	broken := filepath.Join(f.dir, "not-a-directory")
	if err := os.WriteFile(broken, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocking file: %v", err)
	}
	failing, err := maintenance.New(maintenance.Config{
		Store:            f.store,
		BackupDirectory:  broken,
		RestoreWorkspace: filepath.Join(f.dir, "restore"),
		StatePath:        f.state,
		BackupRetain:     2,
		Clock:            f.clock,
	})
	if err != nil {
		t.Fatalf("build failing service: %v", err)
	}
	if _, err := failing.RunBackup(ctx); err == nil {
		t.Fatal("backup into a file path returned no error")
	}
	if _, err := os.Stat(first.Path); err != nil {
		t.Fatalf("previous restore point disappeared: %v", err)
	}
	status, err := maintenance.Inspect(ctx, f.store, f.state)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if status.Backup.LastRun.Status != maintenance.RunFailed {
		t.Fatalf("last run status = %q, want failed", status.Backup.LastRun.Status)
	}
	if status.Backup.LastRun.ErrorCode == "" {
		t.Fatalf("failed run has no error code: %+v", status.Backup.LastRun)
	}
	if status.Backup.LastSuccessful == nil || status.Backup.LastSuccessful.ID != first.ID {
		t.Fatalf("last successful = %+v, want %s", status.Backup.LastSuccessful, first.ID)
	}
	if status.BackupFiles != 1 {
		t.Fatalf("backup files after a failed attempt = %d, want the previous one", status.BackupFiles)
	}
}

// TestInspectReportsEmptyState proves status is readable before the first maintenance run.
func TestInspectReportsEmptyState(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, maintenance.RetentionPolicy{})
	status, err := maintenance.Inspect(ctx, f.store, f.state)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if status.Database.SchemaVersion == 0 {
		t.Fatalf("schema version was not reported: %+v", status.Database)
	}
	if status.Retention.LastRun.Status != "" || status.Backup.LastRun.Status != "" {
		t.Fatalf("empty status fabricated a run: %+v", status)
	}
	if status.Database.SizeBytes == 0 {
		t.Fatalf("database size was not reported: %+v", status.Database)
	}
}

// fixedClock is the store's migration clock in tests.
type fixedClock struct{ now time.Time }

func (f fixedClock) Now() time.Time { return f.now.UTC() }

// seedOldSamples writes one batch of old raw samples. The caller controls the count so a WAL test
// can produce enough pages to observe checkpointing without exceeding the contract's batch bound.
func (f *fixture) seedOldSamples(ctx context.Context, prefix string, count int) {
	f.t.Helper()
	samples := make([]domain.MetricSample, 0, count)
	for index := 0; index < count; index++ {
		samples = append(samples, domain.MetricSample{
			SampleID:  fmt.Sprintf("%s-%05d", prefix, index),
			SeriesKey: "system.cpu.usage_percent",
			Kind:      contract.MetricKindGauge,
			Category:  contract.MetricCategoryBasic,
			Unit:      contract.MetricUnitPercent,
			Value:     1,
			SampledAt: testNow().Add(-2 * time.Hour),
		})
	}
	batch := domain.MetricBatch{
		BatchID: "wal-" + prefix,
		NodeID:  testNodeID,
		AgentID: testAgentID,
		Tier:    contract.UploadTierNormal,
		Samples: samples,
	}
	if _, err := f.store.Telemetry().ApplyMetricBatch(ctx, batch, testNow().Add(-2*time.Hour)); err != nil {
		f.t.Fatalf("apply %s samples: %v", prefix, err)
	}
}

// TestRetentionKeepsWALBounded proves a sweep checkpoints the WAL and a later catch-up sweep
// reuses the checkpointed frames instead of growing the sidecar without bound.
func TestRetentionKeepsWALBounded(t *testing.T) {
	ctx := context.Background()
	// Auto-checkpointing is disabled so the test observes the explicit maintenance checkpoint,
	// not SQLite's independent 1000-page trigger.
	f := newFixtureWithSettings(t, maintenance.RetentionPolicy{MetricSamples: time.Hour}, sqliteconn.Settings{AutoCheckpointPages: -1})
	f.seedOldSamples(ctx, "first", 2000)
	before, err := f.store.Size(ctx)
	if err != nil {
		t.Fatalf("size before: %v", err)
	}
	first, err := f.service.SweepRetention(ctx, testNow())
	if err != nil {
		t.Fatalf("first sweep: %v", err)
	}
	afterFirst, err := f.store.Size(ctx)
	if err != nil {
		t.Fatalf("size after first: %v", err)
	}
	if first.Checkpoint.LogFrames == 0 || first.Checkpoint.CheckpointedFrames == 0 {
		t.Fatalf("checkpoint did not run: %+v", first.Checkpoint)
	}
	if first.Checkpoint.CheckpointedFrames != first.Checkpoint.LogFrames {
		t.Fatalf("checkpoint left frames behind: %+v", first.Checkpoint)
	}
	if afterFirst.WALSizeBytes > before.WALSizeBytes+8<<20 {
		t.Fatalf("WAL grew by more than 8 MiB during one sweep: before=%d after=%d", before.WALSizeBytes, afterFirst.WALSizeBytes)
	}

	f.seedOldSamples(ctx, "second", 2000)
	if _, err := f.service.SweepRetention(ctx, testNow()); err != nil {
		t.Fatalf("second sweep: %v", err)
	}
	afterSecond, err := f.store.Size(ctx)
	if err != nil {
		t.Fatalf("size after second: %v", err)
	}
	if afterSecond.WALSizeBytes > afterFirst.WALSizeBytes+8<<20 {
		t.Fatalf("WAL grew by more than 8 MiB across a second sweep: first=%d second=%d", afterFirst.WALSizeBytes, afterSecond.WALSizeBytes)
	}
	if afterSecond.WALSizeBytes > 32<<20 {
		t.Fatalf("WAL is not bounded: %d bytes", afterSecond.WALSizeBytes)
	}
}

// TestDeferredEvidenceWindowsAppearInStatus proves the evidence lifecycle has real switches and a
// visible "deferred" status instead of a silent no-op or a second cleanup implementation.
func TestDeferredEvidenceWindowsAppearInStatus(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, maintenance.RetentionPolicy{
		ExportMetadata:    24 * time.Hour,
		DownloadRecords:   48 * time.Hour,
		EvidenceArtifacts: 72 * time.Hour,
	})
	outcome, err := f.service.SweepRetention(ctx, testNow())
	if err != nil {
		t.Fatalf("deferred sweep: %v", err)
	}
	if len(outcome.Categories) != 0 {
		t.Fatalf("deferred categories ran cleanup: %+v", outcome.Categories)
	}
	state, err := maintenance.LoadState(f.state)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	for _, category := range []persistence.RetentionCategory{
		persistence.RetentionExportMetadata,
		persistence.RetentionDownloadRecords,
		persistence.RetentionEvidenceArtifacts,
	} {
		deferred, ok := state.Retention.Deferred[string(category)]
		if !ok {
			t.Fatalf("deferred category %s missing from status: %+v", category, state.Retention.Deferred)
		}
		if deferred.Status != "deferred" || deferred.Owner == "" || deferred.Window == "" {
			t.Fatalf("deferred category %s = %+v", category, deferred)
		}
	}
	status, err := maintenance.Inspect(ctx, f.store, f.state)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if len(status.Retention.Deferred) != 3 {
		t.Fatalf("inspect deferred = %+v", status.Retention.Deferred)
	}
}

// TestBackupAfterVerifyRestore proves the CLI verify workspace and the scheduler backup workspace
// are independent: verifying a snapshot first must not make the next backup fail on foreign files.
func TestBackupAfterVerifyRestore(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, maintenance.RetentionPolicy{})
	first, err := f.service.RunBackup(ctx)
	if err != nil {
		t.Fatalf("first backup: %v", err)
	}
	verifyWorkspace := filepath.Join(f.dir, "restore", "verify")
	if _, err := f.store.VerifyRestore(ctx, persistence.RestoreRequest{
		BackupPath:      first.Path,
		Workspace:       verifyWorkspace,
		ApplyMigrations: true,
	}); err != nil {
		t.Fatalf("verify-restore before backup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(verifyWorkspace, "restored.sqlite")); err != nil {
		t.Fatalf("verify workspace did not contain its restore: %v", err)
	}
	second, err := f.service.RunBackup(ctx)
	if err != nil {
		t.Fatalf("backup after verify-restore: %v", err)
	}
	if second.Status != maintenance.RunSucceeded || !second.RestoreVerified {
		t.Fatalf("second backup = %+v", second)
	}
}

// TestBackupKeepsSnapshotWhenWorkspaceNotOwned proves a foreign entry in the backup workspace
// refuses the cleanup but does not delete the snapshot that was just produced.
func TestBackupKeepsSnapshotWhenWorkspaceNotOwned(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, maintenance.RetentionPolicy{})
	workspace := filepath.Join(f.dir, "restore", "backup")
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	foreign := filepath.Join(workspace, "not-ours.txt")
	if err := os.WriteFile(foreign, []byte("foreign"), 0o600); err != nil {
		t.Fatalf("write foreign file: %v", err)
	}
	run, err := f.service.RunBackup(ctx)
	if err == nil {
		t.Fatal("backup accepted a workspace containing a foreign file")
	}
	if !errors.Is(err, persistence.ErrRestoreWorkspaceNotOwned) {
		t.Fatalf("backup error = %v, want ErrRestoreWorkspaceNotOwned", err)
	}
	if run.Path == "" {
		t.Fatalf("failed run has no snapshot path: %+v", run)
	}
	if _, statErr := os.Stat(run.Path); statErr != nil {
		t.Fatalf("new snapshot was deleted after a workspace ownership refusal: %v", statErr)
	}
	if _, statErr := os.Stat(foreign); statErr != nil {
		t.Fatalf("foreign file was removed by the refused cleanup: %v", statErr)
	}
	state, err := maintenance.LoadState(f.state)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if state.Backup.LastRun.Status != maintenance.RunFailed || state.Backup.LastRun.ErrorCode != "workspace_not_owned" {
		t.Fatalf("recorded run = %+v", state.Backup.LastRun)
	}
	if err := os.Remove(foreign); err != nil {
		t.Fatalf("remove foreign file: %v", err)
	}
	if _, err := f.service.RunBackup(ctx); err != nil {
		t.Fatalf("backup after cleaning the workspace: %v", err)
	}
}

// failingExportCleaner reports a cleanup failure after recording work.
type failingExportCleaner struct{}

func (failingExportCleaner) SweepExports(context.Context, domain.Timestamp) (app.ExportSweepReport, error) {
	return app.ExportSweepReport{Expired: 1, ArtifactsDeleted: 2, CleanupRetried: 1},
		errors.New("export artifact storage is unavailable")
}

// TestExportCleanupFailureDoesNotBlockRetentionCategories proves the #47 hook is additive: a
// failed export cleanup is reported and the other retention categories still run.
func TestExportCleanupFailureDoesNotBlockRetentionCategories(t *testing.T) {
	f := newFixture(t, maintenance.RetentionPolicy{})
	service, err := maintenance.New(maintenance.Config{
		Store:     f.store,
		StatePath: f.state,
		Policy:    maintenance.RetentionPolicy{NotificationDeliveries: time.Hour},
		Exports:   failingExportCleaner{},
		Clock:     f.clock,
	})
	if err != nil {
		t.Fatalf("build maintenance service: %v", err)
	}
	outcome, err := service.SweepRetention(context.Background(), testNow())
	if err == nil {
		t.Fatal("a failed export cleanup was reported as a clean run")
	}
	if len(outcome.Categories) != 1 || outcome.Categories[0].Status != maintenance.RunSucceeded {
		t.Fatalf("retention categories did not run: %+v", outcome.Categories)
	}
	if outcome.Exports.Status != maintenance.RunFailed ||
		outcome.Exports.ArtifactsDeleted != 2 {
		t.Fatalf("export cleanup report = %+v", outcome.Exports)
	}
	state, err := maintenance.LoadState(f.state)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if state.Retention.Exports == nil || state.Retention.Exports.Status != maintenance.RunFailed {
		t.Fatalf("export cleanup status was not persisted: %+v", state.Retention.Exports)
	}
}
