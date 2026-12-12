package notify_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlnotify "github.com/sagehou/FleetOps/internal/controlplane/notify"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestNotificationPipelineAggregatesDuplicatesByNodeTypeAndResource proves the episode key:
// repeats for one node, alert type and resource produce one push and a counter, different
// resources produce separate episodes, and a replay of the same pass sends nothing new.
func TestNotificationPipelineAggregatesDuplicatesByNodeTypeAndResource(t *testing.T) {
	t.Parallel()

	sender := &scriptedSender{fallback: delivered()}
	f := newFixture(t, sender, nil)
	base := testInstant()

	for index := 1; index <= 3; index++ {
		f.insertEvent(t, fmt.Sprintf("event-unreachable-%d", index),
			contract.EventTypeNodeUnreachable, contract.SeverityError,
			base.Add(time.Duration(index)*time.Minute), nil)
	}
	resourceA := domain.ResourceID("disk:/")
	resourceB := domain.ResourceID("disk:/var")
	f.insertEvent(t, "event-anomaly-a1", contract.EventTypeMetricAnomalyDetected,
		contract.SeverityWarning, base.Add(11*time.Minute), &resourceA)
	f.insertEvent(t, "event-anomaly-a2", contract.EventTypeMetricAnomalyDetected,
		contract.SeverityWarning, base.Add(12*time.Minute), &resourceA)
	f.insertEvent(t, "event-anomaly-b1", contract.EventTypeMetricAnomalyDetected,
		contract.SeverityWarning, base.Add(13*time.Minute), &resourceB)
	f.insertEvent(t, "event-task-failed", contract.EventTypeTaskFailed,
		contract.SeverityError, base.Add(14*time.Minute), nil)

	result := mustProcess(t, f.service, base.Add(20*time.Minute))
	switch {
	case result.Scanned != 7:
		t.Fatalf("Scanned = %d, want 7", result.Scanned)
	case result.Observed != 7:
		t.Fatalf("Observed = %d, want 7", result.Observed)
	case result.Queued != 4:
		t.Fatalf("Queued = %d, want 4 (unreachable, two anomaly resources, task failure)", result.Queued)
	case result.Suppressed != 3:
		t.Fatalf("Suppressed = %d, want 3 repeats", result.Suppressed)
	case result.Delivered != 4:
		t.Fatalf("Delivered = %d, want 4", result.Delivered)
	}

	stored := listNotifications(t, f.store, domain.NotificationFilter{})
	if len(stored) != 4 {
		t.Fatalf("stored notifications = %d, want 4", len(stored))
	}
	titles := make(map[string]int)
	for _, notification := range stored {
		titles[notification.Title]++
		if notification.State != domain.NotificationDelivered {
			t.Errorf("notification %s state = %q, want delivered", notification.ID, notification.State)
		}
	}
	for title, want := range map[string]int{
		"FleetOps alert: Node unreachable":  1,
		"FleetOps alert: Threshold crossed": 2,
		"FleetOps alert: Task failed":       1,
	} {
		if titles[title] != want {
			t.Errorf("title %q occurred %d times, want %d (all titles: %v)", title, titles[title], want, titles)
		}
	}
	if got := len(sender.sent()); got != 4 {
		t.Errorf("sender delivered %d messages, want 4", got)
	}

	// A second pass observes nothing new and must not resend anything.
	replay := mustProcess(t, f.service, base.Add(21*time.Minute))
	if replay.Scanned != 0 || replay.Queued != 0 || replay.Delivered != 0 {
		t.Errorf("replay pass = %+v, want no new scan, queue or delivery", replay)
	}
	if got := len(sender.sent()); got != 4 {
		t.Errorf("replay delivered %d messages, want still 4", got)
	}
}

// TestNotificationRecoveryClosesTheEpisodeAndNotifiesOnce proves recovery semantics: exactly one
// recovery push per active episode, none for an episode that was never open, and a fresh alert
// episode after recovery.
func TestNotificationRecoveryClosesTheEpisodeAndNotifiesOnce(t *testing.T) {
	t.Parallel()

	sender := &scriptedSender{fallback: delivered()}
	f := newFixture(t, sender, nil)
	base := testInstant()

	f.insertEvent(t, "event-unreachable-1", contract.EventTypeNodeUnreachable,
		contract.SeverityError, base.Add(time.Minute), nil)
	alert := mustProcess(t, f.service, base.Add(5*time.Minute))
	if alert.Queued != 1 || alert.Delivered != 1 {
		t.Fatalf("alert pass = %+v, want one queued and delivered alert", alert)
	}

	f.insertEvent(t, "event-recovered-1", contract.EventTypeNodeRecovered,
		contract.SeverityInfo, base.Add(10*time.Minute), nil)
	recovery := mustProcess(t, f.service, base.Add(15*time.Minute))
	if recovery.Queued != 1 || recovery.Delivered != 1 {
		t.Fatalf("recovery pass = %+v, want one queued and delivered recovery", recovery)
	}

	// A duplicate recovery must not produce a second recovery notice: the episode is closed.
	f.insertEvent(t, "event-recovered-2", contract.EventTypeNodeRecovered,
		contract.SeverityInfo, base.Add(20*time.Minute), nil)
	duplicate := mustProcess(t, f.service, base.Add(25*time.Minute))
	if duplicate.Queued != 0 || duplicate.Ignored != 1 {
		t.Fatalf("duplicate recovery pass = %+v, want the event ignored", duplicate)
	}

	// The next alert for the same node and type is a new episode, not a suppressed repeat.
	f.insertEvent(t, "event-unreachable-2", contract.EventTypeNodeUnreachable,
		contract.SeverityCritical, base.Add(30*time.Minute), nil)
	restart := mustProcess(t, f.service, base.Add(35*time.Minute))
	if restart.Queued != 1 || restart.Delivered != 1 {
		t.Fatalf("restart pass = %+v, want a new alert", restart)
	}

	messages := sender.sent()
	if len(messages) != 3 {
		t.Fatalf("sender delivered %d messages, want 3", len(messages))
	}
	wantTitles := []string{
		"FleetOps alert: Node unreachable",
		"FleetOps recovery: Node recovered",
		"FleetOps alert: Node unreachable",
	}
	for index, want := range wantTitles {
		if messages[index].Title != want {
			t.Errorf("message %d title = %q, want %q", index, messages[index].Title, want)
		}
	}
	if !strings.Contains(messages[1].Message, "Severity: Info") {
		t.Errorf("recovery message = %q, want the info severity label", messages[1].Message)
	}
	if !strings.Contains(messages[2].Message, "Severity: Critical") {
		t.Errorf("restarted alert message = %q, want the critical severity label", messages[2].Message)
	}

	recoveries := listNotifications(t, f.store, domain.NotificationFilter{
		Kinds: []domain.NotificationKind{domain.NotificationKindRecovery},
	})
	if len(recoveries) != 1 {
		t.Errorf("stored recovery notifications = %d, want 1", len(recoveries))
	}
}

// TestNotificationRetryIsBoundedAndObservable proves the retry budget: each transient failure is
// one ledger row, the next attempt is scheduled, and exhaustion becomes a terminal, queryable
// failure rather than an endless loop.
func TestNotificationRetryIsBoundedAndObservable(t *testing.T) {
	t.Parallel()

	sender := &scriptedSender{fallback: retryableFailure()}
	f := newFixture(t, sender, func(config *controlnotify.Config) {
		config.Retry = domain.NotificationRetryPolicy{MaxAttempts: 3}
	})
	base := testInstant()
	f.insertEvent(t, "event-unreachable-retry", contract.EventTypeNodeUnreachable,
		contract.SeverityError, base.Add(time.Minute), nil)

	first := mustProcess(t, f.service, base.Add(5*time.Minute))
	if first.Retried != 1 || first.Failed != 0 {
		t.Fatalf("first attempt = %+v, want one scheduled retry", first)
	}
	stored := listNotifications(t, f.store, domain.NotificationFilter{})
	if len(stored) != 1 || stored[0].State != domain.NotificationPending || stored[0].Attempts != 1 {
		t.Fatalf("after first attempt = %+v, want pending with 1 attempt", stored)
	}

	second := mustProcess(t, f.service, base.Add(6*time.Minute))
	if second.Retried != 1 {
		t.Fatalf("second attempt = %+v, want a scheduled retry", second)
	}
	third := mustProcess(t, f.service, base.Add(7*time.Minute))
	if third.Failed != 1 || third.Retried != 0 {
		t.Fatalf("third attempt = %+v, want an exhausted failure", third)
	}

	stored = listNotifications(t, f.store, domain.NotificationFilter{})
	if len(stored) != 1 {
		t.Fatalf("stored notifications = %d, want 1", len(stored))
	}
	failed := stored[0]
	switch {
	case failed.State != domain.NotificationFailed:
		t.Errorf("state = %q, want failed", failed.State)
	case failed.Attempts != 3:
		t.Errorf("attempts = %d, want 3", failed.Attempts)
	case failed.TerminalReason != domain.NotificationReasonRetryExhausted:
		t.Errorf("terminal reason = %q, want %q", failed.TerminalReason, domain.NotificationReasonRetryExhausted)
	case failed.LastErrorCode != "server_error":
		t.Errorf("last error code = %q, want server_error", failed.LastErrorCode)
	case failed.LastError == "":
		t.Error("last error text is empty, want the sanitized adapter failure")
	case failed.NextAttemptAt != nil:
		t.Error("failed notification still has a next attempt")
	}

	// Nothing is due after the budget is spent.
	fourth := mustProcess(t, f.service, base.Add(8*time.Minute))
	if fourth.Delivered != 0 || fourth.Retried != 0 || fourth.Failed != 0 {
		t.Errorf("post-exhaustion pass = %+v, want no delivery work", fourth)
	}
	if got := len(sender.sent()); got != 3 {
		t.Errorf("sender attempts = %d, want 3", got)
	}

	attempts, err := f.store.Notifications().ListAttempts(context.Background(), failed.ID)
	if err != nil {
		t.Fatalf("list attempts: %v", err)
	}
	if len(attempts) != 3 {
		t.Fatalf("attempt ledger rows = %d, want 3", len(attempts))
	}
	for index, attempt := range attempts {
		if attempt.Attempt != index+1 {
			t.Errorf("attempt %d number = %d, want %d", index, attempt.Attempt, index+1)
		}
		if attempt.Outcome != domain.NotificationAttemptRetryableFailure {
			t.Errorf("attempt %d outcome = %q, want retryable_failure", index, attempt.Outcome)
		}
	}
}

// TestNotificationExpiryAndQueueBoundAreObservable proves the queue is bounded in both directions:
// it evicts the oldest pending row when full, and expires a message that outlives its TTL. Both
// outcomes stay queryable with a stable reason.
func TestNotificationExpiryAndQueueBoundAreObservable(t *testing.T) {
	t.Parallel()

	sender := &scriptedSender{fallback: retryableFailure()}
	f := newFixture(t, sender, func(config *controlnotify.Config) {
		config.Retry = domain.NotificationRetryPolicy{MaxAttempts: 5, BaseDelay: 3600, MaxDelay: 3600}
		config.Queue.MaxPending = 1
		config.Queue.PendingTTL = 600
	})
	base := testInstant()

	f.insertEvent(t, "event-first", contract.EventTypeNodeUnreachable,
		contract.SeverityError, base.Add(time.Minute), nil)
	if result := mustProcess(t, f.service, base.Add(5*time.Minute)); result.Retried != 1 {
		t.Fatalf("first pass = %+v, want a pending retry", result)
	}

	f.insertEvent(t, "event-second", contract.EventTypeTaskFailed,
		contract.SeverityError, base.Add(6*time.Minute), nil)
	if result := mustProcess(t, f.service, base.Add(7*time.Minute)); result.Queued != 1 {
		t.Fatalf("second pass = %+v, want the new alert queued", result)
	}

	stored := listNotifications(t, f.store, domain.NotificationFilter{})
	if len(stored) != 2 {
		t.Fatalf("stored notifications = %d, want 2", len(stored))
	}
	for _, notification := range stored {
		switch notification.EventID {
		case "event-first":
			if notification.State != domain.NotificationExpired ||
				notification.TerminalReason != domain.NotificationReasonQueueFull {
				t.Errorf("evicted notification = %+v, want expired/queue_full", notification)
			}
		case "event-second":
			if notification.State != domain.NotificationPending {
				t.Errorf("new notification state = %q, want pending", notification.State)
			}
		default:
			t.Errorf("unexpected notification for event %q", notification.EventID)
		}
	}

	// The second message outlives its TTL and is expired by the sweep even though the notifier
	// never recovered.
	expiry := mustProcess(t, f.service, base.Add(20*time.Minute))
	if expiry.Expired != 1 {
		t.Fatalf("expiry pass = %+v, want one TTL expiry", expiry)
	}
	stored = listNotifications(t, f.store, domain.NotificationFilter{})
	for _, notification := range stored {
		if notification.State != domain.NotificationExpired {
			t.Errorf("notification %s state = %q, want expired", notification.EventID, notification.State)
		}
		if notification.EventID == "event-second" &&
			notification.TerminalReason != domain.NotificationReasonTTLExpired {
			t.Errorf("TTL reason = %q, want %q", notification.TerminalReason, domain.NotificationReasonTTLExpired)
		}
	}

	status, err := f.store.Notifications().Status(context.Background())
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if status.Pending != 0 || status.Expired != 2 {
		t.Errorf("status = %+v, want 0 pending and 2 expired", status)
	}
	if status.OldestPending != nil {
		t.Errorf("oldest pending = %v, want nil", status.OldestPending)
	}
}

// TestNotificationRepeatRequeuesAfterTerminalFailure proves a repeat does not aggregate itself into
// a delivery nobody received: once the episode's earlier messages have failed, the next repeat
// queues a new alert.
func TestNotificationRepeatRequeuesAfterTerminalFailure(t *testing.T) {
	t.Parallel()

	sender := &scriptedSender{fallback: permanentFailure()}
	f := newFixture(t, sender, nil)
	base := testInstant()
	f.insertEvent(t, "event-requeue-1", contract.EventTypeNodeUnreachable,
		contract.SeverityError, base.Add(time.Minute), nil)
	if result := mustProcess(t, f.service, base.Add(5*time.Minute)); result.Failed != 1 {
		t.Fatalf("first pass = %+v, want one permanent failure", result)
	}

	f.insertEvent(t, "event-requeue-2", contract.EventTypeNodeUnreachable,
		contract.SeverityError, base.Add(6*time.Minute), nil)
	repeat := mustProcess(t, f.service, base.Add(7*time.Minute))
	if repeat.Queued != 1 || repeat.Suppressed != 0 {
		t.Fatalf("repeat pass = %+v, want a re-queued alert", repeat)
	}
	if got := len(listNotifications(t, f.store, domain.NotificationFilter{})); got != 2 {
		t.Fatalf("stored notifications = %d, want 2 failed attempts", got)
	}

	// Once the notifier recovers, the next repeat delivers and the episode is live again.
	sender.setFallback(delivered())
	f.insertEvent(t, "event-requeue-3", contract.EventTypeNodeUnreachable,
		contract.SeverityError, base.Add(8*time.Minute), nil)
	recovered := mustProcess(t, f.service, base.Add(9*time.Minute))
	if recovered.Queued != 1 || recovered.Delivered != 1 {
		t.Fatalf("recovered pass = %+v, want a delivered alert", recovered)
	}
	if got := len(listNotifications(t, f.store, domain.NotificationFilter{
		States: []domain.NotificationState{domain.NotificationDelivered},
	})); got != 1 {
		t.Errorf("delivered notifications = %d, want 1", got)
	}
}

// TestNotificationFailuresAreQueryableAndAudited proves a permanent failure is visible through the
// queue query, counted in the status, and recorded in an append-only attempt ledger that the
// database itself refuses to rewrite.
func TestNotificationFailuresAreQueryableAndAudited(t *testing.T) {
	t.Parallel()

	sender := &scriptedSender{fallback: permanentFailure()}
	f := newFixture(t, sender, nil)
	base := testInstant()
	f.insertEvent(t, "event-unreachable-permanent", contract.EventTypeNodeUnreachable,
		contract.SeverityError, base.Add(time.Minute), nil)

	result := mustProcess(t, f.service, base.Add(5*time.Minute))
	if result.Failed != 1 {
		t.Fatalf("pass = %+v, want one permanent failure", result)
	}

	failed := listNotifications(t, f.store, domain.NotificationFilter{
		States: []domain.NotificationState{domain.NotificationFailed},
	})
	if len(failed) != 1 {
		t.Fatalf("failed notifications = %d, want 1", len(failed))
	}
	notification := failed[0]
	if notification.TerminalReason != domain.NotificationReasonPermanent {
		t.Errorf("terminal reason = %q, want %q", notification.TerminalReason, domain.NotificationReasonPermanent)
	}
	if notification.LastErrorCode != "unauthorized" {
		t.Errorf("last error code = %q, want unauthorized", notification.LastErrorCode)
	}

	status, err := f.service.Status(context.Background(), operatorActor())
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.Failed != 1 || status.LastFailureAt == nil {
		t.Errorf("status = %+v, want one failure with a failure instant", status)
	}

	attempts, err := f.service.DeliveryAttempts(context.Background(), operatorActor(), notification.ID)
	if err != nil {
		t.Fatalf("delivery attempts: %v", err)
	}
	if len(attempts) != 1 || attempts[0].Outcome != domain.NotificationAttemptPermanentFailure {
		t.Fatalf("attempts = %+v, want one permanent failure", attempts)
	}

	// The ledger is append-only: the database rejects a rewrite even though the repository has
	// no update method.
	if _, err := f.store.Database().Writer().ExecContext(context.Background(),
		`UPDATE notification_attempts SET outcome = 'delivered'`); err == nil {
		t.Error("updating an attempt succeeded, want the append-only trigger to reject it")
	}
	attempts, err = f.store.Notifications().ListAttempts(context.Background(), notification.ID)
	if err != nil {
		t.Fatalf("re-read attempts: %v", err)
	}
	if len(attempts) != 1 || attempts[0].Outcome != domain.NotificationAttemptPermanentFailure {
		t.Errorf("attempt ledger changed after a rejected rewrite: %+v", attempts)
	}
}

// TestNotificationIntakeIsExactlyOncePerEvent proves a repeated pipeline pass does not send or
// queue the same event twice, and an event excluded by routing is observed once rather than
// rescanned forever.
func TestNotificationIntakeIsExactlyOncePerEvent(t *testing.T) {
	t.Parallel()

	sender := &scriptedSender{fallback: delivered()}
	f := newFixture(t, sender, nil)
	base := testInstant()
	f.insertEvent(t, "event-once", contract.EventTypeNodeUnreachable,
		contract.SeverityError, base.Add(time.Minute), nil)
	// A route that does not exist must still be observed, not rescanned.
	f.insertEvent(t, "event-not-routed", contract.EventTypeTaskCreated,
		contract.SeverityInfo, base.Add(time.Minute), nil)

	first := mustProcess(t, f.service, base.Add(5*time.Minute))
	if first.Scanned != 2 || first.Observed != 2 || first.Queued != 1 || first.Ignored != 1 {
		t.Fatalf("first pass = %+v, want 2 observed, 1 queued and 1 ignored", first)
	}
	second := mustProcess(t, f.service, base.Add(6*time.Minute))
	if second.Scanned != 0 || second.Observed != 0 || second.Queued != 0 {
		t.Fatalf("second pass = %+v, want no work", second)
	}
	if got := len(sender.sent()); got != 1 {
		t.Errorf("sender delivered %d messages, want 1", got)
	}
}

// TestNotificationDeliverySurvivesRestart proves the queue is durable: a pending retry written
// before a restart is delivered by the reopened Control Plane.
func TestNotificationDeliverySurvivesRestart(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "data", "controlplane.sqlite")
	store := openStoreAt(t, path)
	seedTestAgent(t, store)
	base := testInstant()
	insertEventInto(t, store, testNodeID, testAgentID, "event-restart",
		contract.EventTypeNodeUnreachable, contract.SeverityError, base.Add(time.Minute), nil)

	firstSender := &scriptedSender{fallback: retryableFailure()}
	firstService := newTestService(t, store, firstSender, func(config *controlnotify.Config) {
		config.Retry = domain.NotificationRetryPolicy{MaxAttempts: 5}
	})
	if result := mustProcess(t, firstService, base.Add(2*time.Minute)); result.Retried != 1 {
		t.Fatalf("first pass = %+v, want a pending retry", result)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	reopened := openStoreAt(t, path)
	secondSender := &scriptedSender{fallback: delivered()}
	secondService := newTestService(t, reopened, secondSender, func(config *controlnotify.Config) {
		config.Retry = domain.NotificationRetryPolicy{MaxAttempts: 5}
	})
	if result := mustProcess(t, secondService, base.Add(3*time.Minute)); result.Delivered != 1 {
		t.Fatalf("after restart = %+v, want one delivery", result)
	}

	stored := listNotifications(t, reopened, domain.NotificationFilter{})
	if len(stored) != 1 {
		t.Fatalf("stored notifications = %d, want 1", len(stored))
	}
	if stored[0].State != domain.NotificationDelivered || stored[0].Attempts != 2 {
		t.Errorf("after restart = %+v, want delivered after 2 attempts", stored[0])
	}
	attempts, err := reopened.Notifications().ListAttempts(context.Background(), stored[0].ID)
	if err != nil {
		t.Fatalf("list attempts: %v", err)
	}
	if len(attempts) != 2 {
		t.Errorf("attempt ledger rows = %d, want 2", len(attempts))
	}
}

// TestNotificationQueriesRequireInstanceScope proves the operator surface is deny-by-default and
// never widens an Agent or node-scoped caller into an instance-wide view.
func TestNotificationQueriesRequireInstanceScope(t *testing.T) {
	t.Parallel()

	sender := &scriptedSender{fallback: delivered()}
	f := newFixture(t, sender, nil)
	ctx := context.Background()

	unauthorized := []app.Actor{
		{},
		agentActor(),
		{
			Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: "node-user"},
			Scopes:    []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}},
		},
	}
	for _, actor := range unauthorized {
		if _, err := f.service.Status(ctx, actor); !errors.Is(err, controlnotify.ErrForbidden) {
			t.Errorf("Status(%+v) error = %v, want ErrForbidden", actor.Principal, err)
		}
		if _, err := f.service.ListNotifications(ctx, actor, domain.NotificationFilter{}, app.PageRequest{}); !errors.Is(err, controlnotify.ErrForbidden) {
			t.Errorf("ListNotifications(%+v) error = %v, want ErrForbidden", actor.Principal, err)
		}
		if _, err := f.service.DeliveryAttempts(ctx, actor, "missing"); !errors.Is(err, controlnotify.ErrForbidden) {
			t.Errorf("DeliveryAttempts(%+v) error = %v, want ErrForbidden", actor.Principal, err)
		}
	}

	if _, err := f.service.Status(ctx, operatorActor()); err != nil {
		t.Errorf("instance-scoped Status: %v", err)
	}
}

// TestNotificationMigrationIsAdditiveAndContiguous proves migration 0005 is appended, unique and
// creates the pipeline's tables without changing the meaning of the event log.
func TestNotificationMigrationIsAdditiveAndContiguous(t *testing.T) {
	t.Parallel()

	set, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	migration, ok := set.Lookup(5)
	if !ok {
		t.Fatal("migration 0005 is not embedded")
	}
	if !strings.HasSuffix(migration.Source, "0005_notification_delivery.sql") {
		t.Errorf("migration 0005 source = %q, want 0005_notification_delivery.sql", migration.Source)
	}
	if latest := set.Latest(); latest < 5 {
		t.Errorf("latest migration = %d, want at least 5", latest)
	}

	store := openTestStore(t)
	ctx := context.Background()
	for _, table := range []string{
		"notification_events", "notification_alerts", "notifications", "notification_attempts",
	} {
		var count int
		if err := store.Database().Reader().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&count); err != nil {
			t.Fatalf("read table %s: %v", table, err)
		}
		if count != 1 {
			t.Errorf("table %s exists %d times, want 1", table, count)
		}
	}
	for _, index := range []string{
		"events_received_idx", "notifications_due_idx", "notification_alerts_state_idx",
	} {
		var count int
		if err := store.Database().Reader().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, index).Scan(&count); err != nil {
			t.Fatalf("read index %s: %v", index, err)
		}
		if count != 1 {
			t.Errorf("index %s exists %d times, want 1", index, count)
		}
	}
	for _, trigger := range []string{
		"notification_attempts_no_update", "notification_attempts_no_delete",
	} {
		var count int
		if err := store.Database().Reader().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = ?`, trigger).Scan(&count); err != nil {
			t.Fatalf("read trigger %s: %v", trigger, err)
		}
		if count != 1 {
			t.Errorf("trigger %s exists %d times, want 1", trigger, count)
		}
	}

	// The event log is unchanged: its existing columns survive the additive migration.
	var columns int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM pragma_table_info('events') WHERE name IN ('event_id', 'type', 'severity', 'payload')`,
	).Scan(&columns); err != nil {
		t.Fatalf("read events columns: %v", err)
	}
	if columns != 4 {
		t.Errorf("events retained %d of its 4 checked columns, want 4", columns)
	}
}
